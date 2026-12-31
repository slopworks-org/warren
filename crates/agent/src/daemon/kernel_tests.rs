//! Exercise the daemon's policy transitions against real kernel WireGuard devices.

#![allow(clippy::unwrap_used, reason = "a failed kernel fixture operation must fail the test")]

use super::{AgentConfig, Duration, Instant, Lease, Paths, Proxy, RoutingPolicy, Saved, TunnelPolicy, lan, poll};
use crate::state::{public_key, random_bytes};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::Mutex;
use std::{fs, thread};
use warren_proto::{ExitNode, PeerConfig, RelayConfig, SubnetRoute, UpdateChannel::Release, codec};
use warren_wgctl as wg;

pub(crate) static NETWORK: Mutex<()> = Mutex::new(());
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

fn ip(args: &[&str]) {
    let out = Command::new("ip").args(args).output().unwrap();
    assert!(out.status.success(), "ip {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn routes_to(iface: &str, dst: Ipv4Addr) -> bool {
    let out = Command::new("ip").args(["-o", "route", "get", &dst.to_string()]).output().unwrap();
    out.status.success()
        && String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|p| p == ["dev", iface])
}

fn has_gw_table() -> bool {
    Command::new("nft").args(["list", "table", "inet", "warren_gw"]).output().unwrap().status.success()
}

fn host_routes_on(iface: &wg::Interface) -> BTreeMap<Ipv4Addr, Option<Ipv4Addr>> {
    iface
        .routes()
        .unwrap()
        .into_iter()
        .filter_map(|(p, s)| match p {
            wg::AllowedIp { addr: IpAddr::V4(ip), cidr: 32 } => Some((ip, s)),
            _ => None,
        })
        .collect()
}

fn host_routes(name: &str) -> BTreeMap<Ipv4Addr, Option<Ipv4Addr>> {
    host_routes_on(&wg::Interface::lookup(name).unwrap())
}

fn set_host_route(iface: &wg::Interface, dst: Ipv4Addr, src: IpAddr, present: bool) -> wg::Result<()> {
    iface.set_route(wg::AllowedIp { addr: dst.into(), cidr: 32 }, src, present)
}

struct Scratch(String);

impl Scratch {
    fn dummy(name: &str, cidr: &str) -> Self {
        ip(&["link", "add", name, "type", "dummy"]);
        let s = Self(name.into());
        ip(&["link", "set", name, "up"]);
        ip(&["address", "add", cidr, "dev", name]);
        s
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = wg::delete_link(&self.0);
    }
}

fn peer(secret: u8, endpoint: &str, route: &str) -> PeerConfig {
    PeerConfig {
        public_key: codec::encode_key(&public_key(&[secret; 32])),
        endpoint: endpoint.into(),
        allowed_ips: vec![route.into()],
        keepalive: 0,
    }
}

fn reply(listener: &TcpListener, status: &str, body: &str, before_reply: impl FnOnce()) {
    let mut socket = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: socket describes the live listener and poll receives exactly one entry.
    assert_eq!(unsafe { libc::poll(&raw mut socket, 1, 10_000) }, 1, "expected a control poll");
    let (mut client, _) = listener.accept().unwrap();
    for line in BufReader::new(&client).lines() {
        if line.unwrap().is_empty() {
            break;
        }
    }
    before_reply();
    write!(client, "HTTP/1.0 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
}

struct Fixture {
    policy: TunnelPolicy,
    proxy: Proxy,
    paths: Paths,
    hub: String,
    mesh: String,
    live: AgentConfig,
    control: TcpListener,
    _relay: UdpSocket,
    extra: Vec<Scratch>,
}

impl Fixture {
    fn new() -> Self {
        let control = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        let live = AgentConfig {
            version: 1,
            address: format!("{LOCAL}/24"),
            control: control.local_addr().unwrap().to_string(),
            peers: vec![peer(2, "127.0.0.1:51820", "192.0.2.0/24")],
            relay: Some(RelayConfig {
                secret: [9; 32],
                port: relay.local_addr().unwrap().port(),
                peers: vec![peer(3, "", &format!("{REMOTE}/32"))],
                routes: Vec::new(),
            }),
            ..Default::default()
        };
        let mut f = Self::from_parts(control, relay, live);
        f.apply();
        f
    }

    fn from_parts(control: TcpListener, relay: UdpSocket, live: AgentConfig) -> Self {
        let hub = format!("wtest{}", codec::hex_encode(&random_bytes::<4>().unwrap()));
        let mut legacy = live.clone();
        legacy.relay = None;
        let initial = Saved { interface: hub.clone(), server: "test".into(), mtu: 1420, tunnel: legacy };
        let dir = std::env::temp_dir().join(&hub);
        let paths = Paths { config_dir: dir.join("etc"), run_dir: dir.join("run") };
        initial.store(&paths.config()).unwrap();
        let policy = TunnelPolicy::new(&Saved::load(&paths.config()).unwrap()).unwrap();
        Self {
            policy,
            proxy: Proxy::start().unwrap(),
            paths,
            mesh: hub.clone(),
            hub,
            live,
            control,
            _relay: relay,
            extra: Vec::new(),
        }
    }

    fn lan_overlap() -> (Self, String, Ipv4Addr, Ipv4Addr, Ipv4Addr, Ipv4Addr) {
        let (source, control_ip, peer_a, peer_b) = (
            Ipv4Addr::new(10, 77, 0, 2),
            Ipv4Addr::new(10, 77, 0, 1),
            Ipv4Addr::new(10, 77, 1, 3),
            Ipv4Addr::new(10, 77, 1, 4),
        );
        let control = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        let live = AgentConfig {
            version: 1,
            address: format!("{source}/16"),
            control: format!("{control_ip}:7180"),
            peers: vec![peer(2, "127.0.0.1:51820", "10.77.0.0/16")],
            relay: Some(RelayConfig {
                secret: [9; 32],
                port: relay.local_addr().unwrap().port(),
                peers: vec![peer(3, "", &format!("{peer_a}/32")), peer(4, "", &format!("{peer_b}/32"))],
                routes: Vec::new(),
            }),
            ..Default::default()
        };
        let mut f = Self::from_parts(control, relay, live);
        let lan_name = format!("lan{}", &f.hub[5..]);
        f.extra.push(Scratch::dummy(&lan_name, "10.77.1.2/24"));
        (f, lan_name, source, control_ip, peer_a, peer_b)
    }

    fn apply(&mut self) {
        self.policy.apply(&[7; 32], &self.proxy).unwrap();
    }

    fn intact(&self) -> bool {
        self.policy.intact(&self.proxy)
    }

    fn restrict(&mut self) {
        self.policy.restrict(&[7; 32], &self.proxy);
    }

    fn accept(&mut self, config: Option<AgentConfig>, lease: Lease) {
        self.policy.accept(config, lease, &[7; 32], &self.proxy).unwrap();
    }

    fn poll_after(&mut self, status: &str, body: &str, before_reply: impl FnOnce() + Send) -> Lease {
        self.poll_with(status, body, |_, _| before_reply())
    }

    fn poll_with(&mut self, status: &str, body: &str, f: impl FnOnce(&TunnelPolicy, &Proxy) + Send) -> Lease {
        let (listener, policy, proxy) = (&self.control, &self.policy, &self.proxy);
        let (lease, config) = thread::scope(|s| {
            s.spawn(|| reply(listener, status, body, || f(policy, proxy)));
            poll(&policy.desired, 0, Release, None, policy.routing.gateway, policy.routing.exit_node, proxy).unwrap()
        });
        self.accept(config, lease);
        lease
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.extra.clear();
        let _ = self.proxy.clear();
        let _ = self.policy.interfaces.remove();
        let _ = fs::remove_dir_all(self.paths.config_dir.parent().unwrap());
    }
}

fn e2ee_peers(iface: &str) -> Vec<wg::PeerInfo> {
    let hub = public_key(&[2; 32]);
    wg::get_device(iface).unwrap().peers.into_iter().filter(|p| p.public_key != hub).collect()
}

fn wait_until_withdrawn(mesh: &str) {
    let end = Instant::now() + Duration::from_secs(3);
    while !e2ee_peers(mesh).is_empty() {
        assert!(Instant::now() < end, "watchdog must withdraw keys while HTTP is waiting");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn watchdog_withdraws_keys_and_keeps_routes_until_the_returning_poll_commits() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert_eq!(e2ee_peers(&f.mesh)[0].public_key, public_key(&[3; 32]));

    let short = || Lease::for_duration(Duration::from_millis(150));
    f.accept(None, short());
    let mut status = warren_proto::Kv::new();
    f.proxy.record_paths(&mut status);
    assert_eq!(crate::relay::status_paths(&status).next(), Some("192.0.2.3 relay"));
    let mesh = f.mesh.clone();
    let renewed = f.poll_with("304 Not Modified", "", |_, proxy| {
        wait_until_withdrawn(&mesh);
        let mut expired = warren_proto::Kv::new();
        proxy.record_paths(&mut expired);
        assert!(crate::relay::status_paths(&expired).next().is_none() && routes_to(&mesh, REMOTE));
        let outbound = UdpSocket::bind((LOCAL, 0)).unwrap();
        assert_eq!(outbound.send_to(b"lease test", (REMOTE, 9)).unwrap_err().raw_os_error(), Some(libc::ENOKEY));
        check_closed_listener(&mesh);
    });
    assert!(renewed.remaining() + Duration::from_millis(200) < super::CONTROL_LEASE);
    assert_eq!(e2ee_peers(&mesh)[0].public_key, public_key(&[3; 32]));

    f.accept(None, short());
    f.live.version += 1;
    f.live.peers[0].endpoint = "127.0.0.1:51821".into();
    f.live.relay.as_mut().unwrap().peers = vec![peer(4, "", "192.0.2.4/32")];
    let body = f.live.to_kv().encode();
    f.poll_after("200 OK", &body, || wait_until_withdrawn(&mesh));
    let peers = e2ee_peers(&mesh);
    assert!(peers.len() == 1 && peers[0].public_key == public_key(&[4; 32]));
    let hrs = host_routes(&mesh);
    assert!(hrs.contains_key(&"192.0.2.4".parse().unwrap()) && !hrs.contains_key(&REMOTE));

    f.accept(Some(f.live.clone()), Lease::for_duration(Duration::ZERO));
    assert!(e2ee_peers(&mesh).is_empty() && routes_to(&mesh, "192.0.2.4".parse().unwrap()));
    f.poll_after("304 Not Modified", "", || {});
    assert_eq!(e2ee_peers(&mesh)[0].public_key, public_key(&[4; 32]));
}

fn check_closed_listener(mesh: &str) {
    let device = wg::get_device(mesh).unwrap();
    assert!(e2ee_peers(mesh).is_empty());
    let iface = format!("wt{}", codec::hex_encode(&random_bytes::<4>().unwrap()));
    wg::create_wireguard_link(&iface).unwrap();
    let scratch = Scratch(iface);
    let underlay = Ipv4Addr::new(198, 51, 100, 198);
    wg::ensure_address(&scratch.0, format!("{underlay}/32").parse().unwrap(), 1420).unwrap();
    let probe = UdpSocket::bind((underlay, 0)).unwrap();
    wg::set_device(
        &scratch.0,
        &wg::DeviceSet {
            private_key: Some([3; 32]),
            peers: vec![wg::PeerSet {
                public_key: device.public_key.unwrap(),
                endpoint: Some(probe.local_addr().unwrap()),
                keepalive: Some(1),
                ..Default::default()
            }],
            ..Default::default()
        },
    )
    .unwrap();
    probe.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut initiation = [0; 148];
    assert_eq!(probe.recv(&mut initiation).unwrap(), initiation.len());
    assert_eq!(initiation[..4], [1, 0, 0, 0]);
    probe.connect(SocketAddr::from((underlay, device.listen_port))).unwrap();
    probe.send(&initiation).unwrap();
    probe.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
    assert_eq!(probe.recv(&mut [0; 148]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    assert!(e2ee_peers(mesh).is_empty());
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn unchanged_poll_restores_every_mesh_host_route() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    let second = Ipv4Addr::new(192, 0, 2, 4);
    f.live.relay.as_mut().unwrap().peers.push(peer(4, "", &format!("{second}/32")));
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    let mesh = wg::Interface::lookup(&f.mesh).unwrap();
    let expected = BTreeMap::from([(REMOTE, Some(LOCAL)), (second, Some(LOCAL))]);
    assert_eq!(host_routes_on(&mesh), expected);
    f.poll_with("304 Not Modified", "", |policy, proxy| {
        ip(&["link", "set", mesh.name(), "down"]);
        ip(&["link", "set", mesh.name(), "up"]);
        assert_eq!(wg::link_index(mesh.name()), Some(mesh.index()));
        let device = wg::get_device(mesh.name()).unwrap();
        assert_eq!((device.public_key, device.peers.len()), (Some(public_key(&[7; 32])), 3));
        assert!(host_routes_on(&mesh).is_empty() && !policy.intact(proxy));
    });
    assert!(f.intact() && host_routes_on(&mesh) == expected);

    set_host_route(&mesh, second, LOCAL.into(), false).unwrap();
    ip(&["route", "add", "192.0.2.0/29", "dev", mesh.name()]);
    assert!(routes_to(mesh.name(), second) && !f.intact());
    f.poll_after("304 Not Modified", "", || {});
    assert_eq!(host_routes_on(&mesh), expected);

    f.poll_after("304 Not Modified", "", || {
        ip(&["link", "set", mesh.name(), "mtu", "1200"]);
        assert_eq!(mesh.network_state().unwrap().mtu, 1200);
    });
    assert_eq!(mesh.network_state().unwrap().mtu, warren_proto::relay::MTU);
    assert!(f.intact());
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn network_updates_follow_the_verified_index_after_a_rename() {
    let _guard = NETWORK.lock().unwrap();
    let f = Fixture::new();
    let verified = wg::Interface::lookup(&f.mesh).unwrap();
    assert_eq!(
        wg::get_device_at(verified.name(), verified.index(), public_key).unwrap().public_key,
        Some(public_key(&[7; 32]))
    );
    let renamed = format!("old{}", &f.hub[5..]);
    ip(&["link", "set", &f.mesh, "down"]);
    ip(&["link", "set", &f.mesh, "name", &renamed]);
    ip(&["link", "add", &f.mesh, "type", "dummy"]);
    let _dummy = Scratch(f.mesh.clone());
    let foreign = wg::Interface::lookup(&f.mesh).unwrap();
    let sentinel = "198.51.100.10/32".parse().unwrap();
    foreign.add_address(sentinel).unwrap();
    let before = foreign.network_state().unwrap();

    let local: wg::AllowedIp = "198.51.100.20/32".parse().unwrap();
    verified.ensure_addresses(&[local], 1340).unwrap();
    set_host_route(&verified, REMOTE, local.addr, true).unwrap();
    let actual = wg::network_state(&renamed).unwrap();
    assert!(actual.up && actual.mtu == 1340 && actual.addresses == [local] && routes_to(&renamed, REMOTE));
    assert!(host_routes_on(&foreign).is_empty());
    set_host_route(&verified, REMOTE, local.addr, false).unwrap();
    assert!(host_routes_on(&verified).is_empty());

    wg::delete_link(&renamed).unwrap();
    assert!(
        verified.ensure_addresses(&[local], 1280).is_err()
            && set_host_route(&verified, REMOTE, local.addr, true).is_err()
    );
    let after = foreign.network_state().unwrap();
    assert_eq!((after.up, after.mtu, after.addresses), (before.up, before.mtu, vec![sentinel]));
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn mesh_recreation_and_restriction_recover_without_restoring_stale_peers() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert!(routes_to(&f.mesh, REMOTE));

    let next = UdpSocket::bind("127.0.0.1:0").unwrap();
    f.live.peers[0].endpoint = "unresolvable-without-a-port".into();
    f.live.relay.as_mut().unwrap().port = next.local_addr().unwrap().port();
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    next.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut frame = [0; warren_proto::relay::MAX_FRAME];
    let n = next.recv(&mut frame).unwrap();
    assert!(warren_proto::relay::Header::verify(&frame[..n], &[9; 32], warren_proto::relay::Direction::Up).is_some());

    wg::delete_link(&f.mesh).unwrap();
    wg::create_wireguard_link(&f.mesh).unwrap();
    assert!(!f.intact());
    f.poll_after("304 Not Modified", "", || {});
    assert!(f.intact() && routes_to(&f.mesh, REMOTE));
    wg::set_device(&f.mesh, &wg::DeviceSet { replace_peers: true, ..Default::default() }).unwrap();
    assert!(!f.intact());
    f.poll_after("304 Not Modified", "", || {});
    assert_eq!(e2ee_peers(&f.mesh).len(), 1);

    wg::delete_link(&f.mesh).unwrap();
    f.policy.desired.tunnel.relay.as_mut().unwrap().peers.push(peer(4, "", "192.0.2.0/24"));
    assert!(f.policy.apply(&[7; 32], &f.proxy).is_err() && !f.policy.applied && wg::link_index(&f.mesh).is_none());
    f.policy.desired.tunnel.relay.as_mut().unwrap().peers.pop();
    f.apply();

    let renamed = format!("old{}", &f.hub[5..]);
    ip(&["link", "set", &f.hub, "down"]);
    ip(&["link", "set", &f.hub, "name", &renamed]);
    ip(&["link", "add", &f.hub, "type", "dummy"]);
    let foreign = wg::link_index(&f.hub).unwrap();
    f.restrict();
    assert!(!f.policy.applied && f.policy.desired.tunnel.relay.is_none());
    assert_eq!((wg::link_index(&f.hub), wg::link_index(&renamed)), (Some(foreign), None));
    wg::delete_link(&f.hub).unwrap();
    f.apply();
    assert!(e2ee_peers(&f.mesh).is_empty());
    assert_eq!(wg::get_device(&f.hub).unwrap().peers[0].allowed_ips, ["127.0.0.1/32".parse().unwrap()]);
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn pending_bootstrap_writes_retry_after_failure() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    let bad_paths = Paths { config_dir: f.paths.config(), run_dir: f.paths.run_dir.clone() };
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert_eq!(e2ee_peers(&f.mesh).len(), 1);

    f.live.name = "renamed".into();
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    f.policy.persist(&bad_paths);
    assert!(f.policy.applied && f.policy.pending_store && e2ee_peers(&f.mesh).len() == 1);
    f.policy.persist(&f.paths);
    assert!(!f.policy.pending_store && Saved::load(&f.paths.config()).unwrap().tunnel.name == "renamed");
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn trial_requires_applied_live_policy_and_keeps_the_rollback_config() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    let mut legacy = f.live.clone();
    legacy.relay = None;
    let mut kv = legacy.to_kv();
    for (k, v) in
        [("server", "test"), ("interface", f.hub.as_str()), ("e2ee_required", "0"), ("legacy_setting", "preserve")]
    {
        kv.push(k, v);
    }
    let old = kv.encode();
    let config_file = f.paths.config();
    fs::write(&config_file, &old).unwrap();
    f.policy = TunnelPolicy::new(&Saved::load(&config_file).unwrap()).unwrap();

    let offline = TcpListener::bind("127.0.0.1:0").unwrap();
    f.policy.desired.tunnel.control = offline.local_addr().unwrap().to_string();
    drop(offline);
    assert!(matches!(f.policy.verify_trial(&f.paths, &[7; 32], &f.proxy, None), Err(crate::error::Error::Io { .. })));
    assert_eq!(fs::read_to_string(&config_file).unwrap(), old);
    f.policy.desired = f.policy.bootstrap.clone();

    let verify = |policy: &mut TunnelPolicy, paths, status: &str, body: &str| {
        thread::scope(|s| {
            s.spawn(|| reply(&f.control, status, body, || {}));
            policy.verify_trial(paths, &[7; 32], &f.proxy, None)
        })
    };
    let plaintext = legacy.to_kv().encode();
    for (st, body) in [("204 No Content", ""), ("304 Not Modified", ""), ("200 OK", plaintext.as_str())] {
        assert!(verify(&mut f.policy, &f.paths, st, body).is_err());
    }
    assert_eq!(fs::read_to_string(&config_file).unwrap(), old);

    let mut broken = f.live.clone();
    broken.peers.clear();
    assert!(matches!(
        verify(&mut f.policy, &f.paths, "200 OK", &broken.to_kv().encode()),
        Err(crate::error::Error::InvalidConfig("cannot resolve relay host"))
    ));
    assert!(fs::read_to_string(&config_file).unwrap() == old && e2ee_peers(&f.mesh).is_empty());

    let encrypted = f.live.to_kv().encode();
    f.policy = TunnelPolicy::new(&Saved::load(&config_file).unwrap()).unwrap();
    verify(&mut f.policy, &f.paths, "200 OK", &encrypted).unwrap();
    assert!(f.intact() && e2ee_peers(&f.mesh)[0].public_key == public_key(&[3; 32]));
    assert_eq!(fs::read_to_string(&config_file).unwrap(), old);
    let rollback = Saved::load(&config_file).unwrap();
    assert!(rollback.tunnel == legacy && old.contains("legacy_setting=preserve"));
    TunnelPolicy::new(&rollback).unwrap().persist(&f.paths);
    assert_eq!(Saved::load(&config_file).unwrap().tunnel, rollback.bootstrap().unwrap().tunnel);
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn forced_enrollment_and_legacy_mesh_ownership_checks() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    f.mesh = lan::interface(&f.hub);
    wg::create_wireguard_link(&f.mesh).unwrap();
    let _scratch = Scratch(f.mesh.clone());
    let (old_config, old_key, foreign) = (fs::read(f.paths.config()).unwrap(), [7; 32], [99; 32]);
    crate::state::store_key(&f.paths.key(), &old_key).unwrap();
    wg::set_device(&f.mesh, &wg::DeviceSet { private_key: Some(foreign), ..Default::default() }).unwrap();
    assert!(!crate::tunnel::remove_owned(&f.mesh, public_key(&old_key)).unwrap() && wg::link_index(&f.mesh).is_some());

    let args = crate::cli::Args::parse(
        [
            "up",
            "--force",
            "--server",
            "test",
            "--token",
            "test",
            "--interface",
            &f.hub,
            "--config-dir",
            f.paths.config_dir.to_str().unwrap(),
        ]
        .into_iter()
        .map(str::to_owned),
    )
    .unwrap();
    assert!(crate::up::prepare_replacement(&args).is_err());
    assert_eq!(wg::get_device(&f.hub).unwrap().public_key, Some(public_key(&old_key)));
    assert_eq!(wg::get_device(&f.mesh).unwrap().public_key, Some(public_key(&foreign)));
    assert_eq!(
        (fs::read(f.paths.config()).unwrap(), crate::state::load_key(&f.paths.key()).unwrap()),
        (old_config.clone(), old_key)
    );

    wg::set_device(&f.mesh, &wg::DeviceSet { private_key: Some(old_key), ..Default::default() }).unwrap();
    assert!(crate::tunnel::remove_owned(&f.mesh, public_key(&old_key)).unwrap() && wg::link_index(&f.mesh).is_none());

    wg::create_wireguard_link(&f.mesh).unwrap();
    wg::set_device(&f.mesh, &wg::DeviceSet { private_key: Some(old_key), ..Default::default() }).unwrap();
    crate::up::prepare_replacement(&args).unwrap();
    assert!(wg::link_index(&f.hub).is_none() && wg::link_index(&f.mesh).is_none());
    assert_eq!(
        (fs::read(f.paths.config()).unwrap(), crate::state::load_key(&f.paths.key()).unwrap()),
        (old_config, old_key)
    );

    fs::write(f.paths.key(), "corrupt").unwrap();
    assert!(crate::up::prepare_replacement(&args).is_err());
    fs::remove_file(f.paths.key()).unwrap();
    assert!(crate::up::prepare_replacement(&args).is_err());
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn host_routes_beat_overlapping_lan_subnets_and_detect_source_drift() {
    let _guard = NETWORK.lock().unwrap();
    let (mut f, lan_name, source, control_ip, peer_a, peer_b) = Fixture::lan_overlap();
    let hub = f.hub.clone();
    let hub_key = public_key(&[2; 32]);

    f.apply();
    assert_eq!(host_routes(&hub), BTreeMap::from([(control_ip, Some(source))]));
    assert!(routes_to(&hub, control_ip) && !routes_to(&hub, peer_a) && routes_to(&lan_name, peer_a));

    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert_eq!(
        host_routes(&hub),
        BTreeMap::from([(control_ip, Some(source)), (peer_a, Some(source)), (peer_b, Some(source))])
    );
    assert!(routes_to(&hub, control_ip) && routes_to(&hub, peer_a) && routes_to(&hub, peer_b) && f.intact());

    // Matching preferred source stays intact without reconfiguring device; wrong source triggers repair.
    let marker: SocketAddr = "127.0.0.1:51829".parse().unwrap();
    wg::set_device(
        &hub,
        &wg::DeviceSet {
            peers: vec![wg::PeerSet { public_key: hub_key, endpoint: Some(marker), ..Default::default() }],
            ..Default::default()
        },
    )
    .unwrap();
    assert!(f.intact());
    f.accept(None, Lease::from_poll_start());
    assert_eq!(
        wg::get_device(&hub).unwrap().peers.iter().find(|p| p.public_key == hub_key).unwrap().endpoint,
        Some(marker)
    );

    let wrong_src = Ipv4Addr::new(10, 77, 1, 2);
    ip(&[
        "route",
        "replace",
        &format!("{control_ip}/32"),
        "dev",
        &hub,
        "src",
        &wrong_src.to_string(),
        "proto",
        "static",
        "scope",
        "link",
    ]);
    assert_eq!(host_routes(&hub).get(&control_ip), Some(&Some(wrong_src)));
    assert!(!f.intact());
    f.accept(None, Lease::from_poll_start());
    assert!(f.intact() && host_routes(&hub).get(&control_ip) == Some(&Some(source)));
    assert_eq!(
        wg::get_device(&hub).unwrap().peers.iter().find(|p| p.public_key == hub_key).unwrap().endpoint,
        Some("127.0.0.1:51820".parse().unwrap())
    );

    // Missing host route falls back to LAN and fails intact().
    wg::set_route(&hub, wg::AllowedIp { addr: peer_a.into(), cidr: 32 }, source.into(), false).unwrap();
    assert!(!routes_to(&hub, peer_a) && routes_to(&lan_name, peer_a) && !f.intact());
    f.accept(None, Lease::from_poll_start());
    assert!(f.intact() && routes_to(&hub, peer_a));

    // Dropping a peer removes its stale /32 host route.
    f.live.version += 1;
    f.live.relay.as_mut().unwrap().peers = vec![peer(3, "", &format!("{peer_a}/32"))];
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert_eq!(host_routes(&hub), BTreeMap::from([(control_ip, Some(source)), (peer_a, Some(source))]));
    assert!(routes_to(&hub, peer_a) && !routes_to(&hub, peer_b) && routes_to(&lan_name, peer_b));

    // Lease expiry withdraws the E2EE peer key while keeping /32 host routes pinned to fail closed.
    f.accept(None, Lease::for_duration(Duration::from_millis(150)));
    wait_until_withdrawn(&hub);
    assert_eq!(host_routes(&hub), BTreeMap::from([(control_ip, Some(source)), (peer_a, Some(source))]));
    assert!(routes_to(&hub, peer_a) && !routes_to(&lan_name, peer_a));
    let outbound = UdpSocket::bind((source, 0)).unwrap();
    assert_eq!(outbound.send_to(b"expired lease", (peer_a, 9)).unwrap_err().raw_os_error(), Some(libc::ENOKEY));
    assert!(f.intact());
    f.accept(None, Lease::from_poll_start());
    assert_eq!(wg::get_device(&hub).unwrap().peers.len(), 2);

    // Restriction removes E2EE peer /32 routes while keeping the hub control /32 route.
    f.restrict();
    assert!(f.intact() && host_routes(&hub) == BTreeMap::from([(control_ip, Some(source))]));
    assert!(routes_to(&hub, control_ip) && !routes_to(&hub, peer_a) && routes_to(&lan_name, peer_a));
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn multi_gateway_subnet_routes_opt_out_and_local_conflict_reconcile_in_kernel() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    let local_lan = format!("gl{}", &f.hub[5..]);
    let _lan_link = Scratch::dummy(&local_lan, "198.51.100.1/24");

    let (gw1_ip, gw2_ip) = (Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 11));
    let (ext_ok_1, ext_ok_2, ext_conflict): (wg::AllowedIp, wg::AllowedIp, wg::AllowedIp) =
        ("203.0.113.0/25".parse().unwrap(), "203.0.113.128/25".parse().unwrap(), "198.51.100.0/24".parse().unwrap());
    f.live.version += 1;
    f.live.relay.as_mut().unwrap().peers = vec![
        PeerConfig {
            public_key: codec::encode_key(&public_key(&[10; 32])),
            endpoint: String::new(),
            allowed_ips: vec![format!("{gw1_ip}/32"), ext_ok_1.to_string(), ext_conflict.to_string()],
            keepalive: 0,
        },
        PeerConfig {
            public_key: codec::encode_key(&public_key(&[11; 32])),
            endpoint: String::new(),
            allowed_ips: vec![format!("{gw2_ip}/32"), ext_ok_2.to_string()],
            keepalive: 0,
        },
    ];
    f.accept(Some(f.live.clone()), Lease::from_poll_start());

    let routes = wg::routes(&f.mesh).unwrap();
    assert_eq!((routes.get(&ext_ok_1), routes.get(&ext_ok_2)), (Some(&Some(LOCAL)), Some(&Some(LOCAL))));
    assert!(!routes.contains_key(&ext_conflict) && f.intact());
    assert!(routes_to(&f.mesh, Ipv4Addr::new(203, 0, 113, 5)) && routes_to(&f.mesh, Ipv4Addr::new(203, 0, 113, 200)));
    assert!(routes_to(&local_lan, Ipv4Addr::new(198, 51, 100, 9)));
    let gw1_peer = e2ee_peers(&f.mesh).into_iter().find(|p| p.public_key == public_key(&[10; 32])).unwrap();
    assert!(gw1_peer.allowed_ips.contains(&ext_ok_1) && !gw1_peer.allowed_ips.contains(&ext_conflict));

    wg::set_route(&f.mesh, ext_ok_1, LOCAL.into(), false).unwrap();
    assert!(!f.intact());
    f.accept(None, Lease::from_poll_start());
    assert!(f.intact() && wg::routes(&f.mesh).unwrap().get(&ext_ok_1) == Some(&Some(LOCAL)));

    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: false,
        accept_routes: false,
        manage_firewall: false,
        fwmark: 0,
        exit_node: false,
        use_exit: None,
    }));
    f.apply();
    let routes = wg::routes(&f.mesh).unwrap();
    assert!(!routes.contains_key(&ext_ok_1) && !routes.contains_key(&ext_ok_2));
    assert!(
        routes.contains_key(&wg::AllowedIp { addr: gw1_ip.into(), cidr: 32 })
            && routes.contains_key(&wg::AllowedIp { addr: gw2_ip.into(), cidr: 32 })
    );
    assert!(f.intact());
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn gateway_forwarding_nftables_and_fwmark_lifecycle() {
    let _guard = NETWORK.lock().unwrap();
    let orig_ip_forward = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap();
    let mut f = Fixture::new();

    // Pre-existing ip_forward=1 must not be turned off when gateway clears.
    fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n").unwrap();
    f.live.gateway_routes = vec![
        SubnetRoute { cidr: "203.0.113.0/25".parse().unwrap(), label: "Lab A".into() },
        SubnetRoute { cidr: "203.0.113.128/25".parse().unwrap(), label: "Lab B".into() },
    ];
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: true,
        accept_routes: true,
        manage_firewall: true,
        fwmark: 0,
        exit_node: false,
        use_exit: None,
    }));
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert!(f.intact() && has_gw_table());
    assert_eq!(fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{}/forwarding", f.mesh)).unwrap().trim(), "1");
    let post = Command::new("nft").args(["list", "chain", "inet", "warren_gw", "postrouting"]).output().unwrap();
    let post_text = String::from_utf8_lossy(&post.stdout);
    assert!(post.status.success() && post_text.contains("ip saddr 192.0.2.0/24") && !post_text.contains("iifname"));

    assert!(Command::new("nft").args(["delete", "table", "inet", "warren_gw"]).status().unwrap().success());
    assert!(!f.intact());
    f.accept(None, Lease::from_poll_start());
    assert!(f.intact() && has_gw_table());

    f.restrict();
    assert!(!has_gw_table());
    assert_eq!(fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{}/forwarding", f.mesh)).unwrap().trim(), "0");
    assert_eq!(fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap().trim(), "1");

    // Flipping ip_forward 0 -> 1 restores it to 0 on clear.
    fs::write("/proc/sys/net/ipv4/ip_forward", b"0\n").unwrap();
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert_eq!(fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap().trim(), "1");
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: false,
        accept_routes: true,
        manage_firewall: true,
        fwmark: 0,
        exit_node: false,
        use_exit: None,
    }));
    f.apply();
    assert_eq!(fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap().trim(), "0");
    assert!(!has_gw_table());

    // fwmark + manage_firewall=false reconciles fwmark without creating nftables rules.
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: true,
        accept_routes: false,
        manage_firewall: false,
        fwmark: 0x0020_0000,
        exit_node: false,
        use_exit: None,
    }));
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert!(f.intact() && wg::get_device(&f.mesh).unwrap().fwmark == 0x0020_0000 && !has_gw_table());
    assert_eq!(fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{}/forwarding", f.mesh)).unwrap().trim(), "1");

    wg::set_device(&f.mesh, &wg::DeviceSet { fwmark: Some(0), ..Default::default() }).unwrap();
    assert!(!f.intact());
    f.accept(None, Lease::from_poll_start());
    assert!(f.intact() && wg::get_device(&f.mesh).unwrap().fwmark == 0x0020_0000);

    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: true,
        accept_routes: false,
        manage_firewall: false,
        fwmark: 0,
        exit_node: false,
        use_exit: None,
    }));
    f.apply();
    assert!(wg::get_device(&f.mesh).unwrap().fwmark == 0 && f.intact() && !has_gw_table());

    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", orig_ip_forward);
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn exit_node_policy_routing_fail_closed_and_gateway_exit_nftables() {
    let _guard = NETWORK.lock().unwrap();
    let orig_ip_forward = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap();
    let mut f = Fixture::new();

    // 1. Client exit-node mode: active -> fail-closed -> off.
    f.live.exit_nodes = vec![ExitNode { overlay_ip: REMOTE, name: "home-exit".into() }];
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: false,
        accept_routes: true,
        manage_firewall: true,
        fwmark: 0,
        exit_node: false,
        use_exit: Some("home-exit".into()),
    }));
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert!(f.intact());
    assert_eq!(wg::get_device(&f.mesh).unwrap().fwmark, wg::DEFAULT_EXIT_FWMARK);
    let exit_peer = e2ee_peers(&f.mesh).into_iter().find(|p| p.public_key == public_key(&[3; 32])).unwrap();
    assert!(exit_peer.allowed_ips.contains(&"0.0.0.0/0".parse().unwrap()));
    assert!(wg::exit_routing_intact(
        wg::ExitRouteTarget::Interface { iface: &f.mesh, source: LOCAL },
        wg::DEFAULT_EXIT_FWMARK
    ));

    // Tampering with IPv6 leak-block route or IPv6 FIB rule fails exit_routing_intact and heals on reconcile.
    if Command::new("ip")
        .args(["-6", "route", "show", "table", "51820"])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("unreachable"))
    {
        ip(&["-6", "route", "del", "unreachable", "default", "table", "51820"]);
        assert!(!wg::exit_routing_intact(
            wg::ExitRouteTarget::Interface { iface: &f.mesh, source: LOCAL },
            wg::DEFAULT_EXIT_FWMARK
        ));
        assert!(!f.intact());
        f.accept(None, Lease::from_poll_start());
        assert!(f.intact());

        ip(&["-6", "rule", "del", "pref", "5210"]);
        assert!(!wg::exit_routing_intact(
            wg::ExitRouteTarget::Interface { iface: &f.mesh, source: LOCAL },
            wg::DEFAULT_EXIT_FWMARK
        ));
        assert!(!f.intact());
        f.accept(None, Lease::from_poll_start());
        assert!(f.intact());
    }

    // Removing the exit node from server config transitions to fail-closed (RTN_UNREACHABLE in table 51820).
    f.live.version += 1;
    f.live.exit_nodes.clear();
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert!(f.intact());
    assert!(wg::exit_routing_intact(wg::ExitRouteTarget::FailClosed, wg::DEFAULT_EXIT_FWMARK));
    let peer_after = e2ee_peers(&f.mesh).into_iter().find(|p| p.public_key == public_key(&[3; 32])).unwrap();
    assert!(!peer_after.allowed_ips.contains(&"0.0.0.0/0".parse().unwrap()));

    // Clearing use_exit removes policy rules and table 51820 routes and restores fwmark=0.
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: false,
        accept_routes: true,
        manage_firewall: true,
        fwmark: 0,
        exit_node: false,
        use_exit: None,
    }));
    f.apply();
    assert!(f.intact() && wg::get_device(&f.mesh).unwrap().fwmark == 0);
    assert!(!wg::exit_routing_intact(wg::ExitRouteTarget::FailClosed, wg::DEFAULT_EXIT_FWMARK));

    // 2. Gateway exit-node mode (exit_node=true + exit_self=true) installs MSS clamping + internet NAT.
    f.live.version += 1;
    f.live.exit_self = true;
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: false,
        accept_routes: true,
        manage_firewall: true,
        fwmark: 0,
        exit_node: true,
        use_exit: None,
    }));
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert!(f.intact() && has_gw_table());
    let tbl = Command::new("nft").args(["list", "table", "inet", "warren_gw"]).output().unwrap();
    let tbl_text = String::from_utf8_lossy(&tbl.stdout);
    assert!(tbl.status.success() && tbl_text.contains("maxseg") && tbl_text.contains("masquerade"));

    // Disabling exit_self tears down the exit nftables rules cleanly.
    f.live.version += 1;
    f.live.exit_self = false;
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert!(f.intact() && !has_gw_table());

    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", orig_ip_forward);
}
