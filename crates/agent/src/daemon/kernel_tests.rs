//! Exercise the daemon's policy transitions against real kernel WireGuard devices.

#![allow(clippy::unwrap_used, reason = "a failed kernel fixture operation must fail the test")]

use super::{AgentConfig, Duration, Instant, Lease, Paths, Proxy, RoutingPolicy, Saved, TunnelPolicy, lan, poll};
use crate::state::{public_key, random_bytes};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::Mutex;
use std::{fs, thread};
use warren_proto::{PeerConfig, RelayConfig, UpdateChannel::Release, codec};
use warren_wgctl as wg;

pub(crate) static NETWORK: Mutex<()> = Mutex::new(());
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

fn ip(args: &[&str]) {
    let output = Command::new("ip").args(args).output().unwrap();
    assert!(output.status.success(), "ip {args:?}: {}", String::from_utf8_lossy(&output.stderr));
}

fn routes_to(iface: &str, destination: Ipv4Addr) -> bool {
    let output = Command::new("ip").args(["-o", "route", "get", &destination.to_string()]).output().unwrap();
    output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|pair| pair == ["dev", iface])
}

struct Scratch(String);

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
}

impl Fixture {
    fn new() -> Self {
        let hub = format!("wtest{}", codec::hex_encode(&random_bytes::<4>().unwrap()));
        let mesh = hub.clone();
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        let control = TcpListener::bind("127.0.0.1:0").unwrap();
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
        let mut legacy = live.clone();
        legacy.relay = None;
        let initial = Saved { interface: hub.clone(), server: "test".into(), mtu: 1420, tunnel: legacy };
        let dir = std::env::temp_dir().join(&hub);
        let paths = Paths { config_dir: dir.join("etc"), run_dir: dir.join("run") };
        initial.store(&paths.config()).unwrap();
        let policy = TunnelPolicy::new(&Saved::load(&paths.config()).unwrap()).unwrap();
        let mut f = Self { policy, proxy: Proxy::start().unwrap(), paths, hub, mesh, live, control, _relay: relay };
        f.policy.apply(&[7; 32], &f.proxy).unwrap();
        f
    }

    fn accept(&mut self, config: Option<AgentConfig>, lease: Lease) {
        self.policy.accept(config, lease, &[7; 32], &self.proxy).unwrap();
    }

    fn poll_after(&mut self, status: &str, body: &str, before_reply: impl FnOnce() + Send) -> Lease {
        let listener = &self.control;
        let (lease, config) = thread::scope(|scope| {
            scope.spawn(|| reply(listener, status, body, before_reply));
            poll(&self.policy.desired, 0, Release, None, self.policy.routing.gateway, &self.proxy).unwrap()
        });
        self.accept(config, lease);
        lease
    }

    fn poll_with(&mut self, status: &str, body: &str, f: impl FnOnce(&TunnelPolicy, &Proxy) + Send) -> Lease {
        let (listener, policy, proxy) = (&self.control, &self.policy, &self.proxy);
        let (lease, config) = thread::scope(|s| {
            s.spawn(|| reply(listener, status, body, || f(policy, proxy)));
            poll(&policy.desired, 0, Release, None, policy.routing.gateway, proxy).unwrap()
        });
        self.accept(config, lease);
        lease
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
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
        assert!(crate::relay::status_paths(&expired).next().is_none());
        assert!(routes_to(&mesh, REMOTE));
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
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].public_key, public_key(&[4; 32]));
    assert!(wg::host_routes(&mesh).unwrap().contains_key(&"192.0.2.4".parse().unwrap()));
    assert!(!wg::host_routes(&mesh).unwrap().contains_key(&REMOTE));

    // A changed reply which outlives its request-start deadline can pin routes only.
    f.accept(Some(f.live.clone()), Lease::for_duration(Duration::ZERO));
    assert!(e2ee_peers(&mesh).is_empty());
    assert!(routes_to(&mesh, "192.0.2.4".parse().unwrap()));
    f.poll_after("304 Not Modified", "", || {});
    assert_eq!(e2ee_peers(&mesh)[0].public_key, public_key(&[4; 32]));
}

/// After verifying the production watchdog removed the key, deliver a genuine
/// kernel-generated initiation to the device's non-loopback UDP address.
fn check_closed_listener(mesh: &str) {
    let device = wg::get_device(mesh).unwrap();
    assert!(e2ee_peers(mesh).is_empty());
    let iface = format!("wt{}", codec::hex_encode(&random_bytes::<4>().unwrap()));
    wg::create_wireguard_link(&iface).unwrap();
    let scratch = Scratch(iface);
    let underlay = Ipv4Addr::new(198, 51, 100, 198);
    wg::ensure_address(&scratch.0, format!("{underlay}/32").parse().unwrap(), 1420).unwrap();
    let probe = UdpSocket::bind((underlay, 0)).unwrap();
    let set = wg::DeviceSet {
        private_key: Some([3; 32]),
        peers: vec![wg::PeerSet {
            public_key: device.public_key.unwrap(),
            endpoint: Some(probe.local_addr().unwrap()),
            keepalive: Some(1),
            ..Default::default()
        }],
        ..Default::default()
    };
    wg::set_device(&scratch.0, &set).unwrap();
    probe.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut initiation = [0; 148];
    assert_eq!(probe.recv(&mut initiation).unwrap(), initiation.len());
    assert_eq!(initiation[..4], [1, 0, 0, 0]);
    let listener: SocketAddr = (underlay, device.listen_port).into();
    probe.connect(listener).unwrap();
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
    let expected: BTreeMap<_, _> = [(REMOTE, Some(LOCAL)), (second, Some(LOCAL))].into_iter().collect();
    assert_eq!(mesh.host_routes().unwrap(), expected);
    f.poll_with("304 Not Modified", "", |policy, proxy| {
        ip(&["link", "set", mesh.name(), "down"]);
        ip(&["link", "set", mesh.name(), "up"]);
        assert_eq!(wg::link_index(mesh.name()), Some(mesh.index()));
        let device = wg::get_device(mesh.name()).unwrap();
        assert_eq!(device.public_key, Some(public_key(&[7; 32])));
        assert_eq!(device.peers.len(), 3);
        assert!(mesh.host_routes().unwrap().is_empty());
        assert!(!policy.intact(proxy));
    });
    assert!(f.policy.intact(&f.proxy));
    assert_eq!(mesh.host_routes().unwrap(), expected);

    // A covering route picks the right interface but does not pin the second peer.
    mesh.host_route(second.into(), LOCAL.into(), false).unwrap();
    ip(&["route", "add", "192.0.2.0/29", "dev", mesh.name()]);
    assert!(routes_to(mesh.name(), second));
    assert!(!f.policy.intact(&f.proxy));
    f.poll_after("304 Not Modified", "", || {});
    assert_eq!(mesh.host_routes().unwrap(), expected);

    f.poll_after("304 Not Modified", "", || {
        ip(&["link", "set", mesh.name(), "mtu", "1200"]);
        assert_eq!(mesh.network_state().unwrap().mtu, 1200);
    });
    assert_eq!(mesh.network_state().unwrap().mtu, warren_proto::relay::MTU);
    assert!(f.policy.intact(&f.proxy));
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
    verified.host_route(REMOTE.into(), local.addr, true).unwrap();
    let actual = wg::network_state(&renamed).unwrap();
    assert!(actual.up && actual.mtu == 1340 && actual.addresses == [local]);
    assert!(routes_to(&renamed, REMOTE));
    assert!(foreign.host_routes().unwrap().is_empty());
    verified.host_route(REMOTE.into(), local.addr, false).unwrap();
    assert!(verified.host_routes().unwrap().is_empty());

    wg::delete_link(&renamed).unwrap();
    assert!(verified.ensure_addresses(&[local], 1280).is_err());
    assert!(verified.host_route(REMOTE.into(), local.addr, true).is_err());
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
    assert!(!f.policy.intact(&f.proxy));
    f.poll_after("304 Not Modified", "", || {});
    assert!(f.policy.intact(&f.proxy) && routes_to(&f.mesh, REMOTE));
    wg::set_device(&f.mesh, &wg::DeviceSet { replace_peers: true, ..Default::default() }).unwrap();
    assert!(!f.policy.intact(&f.proxy));
    f.poll_after("304 Not Modified", "", || {});
    assert_eq!(e2ee_peers(&f.mesh).len(), 1);

    wg::delete_link(&f.mesh).unwrap();
    f.policy.desired.tunnel.relay.as_mut().unwrap().peers.push(peer(4, "", "192.0.2.0/24"));
    assert!(f.policy.apply(&[7; 32], &f.proxy).is_err());
    assert!(!f.policy.applied && wg::link_index(&f.mesh).is_none());
    f.policy.desired.tunnel.relay.as_mut().unwrap().peers.pop();
    f.policy.apply(&[7; 32], &f.proxy).unwrap();

    let renamed = format!("old{}", &f.hub[5..]);
    assert!(Command::new("ip").args(["link", "set", &f.hub, "down"]).status().unwrap().success());
    assert!(Command::new("ip").args(["link", "set", &f.hub, "name", &renamed]).status().unwrap().success());
    assert!(Command::new("ip").args(["link", "add", &f.hub, "type", "dummy"]).status().unwrap().success());
    let foreign = wg::link_index(&f.hub).unwrap();
    f.policy.restrict(&[7; 32], &f.proxy);
    assert!(!f.policy.applied && f.policy.desired.tunnel.relay.is_none());
    assert_eq!(wg::link_index(&f.hub), Some(foreign));
    assert!(wg::link_index(&renamed).is_none());
    wg::delete_link(&f.hub).unwrap();
    f.policy.apply(&[7; 32], &f.proxy).unwrap();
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
    f.policy.accept(Some(f.live.clone()), Lease::from_poll_start(), &[7; 32], &f.proxy).unwrap();
    f.policy.persist(&bad_paths);
    assert!(f.policy.applied && f.policy.pending_store);
    assert_eq!(e2ee_peers(&f.mesh).len(), 1);
    f.policy.persist(&f.paths);
    let saved = Saved::load(&f.paths.config()).unwrap();
    assert!(!f.policy.pending_store && saved.tunnel.name == "renamed");
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn trial_requires_applied_live_policy_and_keeps_the_rollback_config() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    let mut legacy = f.live.clone();
    legacy.relay = None;
    let mut kv = legacy.to_kv();
    kv.push("server", "test");
    kv.push("interface", &f.hub);
    kv.push("e2ee_required", "0");
    kv.push("legacy_setting", "preserve");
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

    let verify = |policy: &mut TunnelPolicy, paths, replies: &[(&str, &str)]| {
        thread::scope(|scope| {
            scope.spawn(|| {
                for (status, body) in replies {
                    reply(&f.control, status, body, || {});
                }
            });
            policy.verify_trial(paths, &[7; 32], &f.proxy, None)
        })
    };
    assert!(verify(&mut f.policy, &f.paths, &[("204 No Content", "")]).is_err());
    assert!(verify(&mut f.policy, &f.paths, &[("304 Not Modified", "")]).is_err());
    let plaintext = legacy.to_kv().encode();
    assert!(verify(&mut f.policy, &f.paths, &[("200 OK", plaintext.as_str())]).is_err());
    assert_eq!(fs::read_to_string(&config_file).unwrap(), old);

    let mut broken = f.live.clone();
    broken.peers.clear();
    assert!(matches!(
        verify(&mut f.policy, &f.paths, &[("200 OK", &broken.to_kv().encode())]),
        Err(crate::error::Error::InvalidConfig("cannot resolve relay host"))
    ));
    assert_eq!(fs::read_to_string(&config_file).unwrap(), old);
    assert!(e2ee_peers(&f.mesh).is_empty());

    let encrypted = f.live.to_kv().encode();
    f.policy = TunnelPolicy::new(&Saved::load(&config_file).unwrap()).unwrap();
    verify(&mut f.policy, &f.paths, &[("200 OK", encrypted.as_str())]).unwrap();
    assert!(f.policy.intact(&f.proxy));
    assert_eq!(e2ee_peers(&f.mesh)[0].public_key, public_key(&[3; 32]));
    assert_eq!(fs::read_to_string(&config_file).unwrap(), old);
    let rollback = Saved::load(&config_file).unwrap();
    assert_eq!(rollback.tunnel, legacy);
    assert!(fs::read_to_string(&config_file).unwrap().contains("legacy_setting=preserve"));
    // Only the installed worker migrates the old peer routes to a control-only bootstrap.
    TunnelPolicy::new(&rollback).unwrap().persist(&f.paths);
    let committed = Saved::load(&config_file).unwrap();
    assert_eq!(committed.tunnel, rollback.bootstrap().unwrap().tunnel);
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn forced_enrollment_verifies_both_interfaces_before_removing_either() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    f.mesh = lan::interface(&f.hub);
    wg::create_wireguard_link(&f.mesh).unwrap();
    let _scratch = Scratch(f.mesh.clone());
    let old_config = fs::read(f.paths.config()).unwrap();
    let old_key = [7; 32];
    crate::state::store_key(&f.paths.key(), &old_key).unwrap();
    let foreign = [99; 32];
    wg::set_device(&f.mesh, &wg::DeviceSet { private_key: Some(foreign), ..Default::default() }).unwrap();
    let config_dir = f.paths.config_dir.to_str().unwrap();
    let args = crate::cli::Args::parse(
        ["up", "--force", "--server", "test", "--token", "test", "--interface", &f.hub, "--config-dir", config_dir]
            .into_iter()
            .map(str::to_owned),
    )
    .unwrap();
    assert!(crate::up::prepare_replacement(&args).is_err());
    assert_eq!(wg::get_device(&f.hub).unwrap().public_key, Some(public_key(&old_key)));
    assert_eq!(wg::get_device(&f.mesh).unwrap().public_key, Some(public_key(&foreign)));
    assert_eq!(fs::read(f.paths.config()).unwrap(), old_config);
    assert_eq!(crate::state::load_key(&f.paths.key()).unwrap(), old_key);

    wg::set_device(&f.mesh, &wg::DeviceSet { private_key: Some(old_key), ..Default::default() }).unwrap();
    crate::up::prepare_replacement(&args).unwrap();
    assert!(wg::link_index(&f.hub).is_none());
    assert!(wg::link_index(&f.mesh).is_none());
    assert_eq!(fs::read(f.paths.config()).unwrap(), old_config);
    assert_eq!(crate::state::load_key(&f.paths.key()).unwrap(), old_key);

    fs::write(f.paths.key(), "corrupt").unwrap();
    assert!(crate::up::prepare_replacement(&args).is_err());
    fs::remove_file(f.paths.key()).unwrap();
    assert!(crate::up::prepare_replacement(&args).is_err());
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn upgrade_removes_stale_legacy_mesh_interface_only_when_owned() {
    let _guard = NETWORK.lock().unwrap();
    let f = Fixture::new();
    let legacy_mesh = lan::interface(&f.hub);
    let own_key = [7; 32];
    let foreign_key = [99; 32];
    wg::create_wireguard_link(&legacy_mesh).unwrap();
    let _scratch = Scratch(legacy_mesh.clone());
    wg::set_device(&legacy_mesh, &wg::DeviceSet { private_key: Some(foreign_key), ..Default::default() }).unwrap();
    assert!(!crate::tunnel::remove_owned(&legacy_mesh, public_key(&own_key)).unwrap());
    assert!(wg::link_index(&legacy_mesh).is_some());

    wg::set_device(&legacy_mesh, &wg::DeviceSet { private_key: Some(own_key), ..Default::default() }).unwrap();
    assert!(crate::tunnel::remove_owned(&legacy_mesh, public_key(&own_key)).unwrap());
    assert!(wg::link_index(&legacy_mesh).is_none());
}

struct LanOverlap {
    policy: TunnelPolicy,
    proxy: Proxy,
    dir: std::path::PathBuf,
    hub: String,
    lan: String,
    _lan_link: Scratch,
    _relay: UdpSocket,
    live: AgentConfig,
    source: Ipv4Addr,
    control_ip: Ipv4Addr,
    peer_a: Ipv4Addr,
    peer_b: Ipv4Addr,
}

impl Drop for LanOverlap {
    fn drop(&mut self) {
        let _ = self.proxy.clear();
        let _ = self.policy.interfaces.remove();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn lan_overlap_fixture() -> LanOverlap {
    let hub = format!("wtest{}", codec::hex_encode(&random_bytes::<4>().unwrap()));
    let lan = format!("lan{}", &hub[5..]);
    ip(&["link", "add", &lan, "type", "dummy"]);
    let lan_link = Scratch(lan.clone());
    ip(&["link", "set", &lan, "up"]);
    ip(&["address", "add", "10.77.1.2/24", "dev", &lan]);

    let source = Ipv4Addr::new(10, 77, 0, 2);
    let control_ip = Ipv4Addr::new(10, 77, 0, 1);
    let peer_a = Ipv4Addr::new(10, 77, 1, 3);
    let peer_b = Ipv4Addr::new(10, 77, 1, 4);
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
    let mut legacy = live.clone();
    legacy.relay = None;
    let initial = Saved { interface: hub.clone(), server: "test".into(), mtu: 1420, tunnel: legacy };
    let dir = std::env::temp_dir().join(&hub);
    let paths = Paths { config_dir: dir.join("etc"), run_dir: dir.join("run") };
    initial.store(&paths.config()).unwrap();

    LanOverlap {
        policy: TunnelPolicy::new(&Saved::load(&paths.config()).unwrap()).unwrap(),
        proxy: Proxy::start().unwrap(),
        dir,
        hub,
        lan,
        _lan_link: lan_link,
        _relay: relay,
        live,
        source,
        control_ip,
        peer_a,
        peer_b,
    }
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn host_routes_beat_overlapping_lan_subnets_and_track_peer_changes() {
    let _guard = NETWORK.lock().unwrap();
    let mut c = lan_overlap_fixture();
    let (hub, lan_name) = (c.hub.clone(), c.lan.clone());
    let (source, control_ip, peer_a, peer_b) = (c.source, c.control_ip, c.peer_a, c.peer_b);

    c.policy.apply(&[7; 32], &c.proxy).unwrap();
    assert_eq!(wg::host_routes(&hub).unwrap(), BTreeMap::from([(control_ip, Some(source))]));
    assert!(routes_to(&hub, control_ip));
    assert!(!routes_to(&hub, peer_a));
    assert!(routes_to(&lan_name, peer_a));

    c.policy.accept(Some(c.live.clone()), Lease::from_poll_start(), &[7; 32], &c.proxy).unwrap();
    assert_eq!(
        wg::host_routes(&hub).unwrap(),
        BTreeMap::from([(control_ip, Some(source)), (peer_a, Some(source)), (peer_b, Some(source))])
    );
    assert!(routes_to(&hub, control_ip));
    assert!(routes_to(&hub, peer_a));
    assert!(routes_to(&hub, peer_b));
    assert!(c.policy.intact(&c.proxy));

    // A missing host route causes peer traffic to fall back to the LAN /24 and fails intact().
    wg::host_route(&hub, peer_a.into(), source.into(), false).unwrap();
    assert!(!routes_to(&hub, peer_a));
    assert!(routes_to(&lan_name, peer_a));
    assert!(!c.policy.intact(&c.proxy));
    c.policy.accept(None, Lease::from_poll_start(), &[7; 32], &c.proxy).unwrap();
    assert!(c.policy.intact(&c.proxy));
    assert!(routes_to(&hub, peer_a));

    // Dropping a peer removes its stale /32 host route.
    c.live.version += 1;
    c.live.relay.as_mut().unwrap().peers = vec![peer(3, "", &format!("{peer_a}/32"))];
    c.policy.accept(Some(c.live.clone()), Lease::from_poll_start(), &[7; 32], &c.proxy).unwrap();
    assert_eq!(wg::host_routes(&hub).unwrap(), BTreeMap::from([(control_ip, Some(source)), (peer_a, Some(source))]));
    assert!(routes_to(&hub, control_ip));
    assert!(routes_to(&hub, peer_a));
    assert!(!routes_to(&hub, peer_b));
    assert!(routes_to(&lan_name, peer_b));

    // Lease expiry withdraws the E2EE peer key while keeping /32 host routes pinned to fail closed.
    c.policy.accept(None, Lease::for_duration(Duration::from_millis(150)), &[7; 32], &c.proxy).unwrap();
    wait_until_withdrawn(&hub);
    assert_eq!(wg::host_routes(&hub).unwrap(), BTreeMap::from([(control_ip, Some(source)), (peer_a, Some(source))]));
    assert!(routes_to(&hub, control_ip));
    assert!(routes_to(&hub, peer_a));
    assert!(!routes_to(&lan_name, peer_a));
    let outbound = UdpSocket::bind((source, 0)).unwrap();
    assert_eq!(outbound.send_to(b"expired lease", (peer_a, 9)).unwrap_err().raw_os_error(), Some(libc::ENOKEY));
    assert!(c.policy.intact(&c.proxy));
    c.policy.accept(None, Lease::from_poll_start(), &[7; 32], &c.proxy).unwrap();
    assert_eq!(wg::get_device(&hub).unwrap().peers.len(), 2);
    assert!(routes_to(&hub, peer_a));

    // Restriction removes E2EE peer /32 routes while keeping the hub control /32 route.
    c.policy.restrict(&[7; 32], &c.proxy);
    assert!(c.policy.intact(&c.proxy));
    assert_eq!(wg::host_routes(&hub).unwrap(), BTreeMap::from([(control_ip, Some(source))]));
    assert!(routes_to(&hub, control_ip));
    assert!(!routes_to(&hub, peer_a));
    assert!(routes_to(&lan_name, peer_a));
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn preferred_source_drift_triggers_repair_while_matching_source_stays_intact() {
    let _guard = NETWORK.lock().unwrap();
    let mut c = lan_overlap_fixture();
    let (hub, source, control_ip) = (c.hub.clone(), c.source, c.control_ip);
    let hub_key = public_key(&[2; 32]);
    c.policy.apply(&[7; 32], &c.proxy).unwrap();
    c.policy.accept(Some(c.live.clone()), Lease::from_poll_start(), &[7; 32], &c.proxy).unwrap();

    // A matching preferred source stays intact without reconfiguring the device.
    let marker: SocketAddr = "127.0.0.1:51829".parse().unwrap();
    wg::set_device(
        &hub,
        &wg::DeviceSet {
            peers: vec![wg::PeerSet { public_key: hub_key, endpoint: Some(marker), ..Default::default() }],
            ..Default::default()
        },
    )
    .unwrap();
    assert!(c.policy.intact(&c.proxy));
    c.policy.accept(None, Lease::from_poll_start(), &[7; 32], &c.proxy).unwrap();
    assert_eq!(
        wg::get_device(&hub).unwrap().peers.iter().find(|p| p.public_key == hub_key).unwrap().endpoint,
        Some(marker)
    );

    // Replacing a managed /32 route with a wrong preferred source fails intact() and repair restores it.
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
    assert_eq!(wg::host_routes(&hub).unwrap().get(&control_ip), Some(&Some(wrong_src)));
    assert!(!c.policy.intact(&c.proxy));
    c.policy.accept(None, Lease::from_poll_start(), &[7; 32], &c.proxy).unwrap();
    assert!(c.policy.intact(&c.proxy));
    assert_eq!(wg::host_routes(&hub).unwrap().get(&control_ip), Some(&Some(source)));
    assert_eq!(
        wg::get_device(&hub).unwrap().peers.iter().find(|p| p.public_key == hub_key).unwrap().endpoint,
        Some("127.0.0.1:51820".parse().unwrap())
    );
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn multi_gateway_subnet_routes_opt_out_and_local_conflict_reconcile_in_kernel() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    let local_lan = format!("gl{}", &f.hub[5..]);
    ip(&["link", "add", &local_lan, "type", "dummy"]);
    let _lan_link = Scratch(local_lan.clone());
    ip(&["link", "set", &local_lan, "up"]);
    ip(&["address", "add", "198.51.100.1/24", "dev", &local_lan]);

    let gw1_ip = Ipv4Addr::new(192, 0, 2, 10);
    let gw2_ip = Ipv4Addr::new(192, 0, 2, 11);
    let ext_ok_1: wg::AllowedIp = "203.0.113.0/25".parse().unwrap();
    let ext_ok_2: wg::AllowedIp = "203.0.113.128/25".parse().unwrap();
    let ext_conflict: wg::AllowedIp = "198.51.100.0/24".parse().unwrap();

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
    assert_eq!(routes.get(&ext_ok_1), Some(&Some(LOCAL)));
    assert_eq!(routes.get(&ext_ok_2), Some(&Some(LOCAL)));
    assert!(!routes.contains_key(&ext_conflict));
    assert!(routes_to(&f.mesh, Ipv4Addr::new(203, 0, 113, 5)));
    assert!(routes_to(&f.mesh, Ipv4Addr::new(203, 0, 113, 200)));
    assert!(routes_to(&local_lan, Ipv4Addr::new(198, 51, 100, 9)));
    assert!(f.policy.intact(&f.proxy));

    let gw1_peer = e2ee_peers(&f.mesh).into_iter().find(|p| p.public_key == public_key(&[10; 32])).unwrap();
    assert!(gw1_peer.allowed_ips.contains(&ext_ok_1));
    assert!(!gw1_peer.allowed_ips.contains(&ext_conflict));

    // Removing an external route externally fails intact() and poll repairs it.
    wg::set_route(&f.mesh, ext_ok_1, LOCAL.into(), false).unwrap();
    assert!(!f.policy.intact(&f.proxy));
    f.accept(None, Lease::from_poll_start());
    assert!(f.policy.intact(&f.proxy));
    assert_eq!(wg::routes(&f.mesh).unwrap().get(&ext_ok_1), Some(&Some(LOCAL)));

    // Local opt-out removes external subnet routes while keeping overlay /32 routes.
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: false,
        accept_routes: false,
        manage_firewall: false,
        fwmark: 0,
    }));
    f.policy.apply(&[7; 32], &f.proxy).unwrap();
    let routes = wg::routes(&f.mesh).unwrap();
    assert!(!routes.contains_key(&ext_ok_1));
    assert!(!routes.contains_key(&ext_ok_2));
    assert!(routes.contains_key(&wg::AllowedIp { addr: gw1_ip.into(), cidr: 32 }));
    assert!(routes.contains_key(&wg::AllowedIp { addr: gw2_ip.into(), cidr: 32 }));
    assert!(f.policy.intact(&f.proxy));
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn gateway_forwarding_and_nftables_lifecycle_preserves_preexisting_ip_forward() {
    let _guard = NETWORK.lock().unwrap();
    let orig_ip_forward = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap();
    let mut f = Fixture::new();

    let has_gw_table =
        || Command::new("nft").args(["list", "table", "inet", "warren_gw"]).output().unwrap().status.success();

    // Pre-existing ip_forward=1 must not be turned off when gateway clears.
    fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n").unwrap();
    f.live.gateway_routes = vec![
        warren_proto::SubnetRoute { cidr: "203.0.113.0/25".parse().unwrap(), label: "Lab A".into() },
        warren_proto::SubnetRoute { cidr: "203.0.113.128/25".parse().unwrap(), label: "Lab B".into() },
    ];
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: true,
        accept_routes: true,
        manage_firewall: true,
        fwmark: 0,
    }));
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert!(f.policy.intact(&f.proxy));
    assert_eq!(fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{}/forwarding", f.mesh)).unwrap().trim(), "1");
    assert!(has_gw_table());
    let postrouting = Command::new("nft").args(["list", "chain", "inet", "warren_gw", "postrouting"]).output().unwrap();
    assert!(postrouting.status.success());
    let postrouting_text = String::from_utf8_lossy(&postrouting.stdout);
    assert!(postrouting_text.contains("ip saddr 192.0.2.0/24"), "postrouting:\n{postrouting_text}");
    assert!(!postrouting_text.contains("iifname"), "postrouting:\n{postrouting_text}");

    // External deletion of table inet warren_gw is detected by intact() and repaired.
    assert!(Command::new("nft").args(["delete", "table", "inet", "warren_gw"]).status().unwrap().success());
    assert!(!f.policy.intact(&f.proxy));
    f.accept(None, Lease::from_poll_start());
    assert!(f.policy.intact(&f.proxy));
    assert!(has_gw_table());

    // restrict() tears down table inet warren_gw and interface forwarding, keeping pre-existing ip_forward=1.
    f.policy.restrict(&[7; 32], &f.proxy);
    assert!(!has_gw_table());
    assert_eq!(fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{}/forwarding", f.mesh)).unwrap().trim(), "0");
    assert_eq!(fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap().trim(), "1");

    // When Warren itself flips ip_forward 0 -> 1, clearing restores it to 0.
    fs::write("/proc/sys/net/ipv4/ip_forward", b"0\n").unwrap();
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert_eq!(fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap().trim(), "1");
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: false,
        accept_routes: true,
        manage_firewall: true,
        fwmark: 0,
    }));
    f.policy.apply(&[7; 32], &f.proxy).unwrap();
    assert_eq!(fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap().trim(), "0");
    assert!(!has_gw_table());

    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", orig_ip_forward);
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn fwmark_and_unmanaged_firewall_reconcile_without_touching_nftables() {
    let _guard = NETWORK.lock().unwrap();
    let orig_ip_forward = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap();
    let mut f = Fixture::new();

    let has_gw_table =
        || Command::new("nft").args(["list", "table", "inet", "warren_gw"]).output().unwrap().status.success();
    let _ = Command::new("nft").args(["delete", "table", "inet", "warren_gw"]).status();

    f.live.gateway_routes =
        vec![warren_proto::SubnetRoute { cidr: "203.0.113.0/25".parse().unwrap(), label: "Lab".into() }];
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: true,
        accept_routes: false,
        manage_firewall: false,
        fwmark: 0x0020_0000,
    }));
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert!(f.policy.intact(&f.proxy));
    assert_eq!(wg::get_device(&f.mesh).unwrap().fwmark, 0x0020_0000);
    assert!(!has_gw_table(), "manage_firewall=false must not create table inet warren_gw");
    assert_eq!(fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{}/forwarding", f.mesh)).unwrap().trim(), "1");

    // External fwmark drift is detected by intact() and restored on next reconcile.
    wg::set_device(&f.mesh, &wg::DeviceSet { fwmark: Some(0), ..Default::default() }).unwrap();
    assert!(!f.policy.intact(&f.proxy));
    f.accept(None, Lease::from_poll_start());
    assert!(f.policy.intact(&f.proxy));
    assert_eq!(wg::get_device(&f.mesh).unwrap().fwmark, 0x0020_0000);

    // Clearing fwmark via policy updates the kernel WG device to 0.
    assert!(f.policy.set_routing(RoutingPolicy {
        gateway: true,
        accept_routes: false,
        manage_firewall: false,
        fwmark: 0,
    }));
    f.policy.apply(&[7; 32], &f.proxy).unwrap();
    assert_eq!(wg::get_device(&f.mesh).unwrap().fwmark, 0);
    assert!(f.policy.intact(&f.proxy));
    assert!(!has_gw_table());

    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", orig_ip_forward);
}
