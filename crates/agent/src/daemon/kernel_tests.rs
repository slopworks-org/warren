//! Exercise the daemon's policy transitions against real kernel WireGuard devices.

#![allow(clippy::unwrap_used, reason = "a failed kernel fixture operation must fail the test")]

use super::{AgentConfig, Duration, Instant, Lease, Paths, Proxy, Saved, TunnelPolicy, lan, poll, wg};
use crate::state::{public_key, random_bytes};
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::Mutex;
use std::{fs, thread};
use warren_proto::{PeerConfig, RelayConfig, UpdateChannel::Release, codec};

static NETWORK: Mutex<()> = Mutex::new(());
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

fn ip(args: &[&str]) {
    let output = Command::new("ip").args(args).output().unwrap();
    assert!(output.status.success(), "ip {args:?}: {}", String::from_utf8_lossy(&output.stderr));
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
        let mesh = lan::interface(&hub);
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
                hub_ips: vec![],
                peers: vec![peer(3, "", &format!("{REMOTE}/32"))],
            }),
            ..Default::default()
        };
        let mut legacy = live.clone();
        legacy.relay = None;
        let initial =
            Saved { interface: hub.clone(), server: "test".into(), mtu: 1420, tunnel: legacy, e2ee_required: false };
        let dir = std::env::temp_dir().join(&hub);
        let paths = Paths { config_dir: dir.join("etc"), run_dir: dir.join("run") };
        initial.store(&paths.config()).unwrap();
        let policy = TunnelPolicy::new(&Saved::load(&paths.config()).unwrap()).unwrap();
        let mut f = Self { policy, proxy: Proxy::start().unwrap(), paths, hub, mesh, live, control, _relay: relay };
        f.policy.apply(&[7; 32], &f.proxy).unwrap();
        f
    }

    fn accept(&mut self, config: Option<AgentConfig>, lease: Lease) {
        self.policy.accept(config, lease, &self.paths, &[7; 32], &self.proxy).unwrap();
    }

    fn poll_after(&mut self, status: &str, body: &str, before_reply: impl FnOnce() + Send) -> Lease {
        let listener = &self.control;
        let (lease, config) = thread::scope(|scope| {
            scope.spawn(|| reply(listener, status, body, before_reply));
            poll(&self.policy.desired, 0, Release, None, &self.proxy).unwrap()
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

fn wait_until_withdrawn(mesh: &str) {
    let end = Instant::now() + Duration::from_secs(3);
    while !wg::get_device(mesh).unwrap().peers.is_empty() {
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
    assert_eq!(wg::get_device(&f.mesh).unwrap().peers[0].public_key, public_key(&[3; 32]));

    let short = || Lease::for_duration(Duration::from_millis(150));
    f.accept(None, short());
    let mut status = warren_proto::Kv::new();
    f.proxy.record_paths(&mut status);
    assert_eq!(crate::relay::status_paths(&status).next(), Some("192.0.2.3 relay"));
    let mesh = f.mesh.clone();
    let hub = f.hub.clone();
    let renewed = f.poll_after("304 Not Modified", "", || {
        wait_until_withdrawn(&mesh);
        assert!(crate::relay::status_paths(&status).next().is_none());
        assert!(wg::routes_to(&mesh, REMOTE.into()).unwrap());
        assert!(!wg::routes_to(&hub, REMOTE.into()).unwrap());
        let outbound = UdpSocket::bind((LOCAL, 0)).unwrap();
        assert_eq!(outbound.send_to(b"lease test", (REMOTE, 9)).unwrap_err().raw_os_error(), Some(libc::ENOKEY));
        check_closed_listener(&mesh);
    });
    assert!(renewed.remaining() + Duration::from_millis(200) < super::CONTROL_LEASE);
    assert_eq!(wg::get_device(&mesh).unwrap().peers[0].public_key, public_key(&[3; 32]));

    f.accept(None, short());
    f.live.version += 1;
    let changed = f.live.relay.as_mut().unwrap();
    changed.peers = vec![peer(4, "", "192.0.2.4/32")];
    changed.hub_ips.push(Ipv4Addr::new(192, 0, 2, 5));
    let body = f.live.to_kv().encode();
    thread::scope(|scope| {
        // Stall mesh configuration after the changed hub policy is visible.
        let hold = lan::lock();
        scope.spawn(|| f.poll_after("200 OK", &body, || wait_until_withdrawn(&mesh)));
        let marker = "192.0.2.5/32".parse().unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        while !wg::get_device(&hub).unwrap().peers[0].allowed_ips.contains(&marker) {
            assert!(Instant::now() < end, "changed policy must reach the hub");
            thread::sleep(Duration::from_millis(5));
        }
        assert!(wg::get_device(&mesh).unwrap().peers.is_empty(), "old keys stayed withdrawn throughout apply");
        drop(hold);
    });
    let dev = wg::get_device(&mesh).unwrap();
    assert_eq!(dev.peers.len(), 1);
    assert_eq!(dev.peers[0].public_key, public_key(&[4; 32]));
    assert!(wg::routes_to(&mesh, "192.0.2.4".parse().unwrap()).unwrap());
    assert!(!wg::routes_to(&mesh, REMOTE.into()).unwrap());

    // A changed reply which outlives its request-start deadline can pin routes only.
    f.accept(Some(f.live.clone()), Lease::for_duration(Duration::ZERO));
    assert!(wg::get_device(&mesh).unwrap().peers.is_empty());
    assert!(wg::routes_to(&mesh, "192.0.2.4".parse().unwrap()).unwrap());
    f.poll_after("304 Not Modified", "", || {});
    assert_eq!(wg::get_device(&mesh).unwrap().peers[0].public_key, public_key(&[4; 32]));
}

/// After verifying the production watchdog removed the key, deliver a genuine
/// kernel-generated initiation to the device's non-loopback UDP address.
fn check_closed_listener(mesh: &str) {
    let device = wg::get_device(mesh).unwrap();
    assert!(device.peers.is_empty());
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
    assert!(wg::get_device(mesh).unwrap().peers.is_empty());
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
    let expected = [REMOTE, second].into_iter().collect();
    assert_eq!(mesh.host_routes().unwrap(), expected);
    f.poll_after("304 Not Modified", "", || {
        ip(&["link", "set", mesh.name(), "down"]);
        ip(&["link", "set", mesh.name(), "up"]);
        assert_eq!(wg::link_index(mesh.name()), Some(mesh.index()));
        let device = wg::get_device(mesh.name()).unwrap();
        assert_eq!(device.public_key, Some(public_key(&[7; 32])));
        assert_eq!(device.peers.len(), 2);
        assert!(mesh.host_routes().unwrap().is_empty());
        assert!(!mesh.routes_to(REMOTE.into()).unwrap());
    });
    assert!(f.policy.intact(&f.proxy));
    assert_eq!(mesh.host_routes().unwrap(), expected);

    // A covering route picks the right interface but does not pin the second peer.
    mesh.host_route(second.into(), LOCAL.into(), false).unwrap();
    ip(&["route", "add", "192.0.2.0/29", "dev", mesh.name()]);
    assert!(mesh.routes_to(second.into()).unwrap());
    assert!(!f.policy.intact(&f.proxy));
    f.poll_after("304 Not Modified", "", || {});
    assert_eq!(mesh.host_routes().unwrap(), expected);

    let probe = wg::AllowedIp { addr: crate::mesh_probe::address(LOCAL).into(), cidr: 96 };
    mesh.del_address(probe).unwrap();
    assert_eq!(mesh.host_routes().unwrap(), expected);
    assert!(!f.policy.intact(&f.proxy));
    f.poll_after("304 Not Modified", "", || {});
    assert!(mesh.network_state().unwrap().addresses.contains(&probe));

    f.poll_after("304 Not Modified", "", || {
        ip(&["link", "set", mesh.name(), "mtu", "1200"]);
        let state = mesh.network_state().unwrap();
        assert_eq!(state.mtu, 1200);
        assert!(!state.addresses.contains(&probe));
    });
    let restored = mesh.network_state().unwrap();
    assert_eq!(restored.mtu, warren_proto::relay::MTU);
    assert!(restored.addresses.contains(&probe));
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
    verified.allow_asymmetric().unwrap();
    verified.host_route(REMOTE.into(), local.addr, true).unwrap();
    let actual = wg::network_state(&renamed).unwrap();
    assert!(actual.up && actual.mtu == 1340 && actual.addresses == [local]);
    assert!(wg::routes_to(&renamed, REMOTE.into()).unwrap());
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
    assert!(wg::routes_to(&f.mesh, REMOTE.into()).unwrap());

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
    assert!(f.policy.intact(&f.proxy) && wg::routes_to(&f.mesh, REMOTE.into()).unwrap());
    wg::set_device(&f.mesh, &wg::DeviceSet { replace_peers: true, ..Default::default() }).unwrap();
    assert!(!f.policy.intact(&f.proxy));
    f.poll_after("304 Not Modified", "", || {});
    assert_eq!(wg::get_device(&f.mesh).unwrap().peers.len(), 1);

    wg::delete_link(&f.mesh).unwrap();
    f.policy.desired.tunnel.lan_peers.push(peer(4, "", "192.0.2.0/24"));
    assert!(f.policy.apply(&[7; 32], &f.proxy).is_err());
    assert!(!f.policy.applied && wg::link_index(&f.mesh).is_none());
    f.policy.desired.tunnel.lan_peers.clear();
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
    assert!(wg::link_index(&f.mesh).is_none());
    wg::delete_link(&f.hub).unwrap();
    f.policy.apply(&[7; 32], &f.proxy).unwrap();
    assert!(wg::get_device(&f.mesh).unwrap().peers.is_empty());
    assert_eq!(wg::get_device(&f.hub).unwrap().peers[0].allowed_ips, ["127.0.0.1/32".parse().unwrap()]);
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn first_durable_encryption_write_precedes_forwarding_and_later_writes_can_retry() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    let bad_paths = Paths { config_dir: f.paths.config(), run_dir: f.paths.run_dir.clone() };
    assert!(f.policy.accept(Some(f.live.clone()), Lease::from_poll_start(), &bad_paths, &[7; 32], &f.proxy).is_err());
    f.policy.restrict(&[7; 32], &f.proxy);
    assert!(!Saved::load(&f.paths.config()).unwrap().e2ee_required);
    assert!(f.policy.desired.e2ee_required && f.policy.desired.tunnel.relay.is_none());
    let mut status = warren_proto::Kv::new();
    f.proxy.record_paths(&mut status);
    assert!(wg::get_device(&f.mesh).unwrap().peers.is_empty() && status.get("e2ee_path").is_none());
    assert_eq!(wg::get_device(&f.hub).unwrap().peers[0].allowed_ips, ["127.0.0.1/32".parse().unwrap()]);
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    assert!(Saved::load(&f.paths.config()).unwrap().e2ee_required);
    assert_eq!(wg::get_device(&f.mesh).unwrap().peers.len(), 1);

    f.live.name = "renamed".into();
    f.policy.accept(Some(f.live.clone()), Lease::from_poll_start(), &bad_paths, &[7; 32], &f.proxy).unwrap();
    f.policy.persist(&bad_paths);
    assert!(f.policy.applied && f.policy.pending_store);
    assert_eq!(wg::get_device(&f.mesh).unwrap().peers.len(), 1);
    f.policy.persist(&f.paths);
    let saved = Saved::load(&f.paths.config()).unwrap();
    assert!(!f.policy.pending_store && saved.e2ee_required && saved.tunnel.name == "renamed");
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn trial_requires_applied_live_policy_and_keeps_the_rollback_routes() {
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
    assert_eq!(fs::read_to_string(&config_file).unwrap(), old);
    let encrypted = f.live.to_kv().encode();
    let encrypted_reply = ("200 OK", encrypted.as_str());
    let plaintext = legacy.to_kv().encode();
    let legacy_reply = ("200 OK", plaintext.as_str());
    assert!(verify(&mut f.policy, &f.paths, &[encrypted_reply]).is_err());
    verify(&mut f.policy, &f.paths, &[legacy_reply]).unwrap();
    assert_eq!(fs::read_to_string(&config_file).unwrap(), old);
    assert!(wg::get_device(&f.mesh).unwrap().peers.is_empty());

    // The hub can already require encryption when an earlier worker lost the reply before saving its pin.
    let required = ("426 Upgrade Required", "");
    f.policy = TunnelPolicy::new(&Saved::load(&config_file).unwrap()).unwrap();
    let unwritable = Paths { config_dir: config_file.clone(), run_dir: f.paths.run_dir.clone() };
    assert!(verify(&mut f.policy, &unwritable, &[required, encrypted_reply]).is_err());
    assert_eq!(fs::read_to_string(&config_file).unwrap(), old);
    f.policy = TunnelPolicy::new(&Saved::load(&config_file).unwrap()).unwrap();
    let mut broken = f.live.clone();
    broken.peers.clear();
    assert!(matches!(
        verify(&mut f.policy, &f.paths, &[required, ("200 OK", &broken.to_kv().encode())]),
        Err(crate::error::Error::InvalidConfig("cannot resolve relay host"))
    ));
    let rollback = Saved::load(&config_file).unwrap();
    assert!(rollback.e2ee_required && rollback.tunnel == legacy);
    assert!(wg::get_device(&f.mesh).unwrap().peers.is_empty());
    f.policy = TunnelPolicy::new(&rollback).unwrap();
    assert!(verify(&mut f.policy, &f.paths, &[legacy_reply]).is_err());
    verify(&mut f.policy, &f.paths, &[encrypted_reply]).unwrap();
    assert!(f.policy.intact(&f.proxy));
    assert_eq!(wg::get_device(&f.mesh).unwrap().peers[0].public_key, public_key(&[3; 32]));
    let rollback = Saved::load(&config_file).unwrap();
    assert!(rollback.e2ee_required && rollback.tunnel == legacy);
    assert!(fs::read_to_string(&config_file).unwrap().contains("legacy_setting=preserve"));
    // Only the installed worker migrates the old peer routes to a control-only bootstrap.
    TunnelPolicy::new(&rollback).unwrap().persist(&f.paths);
    let committed = Saved::load(&config_file).unwrap();
    assert!(committed.e2ee_required && committed.tunnel == rollback.bootstrap().unwrap().tunnel);
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn ipv4_only_mesh_renews_its_peer_routes_without_the_legacy_probe_address() {
    let _guard = NETWORK.lock().unwrap();
    let mut f = Fixture::new();
    let mesh = wg::Interface::lookup(&f.mesh).unwrap();
    let setting = format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", f.mesh);
    fs::write(&setting, "1").unwrap();
    f.live.lan_peers.push(peer(4, "127.0.0.1:51822", "192.0.2.4/32"));
    f.accept(Some(f.live.clone()), Lease::from_poll_start());
    f.poll_after("304 Not Modified", "", || {});
    let state = mesh.network_state().unwrap();
    assert!(state.up && state.mtu == warren_proto::relay::MTU);
    assert_eq!(state.addresses, [wg::AllowedIp { addr: LOCAL.into(), cidr: 32 }]);
    assert!(mesh.host_routes().unwrap().contains(&REMOTE));
    assert!(f.policy.intact(&f.proxy));
    let mut status = warren_proto::Kv::new();
    f.proxy.record_paths(&mut status);
    assert_eq!(crate::relay::status_paths(&status).next(), Some("192.0.2.3 relay"));

    fs::write(setting, "0").unwrap();
    assert!(!f.policy.intact(&f.proxy));
    f.poll_after("304 Not Modified", "", || {});
    assert!(mesh.network_state().unwrap().addresses.iter().any(|a| a.addr.is_ipv6()));
    assert!(f.policy.intact(&f.proxy));
}

#[test]
#[ignore = "requires a privileged Linux network namespace and kernel WireGuard"]
fn forced_enrollment_verifies_both_interfaces_before_removing_either() {
    let _guard = NETWORK.lock().unwrap();
    let f = Fixture::new();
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
