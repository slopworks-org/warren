//! Real UDP and plaintext-interface observations for both hub backends.

use super::{
    Agent, BufRead, BufReader, Child, Client, Command, Duration, Guard, Netns, Path, PathBuf, Scenario, Stdio, fs,
    json, must, wait_for,
};
use std::net::Ipv4Addr;
use warren_proto::relay::{HEADER, Header};

/// Capture readiness is acknowledged on stderr before any test traffic is sent.
struct Capture {
    child: Guard,
    path: PathBuf,
}

impl Capture {
    fn start(dir: &Path, ns: Option<&Netns>, iface: &str, name: &str, filter: &str) -> Self {
        let path = dir.join(format!("{name}.pcap"));
        let mut cmd = ns.map_or_else(
            || Command::new("tcpdump"),
            |ns| {
                let mut c = Command::new("ip");
                c.args(["netns", "exec", &ns.name, "tcpdump"]);
                c
            },
        );
        let mut child: Child = cmd
            .args(["--immediate-mode", "-U", "-p", "-n", "-s", "0", "-i", iface, "-w", "-", filter])
            .stdout(fs::File::create(&path).unwrap())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        loop {
            assert_ne!(stderr.read_line(&mut line).unwrap(), 0, "capture failed: {line}");
            if line.contains("listening on") {
                break;
            }
        }
        Self { child: Guard(Some(child)), path }
    }

    fn finish(mut self) -> PathBuf {
        self.child.terminate();
        self.path
    }
}

fn packets(path: &Path, filter: &str) -> usize {
    must(&["tcpdump", "-ntq", "-r", path.to_str().unwrap(), filter]).lines().count()
}

pub(super) fn path_is(file: &Path, ip: &str, path: &str) -> bool {
    fs::read_to_string(file).unwrap_or_default().lines().any(|l| l == format!("e2ee_path={ip} {path}"))
}

fn get(ns: &Netns, ip: &str, marker: &str) -> bool {
    let r = ns.exec(&["curl", "--noproxy", "*", "-fsS", "--max-time", "2", &format!("http://{ip}:8000/{marker}")]);
    r.status.success() && String::from_utf8_lossy(&r.stdout).contains(marker)
}

fn udp_payloads(bytes: &[u8]) -> Vec<(u16, &[u8])> {
    let little = bytes[..4] == [0xd4, 0xc3, 0xb2, 0xa1];
    let word = |b: &[u8]| {
        let n = b[..4].try_into().unwrap();
        if little { u32::from_le_bytes(n) } else { u32::from_be_bytes(n) }
    };
    assert_eq!(word(&bytes[20..]), 1, "expected Ethernet capture");
    let mut datagrams = Vec::new();
    let mut rest = &bytes[24..];
    while !rest.is_empty() {
        let n = usize::try_from(word(&rest[8..])).unwrap();
        let frame = &rest[16..16 + n];
        rest = &rest[16 + n..];
        let ip = &frame[14..];
        let udp = &ip[usize::from(ip[0] & 15) * 4..];
        let payload = &udp[8..usize::from(u16::from_be_bytes(udp[4..6].try_into().unwrap()))];
        datagrams.push((u16::from_be_bytes([udp[0], udp[1]]), payload));
    }
    datagrams
}

// Match ciphertext on the public underlay to packets actually sent or
// accepted by the peer transport on the router's private WireGuard socket.
fn check_capture(path: &Path, loopback: &Path, wg_port: u16, marker: &str, local: Ipv4Addr, remote: Ipv4Addr) {
    let bytes = fs::read(path).unwrap();
    assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
    let inner = fs::read(loopback).unwrap();
    let packets: std::collections::HashSet<_> =
        udp_payloads(&inner).into_iter().map(|(src, p)| (src == wg_port, p)).collect();
    let mut traffic = [0; 2];
    for (_, payload) in udp_payloads(&bytes) {
        let h = Header::parse(payload).expect("every UDP payload is a bounded relay frame");
        if payload.len() > HEADER + 32 && payload[HEADER] == 4 {
            assert!(
                packets.contains(&(h.src == local, &payload[HEADER..])),
                "relay payload differs from WireGuard ciphertext"
            );
            match (h.src, h.dst) {
                (a, b) if a == local && b == remote => traffic[0] += 1,
                (a, b) if b == local && a == remote => traffic[1] += 1,
                _ => panic!("unexpected relay pair {h:?}"),
            }
        }
    }
    assert!(traffic.iter().all(|n| *n > 0), "encrypted application traffic in both directions: {traffic:?}");
}

pub(super) fn observe_http(s: &Scenario, dir: &Path, router: &Netns, agent: &Agent, peer: &TestPeer, relayed: bool) {
    let remote = &peer.ip;
    let filter = format!("host {} and host {remote}", agent.addr);
    let hub = Capture::start(dir, None, &format!("wrs{}", s.tag), "hub", &filter);
    let loopback = relayed.then(|| {
        let port: u16 = String::from_utf8(router.exec(&["wg", "show", &agent.iface, "listen-port"]).stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        (Capture::start(dir, Some(router), "lo", "mesh-udp", &format!("ip and udp port {port}")), port)
    });
    let outer = Capture::start(dir, None, &router.host_if, "relay", &format!("udp port {}", s.wg_port + 1));
    let marker = format!("warren-{}", warren_proto::codec::hex_encode(&warren_server::util::random::<16>()));
    // A cold WireGuard handshake can straddle UDP registration and its retransmission timer.
    wait_for("the HTTP service to echo its unique canary", Duration::from_secs(30), || get(router, remote, &marker));
    let capture = outer.finish();
    assert_eq!(packets(&hub.finish(), &filter), 0, "plaintext on server hub");
    if let Some((inner, port)) = loopback {
        check_capture(&capture, &inner.finish(), port, &marker, agent.addr.parse().unwrap(), remote.parse().unwrap());
    } else {
        assert_eq!(packets(&capture, "udp[40:4] = 0x04000000 and udp[4:2] > 72"), 0, "LAN HTTP used the relay");
    }
}

pub(super) struct TestPeer {
    pub id: i64,
    pub ip: String,
    pub iface: String,
    pub daemon: Guard,
}

pub(super) fn enroll(s: &Scenario, dir: &Path, ns: &Netns, admin: &Client, bin: &str, name: &str) -> TestPeer {
    let token = admin.ok("POST", "/devices/tokens", Some(json!({"name":name})));
    let etc = dir.join(name).join("etc");
    let runtime = dir.join(name).join("run");
    let iface = format!("wr{name}{}", s.tag);
    let common = ["--config-dir", etc.to_str().unwrap(), "--run-dir", runtime.to_str().unwrap(), "--interface", &iface];
    let url = format!("http://{}.1:{}", s.subnet, s.http_port);
    let mut up = vec![bin, "up", "--server", &url, "--token", token["token"].as_str().unwrap()];
    up.extend(common);
    ns.must(&up);
    let device =
        || admin.ok("GET", "/devices", None).as_array().unwrap().iter().find(|d| d["name"] == name).unwrap().clone();
    let d = device();
    assert_eq!(d["kind"], "agent");
    let saved = fs::read_to_string(etc.join("agent.conf")).unwrap();
    assert!(!saved.contains("relay_secret"));
    let mut args = vec![bin, "run"];
    args.extend(common);
    let daemon = ns.spawn(&args, &dir.join(format!("{name}.log")));
    ns.serve(8000);
    TestPeer { id: d["id"].as_i64().unwrap(), ip: d["address"].as_str().unwrap().to_string(), iface, daemon }
}

struct SavedPeers {
    hub_key: String,
    hub_ips: String,
    e2ee_key: String,
    e2ee_ips: String,
}

fn force_hub(ns: &Netns, iface: &str, peer_ip: &str, target_ip: &str) -> SavedPeers {
    let get = ns.exec(&["wg", "show", iface, "allowed-ips"]);
    let output = String::from_utf8(get.stdout).unwrap();
    let e2ee_cidr = format!("{peer_ip}/32");
    let mut hub = None;
    let mut e2ee = None;
    for line in output.lines() {
        let Some((key, ips)) = line.trim().split_once(char::is_whitespace) else { continue };
        let joined = ips.split_whitespace().collect::<Vec<_>>().join(",");
        if ips.split_whitespace().any(|ip| ip == e2ee_cidr) {
            e2ee = Some((key.to_owned(), joined));
        } else {
            hub = Some((key.to_owned(), joined));
        }
    }
    let (hub_key, hub_ips) = hub.expect("hub peer present");
    let (e2ee_key, e2ee_ips) = e2ee.expect("e2ee peer present");
    ns.must(&["wg", "set", iface, "peer", &hub_key, "allowed-ips", &format!("{hub_ips},{target_ip}/32")]);
    SavedPeers { hub_key, hub_ips, e2ee_key, e2ee_ips }
}

fn restore_peers(ns: &Netns, iface: &str, saved: &SavedPeers) {
    ns.must(&["wg", "set", iface, "peer", &saved.hub_key, "allowed-ips", &saved.hub_ips]);
    ns.must(&["wg", "set", iface, "peer", &saved.e2ee_key, "allowed-ips", &saved.e2ee_ips]);
}

fn hub_rejects(dir: &Path, router: &Netns, agent: &Agent, remote: &Netns, peer: &TestPeer) {
    let filter = format!("icmp and src {} and dst {}", agent.addr, peer.ip);
    let at_source = Capture::start(dir, Some(router), &agent.iface, "forced-source", &filter);
    let at_destination = Capture::start(dir, Some(remote), &peer.iface, "forced-destination", &filter);
    // Deliberately misconfigure both clients so peer traffic routes through the hub
    // peer instead of the E2EE peer. The empty destination capture proves the
    // independent server hub policy refuses to forward peer-to-peer traffic.
    let saved_router = force_hub(router, &agent.iface, &peer.ip, &peer.ip);
    let saved_remote = force_hub(remote, &peer.iface, &agent.addr, &agent.addr);
    assert!(!router.exec(&["ping", "-c", "2", "-W", "1", &peer.ip]).status.success());
    restore_peers(router, &agent.iface, &saved_router);
    restore_peers(remote, &peer.iface, &saved_remote);
    assert!(packets(&at_source.finish(), &filter) > 0);
    assert_eq!(packets(&at_destination.finish(), &filter), 0);
}

fn cycle_mesh_during_unchanged_policy(dir: &Path, router: &Netns, agent: &Agent, peer: &TestPeer) {
    let route = String::from_utf8(router.exec(&["ip", "route", "get", &peer.ip]).stdout).unwrap();
    let iface = route.split_whitespace().skip_while(|w| *w != "dev").nth(1).unwrap();
    assert_eq!(iface, agent.iface);
    let has_relay_mtu = || {
        let out = router.exec(&["ip", "-o", "link", "show", "dev", &agent.iface]);
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).contains(&format!("mtu {} ", warren_proto::relay::MTU))
    };
    assert!(has_relay_mtu());
    let control = Capture::start(
        dir,
        Some(router),
        &agent.iface,
        "mesh-repair",
        &format!("tcp src port {}", warren_proto::DEFAULT_CTL_PORT),
    );
    // Block control replies so a concurrent 304 cannot race with observing the lowered MTU.
    let hold = format!(
        "add table ip ctlhold; add chain ip ctlhold input {{ type filter hook input priority 0; }}; \
         add rule ip ctlhold input tcp sport {} drop",
        warren_proto::DEFAULT_CTL_PORT
    );
    router.must(&["nft", &hold]);
    std::thread::sleep(Duration::from_millis(100));
    router.must(&["ip", "link", "set", &agent.iface, "mtu", "1280"]);
    assert!(!has_relay_mtu());
    let before_reply = fs::read(&control.path).unwrap().len();
    router.must(&["nft", "delete table ip ctlhold"]);
    wait_for("the interface MTU and an unchanged control response", Duration::from_secs(55), || {
        has_relay_mtu()
            && String::from_utf8_lossy(&fs::read(&control.path).unwrap()[before_reply..])
                .contains(" 304 Not Modified\r\n")
    });
    let replies = fs::read(control.finish()).unwrap();
    assert!(!String::from_utf8_lossy(&replies).contains(" 200 OK\r\n"), "repair required a changed policy");
}

pub(super) fn remote(s: &Scenario, dir: &Path, router: &Netns, admin: &Client, bin: &str, agent: &Agent) {
    let gw = Netns::new(&format!("gw{}", s.tag), s.gw_subnet);
    let ns = Netns::behind(&format!("rr{}", s.tag), &gw, "172.29.187");
    gw.must(&["sysctl", "-qw", "net.ipv4.ip_forward=1"]);
    gw.must(&["nft",&format!("add table ip nat; add chain ip nat post {{ type nat hook postrouting priority 100; }}; add rule ip nat post oifname \"{}d\" masquerade",gw.name)]);
    let mut peer = enroll(s, dir, &ns, admin, bin, "remote");
    wait_for("remote pinned relay path", Duration::from_secs(25), || {
        path_is(&dir.join("agent/runtime/run/status"), &peer.ip, "relay")
            && path_is(&dir.join("remote/run/status"), &agent.addr, "relay")
    });
    cycle_mesh_during_unchanged_policy(dir, router, agent, &peer);
    observe_http(s, dir, router, agent, &peer, true);
    // Hold control replies while testing deliberate client misconfiguration and server revocation.
    for client in [&ns, router] {
        client.must(&["nft","add table ip ctlhold; add chain ip ctlhold input { type filter hook input priority 0; }; add rule ip ctlhold input tcp sport 7180 drop"]);
    }
    hub_rejects(dir, router, agent, &ns, &peer);
    let api = format!("/devices/{}", peer.id);
    let groups = admin.ok("GET", &api, None)["group_ids"].clone();
    admin.ok("PATCH", &api, Some(json!({"group_ids":[]})));
    assert_blocked(s, dir, router, agent, &peer.ip, &gw);
    admin.ok("PATCH", &api, Some(json!({"group_ids":groups})));
    wait_for("relay authorization restored", Duration::from_secs(10), || get(router, &peer.ip, "restored"));
    admin.ok("DELETE", &api, None);
    assert_blocked(s, dir, router, agent, &peer.ip, &gw);
    router.must(&["nft", "delete table ip ctlhold"]);
    peer.daemon.terminate();
}

fn assert_blocked(s: &Scenario, dir: &Path, router: &Netns, agent: &Agent, remote: &str, gw: &Netns) {
    let a = agent.addr.parse::<Ipv4Addr>().unwrap().to_bits();
    let b = remote.parse::<Ipv4Addr>().unwrap().to_bits();
    let filter =
        format!("udp port {} and udp[8:4] = {a} and udp[12:4] = {b} and udp[40:4] = 0x04000000", s.wg_port + 1);
    let sent = Capture::start(dir, None, &router.host_if, "denied-in", &filter);
    let delivered = Capture::start(dir, None, &gw.host_if, "denied-out", &filter);
    assert!(!get(router, remote, "denied"));
    assert!(packets(&sent.finish(), &filter) > 0, "stale client really sent encrypted packets");
    assert_eq!(packets(&delivered.finish(), &filter), 0, "relay forwarded after withdrawal");
}
