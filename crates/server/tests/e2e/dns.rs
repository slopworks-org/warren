//! End-to-end split DNS and internal device naming tests across real Linux network namespaces.
//!
//! Covers internal device hostname resolution (local stub + `/etc/hosts` fallback),
//! simultaneous split-DNS forwarding through two independent subnet gateways,
//! fault isolation when one gateway's upstream DNS stalls/fails, and local
//! `warren dns --accept off|on` opt-out and re-enable with OS cleanup.

use super::{
    AsRawFd, Client, Duration, Instant, Netns, Node, Path, Scenario, ServerHarness, fs, json, thread, wait_for,
};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const LANA_PREFIX: &str = "10.50.0";
const LANA_CIDR: &str = "10.50.0.0/24";
const LANA_DNS: &str = "10.50.0.2";
const LANB_PREFIX: &str = "10.60.0";
const LANB_CIDR: &str = "10.60.0.0/24";
const LANB_DNS: &str = "10.60.0.2";

pub(super) const RCODE_NOERROR: u8 = 0;
pub(super) const RCODE_SERVFAIL: u8 = 2;
pub(super) const RCODE_NXDOMAIN: u8 = 3;
pub(super) const RCODE_REFUSED: u8 = 5;
pub(super) const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

pub(super) fn dns_listen(node: &Node) -> Option<SocketAddrV4> {
    node.status_kv()?.get("dns_listen")?.parse().ok()
}

pub(super) fn dns_query(node: &Node, server: SocketAddrV4, id: u16, name: &str, qtype: u16) -> Option<DnsReply> {
    dns_query_in_ns(&node.ns.name, server, id, name, qtype, Duration::from_secs(4))
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct DnsReply {
    pub(super) rcode: u8,
    pub(super) ancount: u16,
    pub(super) ip: Option<Ipv4Addr>,
}

fn encode_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&[0; 6]);
    for label in name.trim_end_matches('.').split('.') {
        buf.push(u8::try_from(label.len()).unwrap());
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf
}

pub(super) fn decode_qname(pkt: &[u8]) -> Option<(String, usize)> {
    let (mut off, mut labels) = (12, Vec::new());
    loop {
        let &len = pkt.get(off)?;
        if len == 0 {
            return Some((labels.join("."), off + 1));
        }
        let n = usize::from(len);
        labels.push(std::str::from_utf8(pkt.get(off + 1..off + 1 + n)?).ok()?.to_ascii_lowercase());
        off += 1 + n;
    }
}

pub(super) fn encode_dns_reply(req: &[u8], q_end: usize, rcode: u8, ip: Option<Ipv4Addr>) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q_end + if ip.is_some() { 16 } else { 0 });
    resp.extend_from_slice(&req[0..2]);
    resp.extend_from_slice(&(0x8580u16 | u16::from(rcode & 0x0F)).to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&u16::from(ip.is_some()).to_be_bytes());
    resp.extend_from_slice(&[0; 4]);
    resp.extend_from_slice(&req[12..q_end]);
    if let Some(ip) = ip {
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&30u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip.octets());
    }
    resp
}

fn dns_query_in_ns(
    ns_name: &str,
    server: SocketAddrV4,
    id: u16,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> Option<DnsReply> {
    let ns_file = fs::File::open(format!("/run/netns/{ns_name}")).unwrap();
    let query = encode_dns_query(id, name, qtype);
    thread::spawn(move || {
        // SAFETY: `ns_file` is an open file descriptor for a live network namespace;
        // `setns` affects only this dedicated worker thread.
        assert_eq!(unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
        sock.set_read_timeout(Some(timeout)).ok()?;
        sock.connect(server).ok()?;
        sock.send(&query).ok()?;
        let mut buf = [0u8; 4096];
        let n = sock.recv(&mut buf).ok()?;
        if n < 12 || buf[0..2] != query[0..2] {
            return None;
        }
        let rcode = buf[3] & 0x0F;
        let ancount = u16::from_be_bytes([buf[6], buf[7]]);
        let ip = (ancount >= 1 && n >= 16).then(|| Ipv4Addr::new(buf[n - 4], buf[n - 3], buf[n - 2], buf[n - 1]));
        Some(DnsReply { rcode, ancount, ip })
    })
    .join()
    .unwrap()
}

/// Authoritative mock UDP DNS server running on port 53 inside a LAN namespace.
struct LanMockDns {
    drop_all: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LanMockDns {
    fn start(ns: &Netns, records: Vec<(&'static str, Ipv4Addr)>) -> Self {
        let ns_file = fs::File::open(format!("/run/netns/{}", ns.name)).unwrap();
        let map: HashMap<String, Ipv4Addr> = records.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        let (drop_all, stop) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let (drop_flag, stop_flag) = (Arc::clone(&drop_all), Arc::clone(&stop));
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            // SAFETY: `ns_file` is an open file descriptor for a live network namespace;
            // `setns` affects only this dedicated thread.
            assert_eq!(unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
            let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 53)).unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            tx.send(()).unwrap();
            let mut buf = [0u8; 4096];
            while !stop_flag.load(Ordering::Acquire) {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else { continue };
                if drop_flag.load(Ordering::Acquire) || n < 12 {
                    continue;
                }
                let Some((qname, after_name)) = decode_qname(&buf[..n]) else { continue };
                let q_end = after_name + 4;
                if q_end > n {
                    continue;
                }
                let qtype = u16::from_be_bytes([buf[after_name], buf[after_name + 1]]);
                let reply = match map.get(&qname) {
                    Some(&ip) if qtype == TYPE_A => encode_dns_reply(&buf[..n], q_end, RCODE_NOERROR, Some(ip)),
                    Some(_) => encode_dns_reply(&buf[..n], q_end, RCODE_NOERROR, None),
                    None => encode_dns_reply(&buf[..n], q_end, RCODE_NXDOMAIN, None),
                };
                let _ = sock.send_to(&reply, peer);
            }
        });
        rx.recv().unwrap();
        Self { drop_all, stop, handle: Some(handle) }
    }

    fn set_blackhole(&self, blackhole: bool) {
        self.drop_all.store(blackhole, Ordering::Release);
    }
}

impl Drop for LanMockDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub(super) fn run_suite(s: &Scenario) {
    let alpha_gw_ns = Netns::new(&format!("wdga{}", s.tag), s.subnet);
    let beta_gw_ns = Netns::new(&format!("wdgb{}", s.tag), s.gw_subnet);
    let client_ns = Netns::new(&format!("wdcl{}", s.tag), s.lan_subnet);
    let alpha_lan = Netns::behind(&format!("wdla{}", s.tag), &alpha_gw_ns, LANA_PREFIX);
    let beta_lan = Netns::behind(&format!("wdlb{}", s.tag), &beta_gw_ns, LANB_PREFIX);
    for ns in [&alpha_gw_ns, &beta_gw_ns, &client_ns, &alpha_lan, &beta_lan] {
        ns.disable_ipv6();
    }
    let dns_a = LanMockDns::start(&alpha_lan, vec![("app.corp1.local", Ipv4Addr::new(10, 50, 0, 10))]);
    let _dns_b = LanMockDns::start(&beta_lan, vec![("db.corp2.local", Ipv4Addr::new(10, 60, 0, 20))]);

    ServerHarness::start(s, true).run(&["gw-a.log", "gw-b.log", "client.log"], true, |dir, agent_bin, admin| {
        verify_split_dns(s, dir, admin, agent_bin, [alpha_gw_ns, beta_gw_ns, client_ns], &dns_a);
    });
}

fn verify_split_dns(
    s: &Scenario,
    dir: &Path,
    admin: &Client,
    agent_bin: &Path,
    [alpha_ns, beta_ns, cli_ns]: [Netns; 3],
    dns_a: &LanMockDns,
) {
    let mut gw_a = Node::enroll(s, dir, alpha_ns, admin, agent_bin, "gw-a", true);
    let mut gw_b = Node::enroll(s, dir, beta_ns, admin, agent_bin, "gw-b", true);
    let mut client = Node::enroll(s, dir, cli_ns, admin, agent_bin, "client", true);

    wait_for("all three agents to come online", Duration::from_secs(30), || {
        let devs = admin.ok("GET", "/devices", None);
        let arr = devs.as_array().unwrap();
        arr.len() == 3 && arr.iter().all(|d| d["online"] == json!(true))
    });

    admin.ok(
        "POST",
        &format!("/devices/{}/routes", gw_a.id),
        Some(json!({ "cidr": LANA_CIDR, "label": "LAN A", "enabled": true })),
    );
    admin.ok(
        "POST",
        &format!("/devices/{}/routes", gw_b.id),
        Some(json!({ "cidr": LANB_CIDR, "label": "LAN B", "enabled": true })),
    );
    gw_a.run_cli(&["routes", "--gateway", "on"]);
    gw_b.run_cli(&["routes", "--gateway", "on"]);

    for (domain, ns, label) in [("corp1.local", LANA_DNS, "Corp 1"), ("corp2.local", LANB_DNS, "Corp 2")] {
        let r = admin.api("POST", "/dns/rules", Some(json!({ "domain": domain, "nameservers": [ns], "label": label })));
        assert_eq!(r.status, 201, "create {domain} rule failed: {}", r.body);
    }

    wait_for("client to install both LAN routes and split-DNS config", Duration::from_secs(30), || {
        client.has_route(LANA_CIDR)
            && client.has_route(LANB_CIDR)
            && dns_listen(&client).is_some()
            && client.status_kv().is_some_and(|kv| {
                kv.get("dns_domain") == Some("warren.internal") && kv.get_all("dns_rule").count() == 2
            })
    });

    let listen = dns_listen(&client).unwrap();
    check_internal_and_split_dns(&gw_a, &gw_b, &client, listen);
    check_fault_isolation_and_opt_out(&gw_b, &mut client, listen, dns_a);

    gw_a.daemon.terminate();
    gw_b.daemon.terminate();
}

fn check_internal_and_split_dns(gw_a: &Node, gw_b: &Node, client: &Node, listen: SocketAddrV4) {
    for (fqdn, expected_ip) in [
        ("gw-a.warren.internal", gw_a.overlay_ip),
        ("gw-b.warren.internal", gw_b.overlay_ip),
        ("client.warren.internal", client.overlay_ip),
    ] {
        let reply = dns_query(client, listen, 10, fqdn, TYPE_A).expect("internal A reply");
        assert_eq!(reply, DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(expected_ip) }, "{fqdn}");
    }
    assert_eq!(
        dns_query(client, listen, 11, "gw-a.warren.internal", TYPE_AAAA).expect("AAAA"),
        DnsReply { rcode: RCODE_NOERROR, ancount: 0, ip: None }
    );
    assert_eq!(dns_query(client, listen, 12, "unknown.warren.internal", TYPE_A).expect("NX").rcode, RCODE_NXDOMAIN);
    assert_eq!(dns_query(client, listen, 13, "example.com", TYPE_A).expect("REFUSED").rcode, RCODE_REFUSED);

    let hosts_text = client.hosts_contents();
    assert!(
        hosts_text.contains("# BEGIN WARREN MANAGED HOSTS")
            && hosts_text.contains(&format!("{} gw-a.warren.internal", gw_a.overlay_ip))
            && hosts_text.contains(&format!("{} gw-b.warren.internal", gw_b.overlay_ip))
            && hosts_text.contains(&format!("{} client.warren.internal", client.overlay_ip)),
        "expected managed /etc/hosts entries:\n{hosts_text}"
    );

    wait_for("split DNS resolution through both gateways", Duration::from_secs(20), || {
        dns_query(client, listen, 20, "app.corp1.local", TYPE_A)
            == Some(DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(Ipv4Addr::new(10, 50, 0, 10)) })
            && dns_query(client, listen, 21, "db.corp2.local", TYPE_A)
                == Some(DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(Ipv4Addr::new(10, 60, 0, 20)) })
    });

    let status_out = client.run_cli(&["status"]);
    assert!(
        status_out.contains("DNS:        active via")
            && status_out.contains("warren.internal (3 hosts)")
            && status_out.contains("corp1.local -> 10.50.0.2 (Corp 1)")
            && status_out.contains("corp2.local -> 10.60.0.2 (Corp 2)"),
        "unexpected `warren status` output:\n{status_out}"
    );
    let dns_out = client.run_cli(&["dns"]);
    assert!(
        dns_out.contains("Accept DNS:             on")
            && dns_out.contains("gw-a.warren.internal")
            && dns_out.contains("gw-b.warren.internal")
            && dns_out.contains("corp1.local -> 10.50.0.2 (Corp 1)"),
        "unexpected `warren dns` output:\n{dns_out}"
    );
}

fn check_fault_isolation_and_opt_out(gw_b: &Node, client: &mut Node, listen: SocketAddrV4, dns_a: &LanMockDns) {
    dns_a.set_blackhole(true);
    let client_ns_name = client.ns.name.clone();
    let stalled_query = thread::spawn(move || {
        dns_query_in_ns(&client_ns_name, listen, 30, "app.corp1.local", TYPE_A, Duration::from_secs(4))
    });
    thread::sleep(Duration::from_millis(50));

    let healthy_start = Instant::now();
    let corp2 = dns_query(client, listen, 31, "db.corp2.local", TYPE_A).expect("corp2 while corp1 stalled");
    let internal = dns_query(client, listen, 32, "gw-b.warren.internal", TYPE_A).expect("internal while corp1 stalled");
    assert!(
        healthy_start.elapsed() < Duration::from_millis(500),
        "healthy zones stalled: {:?}",
        healthy_start.elapsed()
    );
    assert_eq!((corp2.ip, internal.ip), (Some(Ipv4Addr::new(10, 60, 0, 20)), Some(gw_b.overlay_ip)));
    assert_eq!(stalled_query.join().unwrap().expect("SERVFAIL").rcode, RCODE_SERVFAIL);

    let off_out = client.run_cli(&["dns", "--accept", "off"]);
    assert!(off_out.contains("Accept DNS:             off"), "unexpected opt-out output: {off_out}");
    wait_for("client to stop local DNS stub and clean /etc/hosts on opt-out", Duration::from_secs(15), || {
        dns_listen(client).is_none()
            && client.status_kv().is_some_and(|kv| kv.get("dns_backend") == Some("opted_out"))
            && !client.hosts_contents().contains("# BEGIN WARREN MANAGED HOSTS")
    });
    assert!(
        dns_query_in_ns(&client.ns.name, listen, 40, "gw-b.warren.internal", TYPE_A, Duration::from_millis(300))
            .is_none()
    );

    let on_out = client.run_cli(&["dns", "--accept", "on"]);
    assert!(on_out.contains("Accept DNS:             on"), "unexpected opt-in output: {on_out}");
    wait_for("client to restart local DNS stub and restore /etc/hosts", Duration::from_secs(15), || {
        dns_listen(client).is_some() && client.hosts_contents().contains("# BEGIN WARREN MANAGED HOSTS")
    });
    let listen_after = dns_listen(client).unwrap();
    assert_eq!(
        dns_query(client, listen_after, 41, "gw-b.warren.internal", TYPE_A).expect("internal").ip,
        Some(gw_b.overlay_ip)
    );
    assert_eq!(
        dns_query(client, listen_after, 42, "db.corp2.local", TYPE_A).expect("corp2").ip,
        Some(Ipv4Addr::new(10, 60, 0, 20))
    );

    client.daemon.terminate();
    assert!(!client.hosts_contents().contains("# BEGIN WARREN MANAGED HOSTS"));
}
