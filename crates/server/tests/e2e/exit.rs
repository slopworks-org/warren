//! End-to-end exit-node routing tests across real Linux network namespaces.
//!
//! Covers dual opt-in (local + admin approval) and ACL gating, non-automatic
//! direct default routing, full-tunnel HTTP + NAT masquerade + exit DNS with
//! zero local DNS leak, fail-closed revocation with live control polling, and
//! clean restoration via `warren exit off`.

use super::dns::{
    DnsReply, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, decode_qname, dns_listen,
    dns_query, encode_dns_reply,
};
use super::{
    AsRawFd, BufRead, BufReader, Client, Duration, Netns, Node, Path, Scenario, ServerHarness, TcpListener, TcpStream,
    Write, fs, json, thread, wait_for,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const WAN_PREFIX: &str = "203.0.113";
const WAN_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
const WAN_HTTP_PORT: u16 = 8080;
const LOCAL_DNS_ANSWER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 55);
const WAN_ONLY_ANSWER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 99);

/// Enables host IPv4 forwarding for inter-netns WAN reachability and restores on drop.
struct HostForwardGuard(String);

impl HostForwardGuard {
    fn enable() -> Self {
        let orig = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap();
        if orig.trim() != "1" {
            fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n").unwrap();
        }
        Self(orig)
    }
}

impl Drop for HostForwardGuard {
    fn drop(&mut self) {
        let _ = fs::write("/proc/sys/net/ipv4/ip_forward", &self.0);
    }
}

/// Mock remote "internet" HTTP server that echoes and records each caller's source IPv4 address.
struct WanHttpServer {
    peers: Arc<Mutex<Vec<Ipv4Addr>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl WanHttpServer {
    fn start(ns: &Netns, port: u16) -> Self {
        let ns_file = fs::File::open(format!("/run/netns/{}", ns.name)).unwrap();
        let peers = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (peers_ref, stop_flag) = (Arc::clone(&peers), Arc::clone(&stop));
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            // SAFETY: `ns_file` is an open file descriptor for a live network namespace;
            // `setns` affects only this dedicated worker thread.
            assert_eq!(unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
            let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).unwrap();
            listener.set_nonblocking(true).unwrap();
            tx.send(()).unwrap();
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((conn, peer)) => {
                        let ip = match peer.ip() {
                            IpAddr::V4(v4) => v4,
                            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
                        };
                        peers_ref.lock().unwrap().push(ip);
                        thread::spawn(move || handle_wan_http(conn, ip));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        });
        rx.recv().unwrap();
        Self { peers, stop, handle: Some(handle) }
    }

    fn peer_count(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    fn peers_since(&self, index: usize) -> Vec<Ipv4Addr> {
        self.peers.lock().unwrap()[index..].to_vec()
    }
}

impl Drop for WanHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_wan_http(mut conn: TcpStream, peer_ip: Ipv4Addr) {
    let _ = conn.set_nonblocking(false);
    let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
    let mut reader = BufReader::new(conn.try_clone().unwrap());
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
    }
    let body = format!("peer={peer_ip}\n");
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let _ = conn.write_all(resp.as_bytes());
}

/// Authoritative mock UDP DNS server on port 53 that records `(source_ip, qname)` for every query.
struct TrackingMockDns {
    queries: Arc<Mutex<Vec<(Ipv4Addr, String)>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TrackingMockDns {
    fn start(ns: &Netns, records: Vec<(&'static str, Ipv4Addr)>) -> Self {
        let ns_file = fs::File::open(format!("/run/netns/{}", ns.name)).unwrap();
        let map: HashMap<String, Ipv4Addr> = records.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (queries_ref, stop_flag) = (Arc::clone(&queries), Arc::clone(&stop));
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            // SAFETY: `ns_file` is an open file descriptor for a live network namespace;
            // `setns` affects only this dedicated worker thread.
            assert_eq!(unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
            let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 53)).unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            tx.send(()).unwrap();
            let mut buf = [0u8; 4096];
            while !stop_flag.load(Ordering::Acquire) {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else { continue };
                if n < 12 {
                    continue;
                }
                let Some((qname, after_name)) = decode_qname(&buf[..n]) else { continue };
                let q_end = after_name + 4;
                if q_end > n {
                    continue;
                }
                let peer_ip = match peer {
                    SocketAddr::V4(v4) => *v4.ip(),
                    SocketAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
                };
                queries_ref.lock().unwrap().push((peer_ip, qname.clone()));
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
        Self { queries, stop, handle: Some(handle) }
    }

    fn query_count(&self) -> usize {
        self.queries.lock().unwrap().len()
    }

    fn queries_since(&self, index: usize) -> Vec<(Ipv4Addr, String)> {
        self.queries.lock().unwrap()[index..].to_vec()
    }
}

impl Drop for TrackingMockDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn has_gw_nft_table(node: &Node) -> bool {
    node.ns.exec(&["nft", "list", "table", "inet", "warren_gw"]).status.success()
}

fn gw_nft_table(node: &Node) -> String {
    let out = node.ns.exec(&["nft", "list", "table", "inet", "warren_gw"]);
    if out.status.success() { String::from_utf8_lossy(&out.stdout).into_owned() } else { String::new() }
}

fn ip_forward_enabled(node: &Node) -> bool {
    let out = node.ns.exec(&["cat", "/proc/sys/net/ipv4/ip_forward"]);
    out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "1"
}

fn has_exit_policy_rules(node: &Node) -> bool {
    let v4 = String::from_utf8_lossy(&node.ns.exec(&["ip", "rule", "show"]).stdout).into_owned();
    let v6 = String::from_utf8_lossy(&node.ns.exec(&["ip", "-6", "rule", "show"]).stdout).into_owned();
    v4.contains("5200:") || v4.contains("5210:") || v6.contains("5200:") || v6.contains("5210:")
}

fn exit_table_routes(node: &Node) -> String {
    let out = node.ns.exec(&["ip", "route", "show", "table", "51820"]);
    if out.status.success() { String::from_utf8_lossy(&out.stdout).into_owned() } else { String::new() }
}

fn fetch_wan_whoami(node: &Node, host: &str, max_time: &str) -> Option<String> {
    let out = node.ns.exec(&[
        "curl",
        "--noproxy",
        "*",
        "-fsS",
        "--max-time",
        max_time,
        &format!("http://{host}:{WAN_HTTP_PORT}/whoami"),
    ]);
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn device_by_id(admin: &Client, id: i64) -> serde_json::Value {
    admin.ok("GET", "/devices", None).as_array().unwrap().iter().find(|d| d["id"] == json!(id)).unwrap().clone()
}

pub(super) fn run_suite(s: &Scenario) {
    let _host_fwd = HostForwardGuard::enable();

    let gw_ns = Netns::new(&format!("wegw{}", s.tag), s.subnet);
    let client_ns = Netns::new(&format!("wecl{}", s.tag), s.gw_subnet);
    let outsider_ns = Netns::new(&format!("weout{}", s.tag), s.acl_subnet);
    let local_dns_ns = Netns::new(&format!("weld{}", s.tag), s.lan_subnet);
    let internet_ns = Netns::new(&format!("wewan{}", s.tag), WAN_PREFIX);
    for ns in [&gw_ns, &client_ns, &outsider_ns, &local_dns_ns, &internet_ns] {
        ns.disable_ipv6();
    }
    gw_ns.must(&["sysctl", "-qw", "net.ipv4.ip_forward=0"]);

    let wan_http = WanHttpServer::start(&internet_ns, WAN_HTTP_PORT);
    let wan_dns =
        TrackingMockDns::start(&internet_ns, vec![("public.example", WAN_IP), ("wan-only.example", WAN_ONLY_ANSWER)]);
    let local_dns = TrackingMockDns::start(&local_dns_ns, vec![("public.example", LOCAL_DNS_ANSWER)]);

    let initial_resolv = format!("nameserver {}.2\n", s.lan_subnet);
    let gw_wan_ip: Ipv4Addr = format!("{}.2", s.subnet).parse().unwrap();
    let client_wan_ip: Ipv4Addr = format!("{}.2", s.gw_subnet).parse().unwrap();

    ServerHarness::start(s, true).run(&["gw.log", "client.log", "outsider.log"], true, |dir, agent_bin, admin| {
        verify_exit_node(
            s,
            dir,
            admin,
            agent_bin,
            [gw_ns, client_ns, outsider_ns],
            &initial_resolv,
            gw_wan_ip,
            client_wan_ip,
            &wan_http,
            &wan_dns,
            &local_dns,
        );
        drop((wan_http, wan_dns, local_dns, local_dns_ns, internet_ns));
    });
}

#[allow(clippy::too_many_arguments)]
fn verify_exit_node(
    s: &Scenario,
    dir: &Path,
    admin: &Client,
    agent_bin: &Path,
    [gw_ns, cli_ns, out_ns]: [Netns; 3],
    initial_resolv: &str,
    gw_wan_ip: Ipv4Addr,
    client_wan_ip: Ipv4Addr,
    wan_http: &WanHttpServer,
    wan_dns: &TrackingMockDns,
    local_dns: &TrackingMockDns,
) {
    let mut gw = Node::enroll(s, dir, gw_ns, admin, agent_bin, "gw", true);
    let mut client = Node::enroll_with_resolv(s, dir, cli_ns, admin, agent_bin, "client", initial_resolv);
    let mut outsider = Node::enroll(s, dir, out_ns, admin, agent_bin, "outsider", false);

    let outsider_group = admin.ok("POST", "/groups", Some(json!({ "name": "Outsider" })))["id"].as_i64().unwrap();
    admin.ok("PATCH", &format!("/devices/{}", outsider.id), Some(json!({ "group_ids": [outsider_group] })));
    admin.ok("PATCH", "/settings", Some(json!({ "exit_dns": [WAN_IP.to_string()] })));

    wait_for("all three agents to come online", Duration::from_secs(30), || {
        let devs = admin.ok("GET", "/devices", None);
        let arr = devs.as_array().unwrap();
        arr.len() == 3 && arr.iter().all(|d| d["online"] == json!(true))
    });

    check_dual_opt_in_and_acl(admin, &gw, &client, &outsider);
    check_never_automatic_direct_routing(&gw, &client, client_wan_ip, initial_resolv);
    check_full_tunnel_http_nat_and_dns(&gw, &client, gw_wan_ip, wan_dns, local_dns);
    check_fail_closed_on_revocation(admin, &gw, &client, client_wan_ip, wan_http, local_dns);
    check_clean_restore(&gw, &client, client_wan_ip, initial_resolv);

    for n in [&mut gw, &mut client, &mut outsider] {
        n.daemon.terminate();
    }
}

fn check_dual_opt_in_and_acl(admin: &Client, gw: &Node, client: &Node, outsider: &Node) {
    let gw_ip_str = gw.overlay_ip.to_string();

    // Initially neither local opt-in nor admin approval is set.
    let gw_st = gw.status_json();
    assert_eq!(gw_st["exit_node_advertise"], json!(false));
    assert_eq!(gw_st["exit_node_approved"], json!(false));
    assert!(!has_gw_nft_table(gw) && !ip_forward_enabled(gw));
    assert_eq!(client.status_json()["available_exit_nodes"], json!([]));
    assert_eq!(outsider.status_json()["available_exit_nodes"], json!([]));

    // 1. Local opt-in alone must NOT activate exit_self or advertise gw.
    let adv_out = gw.run_cli(&["exit", "advertise", "on"]);
    assert!(adv_out.contains("Advertise exit node:    on"), "unexpected advertise output:\n{adv_out}");
    wait_for("server to observe gw local exit opt-in", Duration::from_secs(15), || {
        device_by_id(admin, gw.id)["exit_node_enabled"] == json!(true)
    });
    assert_eq!(device_by_id(admin, gw.id)["exit_node_approved"], json!(false));
    let gw_local_only = gw.status_json();
    assert_eq!(gw_local_only["exit_node_advertise"], json!(true));
    assert_eq!(gw_local_only["exit_node_approved"], json!(false));
    assert!(!has_gw_nft_table(gw) && !ip_forward_enabled(gw));
    assert_eq!(client.status_json()["available_exit_nodes"], json!([]));

    // 2. Admin approval alone (with local opt-in off) must NOT activate exit_self or advertise gw.
    gw.run_cli(&["exit", "advertise", "off"]);
    wait_for("server to observe gw local exit opt-out", Duration::from_secs(15), || {
        device_by_id(admin, gw.id)["exit_node_enabled"] == json!(false)
    });
    let approved = admin.ok("PATCH", &format!("/devices/{}", gw.id), Some(json!({ "exit_node_approved": true })));
    assert_eq!(approved["exit_node_approved"], json!(true));
    assert_eq!(approved["exit_node_enabled"], json!(false));
    // Give one brief poll cycle to confirm gw still stays inactive while local advertise=off.
    thread::sleep(Duration::from_millis(750));
    let gw_admin_only = gw.status_json();
    assert_eq!(gw_admin_only["exit_node_advertise"], json!(false));
    assert_eq!(gw_admin_only["exit_node_approved"], json!(false));
    assert!(!has_gw_nft_table(gw) && !ip_forward_enabled(gw));
    assert_eq!(client.status_json()["available_exit_nodes"], json!([]));

    // 3. Both enabled: gw activates exit mode, client sees gw, outsider does NOT (ACL gating).
    gw.run_cli(&["exit", "advertise", "on"]);
    wait_for("gw to activate exit mode and client to discover gw", Duration::from_secs(20), || {
        let gw_s = gw.status_json();
        let cli_s = client.status_json();
        gw_s["exit_node_approved"] == json!(true)
            && has_gw_nft_table(gw)
            && ip_forward_enabled(gw)
            && cli_s["available_exit_nodes"] == json!([{ "ip": gw_ip_str, "name": "gw" }])
    });
    let rules = gw_nft_table(gw);
    assert!(rules.contains("maxseg") && rules.contains("masquerade"), "missing exit nft rules:\n{rules}");
    assert!(client.run_cli(&["exit", "list"]).contains("gw"));

    assert_eq!(outsider.status_json()["available_exit_nodes"], json!([]));
    assert!(outsider.run_cli(&["exit", "list"]).contains("No exit nodes available."));
}

fn check_never_automatic_direct_routing(gw: &Node, client: &Node, client_wan_ip: Ipv4Addr, initial_resolv: &str) {
    let cli_st = client.status_json();
    assert_eq!(cli_st["exit_node_selected"], json!(null));
    assert_eq!(cli_st["exit_node_active"], json!(null));
    assert!(!has_exit_policy_rules(client));
    assert_eq!(exit_table_routes(client).trim(), "");
    assert_eq!(client.resolv_contents(), initial_resolv);

    // Direct WAN HTTP arrives with client's own WAN IP, NOT gw's WAN IP.
    let direct = fetch_wan_whoami(client, &WAN_IP.to_string(), "5").expect("direct WAN HTTP must succeed");
    assert_eq!(direct, format!("peer={client_wan_ip}"), "traffic must go direct before `warren exit use`");

    // Local stub serves internal hosts and returns REFUSED for public names while direct.
    wait_for("client local DNS stub to start", Duration::from_secs(15), || dns_listen(client).is_some());
    let listen = dns_listen(client).unwrap();
    assert_eq!(
        dns_query(client, listen, 1, "gw.warren.internal", TYPE_A),
        Some(DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(gw.overlay_ip) })
    );
    assert_eq!(dns_query(client, listen, 2, "public.example", TYPE_A).expect("REFUSED").rcode, RCODE_REFUSED);
}

fn check_full_tunnel_http_nat_and_dns(
    gw: &Node,
    client: &Node,
    gw_wan_ip: Ipv4Addr,
    wan_dns: &TrackingMockDns,
    local_dns: &TrackingMockDns,
) {
    let gw_ip_str = gw.overlay_ip.to_string();
    let local_dns_before = local_dns.query_count();
    let wan_dns_before = wan_dns.query_count();

    let use_out = client.run_cli(&["exit", "use", "gw"]);
    assert!(use_out.contains("Selected exit node:"), "unexpected exit use output:\n{use_out}");

    wait_for("client to activate full-tunnel exit routing and exit DNS", Duration::from_secs(20), || {
        let st = client.status_json();
        st["exit_node_active"] == json!(gw_ip_str)
            && st["exit_node_active_name"] == json!("gw")
            && st["dns"]["backend"] == json!("resolv-conf")
            && client.resolv_contents().contains("# Managed by warren")
            && has_exit_policy_rules(client)
            && exit_table_routes(client).contains(&format!("dev {}", client.iface))
    });

    // Full-tunnel HTTP to WAN arrives with gw's WAN source IP (confirming tunnel + NAT masquerade).
    wait_for("full-tunnel HTTP through gw NAT", Duration::from_secs(20), || {
        fetch_wan_whoami(client, &WAN_IP.to_string(), "5").as_deref() == Some(&format!("peer={gw_wan_ip}"))
    });

    // Public DNS queries go through gw to wan_dns (NO leak to local_dns!), while internal naming still works.
    let listen = dns_listen(client).expect("DNS stub must remain running");
    assert_eq!(
        dns_query(client, listen, 10, "wan-only.example", TYPE_A),
        Some(DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(WAN_ONLY_ANSWER) })
    );
    assert_eq!(
        dns_query(client, listen, 11, "public.example", TYPE_A),
        Some(DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(WAN_IP) })
    );
    // End-to-end hostname HTTP via /etc/resolv.conf -> stub -> exit tunnel -> wan_dns -> wan_http through gw NAT.
    let by_name = fetch_wan_whoami(client, "public.example", "5").expect("HTTP via exit DNS must succeed");
    assert_eq!(by_name, format!("peer={gw_wan_ip}"));

    let wan_queries = wan_dns.queries_since(wan_dns_before);
    assert!(
        wan_queries.iter().any(|(src, name)| *src == gw_wan_ip && name == "public.example"),
        "expected WAN DNS query for public.example from gw WAN IP {gw_wan_ip}, got: {wan_queries:?}"
    );
    assert!(
        local_dns.queries_since(local_dns_before).is_empty(),
        "local DNS received leaked queries during exit mode: {:?}",
        local_dns.queries_since(local_dns_before)
    );

    // Internal device naming remains intact during exit mode.
    assert_eq!(
        dns_query(client, listen, 12, "gw.warren.internal", TYPE_A),
        Some(DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(gw.overlay_ip) })
    );
    assert_eq!(
        dns_query(client, listen, 13, "client.warren.internal", TYPE_A),
        Some(DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(client.overlay_ip) })
    );
}

fn check_fail_closed_on_revocation(
    admin: &Client,
    gw: &Node,
    client: &Node,
    client_wan_ip: Ipv4Addr,
    wan_http: &WanHttpServer,
    local_dns: &TrackingMockDns,
) {
    admin.ok("PATCH", &format!("/devices/{}", gw.id), Some(json!({ "exit_node_approved": false })));

    wait_for("gw teardown and client fail-closed with live control channel", Duration::from_secs(20), || {
        let cli_s = client.status_json();
        !has_gw_nft_table(gw)
            && !ip_forward_enabled(gw)
            && cli_s["running"] == json!(true)
            && cli_s["state"] == json!("connected")
            && !cli_s["exit_node_selected"].is_null()
            && cli_s["exit_node_active"].is_null()
            && cli_s["available_exit_nodes"] == json!([])
            && exit_table_routes(client).contains("unreachable default")
    });

    let wan_http_before = wan_http.peer_count();
    let local_dns_before = local_dns.query_count();

    // Traffic MUST fail closed and never leak directly to WAN.
    assert!(
        fetch_wan_whoami(client, &WAN_IP.to_string(), "2").is_none(),
        "WAN HTTP must fail closed after exit approval is revoked"
    );
    assert!(
        fetch_wan_whoami(client, "public.example", "2").is_none(),
        "DNS + HTTP must fail closed after exit approval is revoked"
    );
    let leaked_http = wan_http.peers_since(wan_http_before);
    assert!(
        !leaked_http.contains(&client_wan_ip),
        "client leaked direct HTTP traffic to WAN during fail-closed: {leaked_http:?}"
    );
    assert!(
        local_dns.queries_since(local_dns_before).is_empty(),
        "client leaked DNS queries to local resolver during fail-closed: {:?}",
        local_dns.queries_since(local_dns_before)
    );

    // Public DNS returns SERVFAIL while internal device naming stays alive.
    let listen = dns_listen(client).expect("DNS stub stays alive in fail-closed mode");
    assert_eq!(dns_query(client, listen, 20, "public.example", TYPE_A).expect("SERVFAIL").rcode, RCODE_SERVFAIL);
    assert_eq!(
        dns_query(client, listen, 21, "gw.warren.internal", TYPE_A),
        Some(DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(gw.overlay_ip) })
    );

    let exit_status = client.run_cli(&["exit"]);
    assert!(
        exit_status.contains("unavailable"),
        "expected unavailable/blocked status during fail-closed:\n{exit_status}"
    );
}

fn check_clean_restore(gw: &Node, client: &Node, client_wan_ip: Ipv4Addr, initial_resolv: &str) {
    let off_out = client.run_cli(&["exit", "off"]);
    assert!(off_out.contains("Exit node routing: off"), "unexpected exit off output:\n{off_out}");

    wait_for(
        "client to remove exit policy rules, table 51820, and restore resolv.conf",
        Duration::from_secs(20),
        || {
            let st = client.status_json();
            st["exit_node_selected"].is_null()
                && st["exit_node_active"].is_null()
                && st["live_fwmark"] == json!(0)
                && !has_exit_policy_rules(client)
                && exit_table_routes(client).trim().is_empty()
                && client.resolv_contents() == initial_resolv
        },
    );

    // Direct WAN HTTP works again with client's own WAN IP.
    let restored = fetch_wan_whoami(client, &WAN_IP.to_string(), "5").expect("direct WAN HTTP after exit off");
    assert_eq!(restored, format!("peer={client_wan_ip}"));

    // Stub returns to split-DNS only (REFUSED for public names, NOERROR for internal names).
    let listen = dns_listen(client).expect("split-DNS stub stays active for internal domain");
    assert_eq!(dns_query(client, listen, 30, "public.example", TYPE_A).expect("REFUSED").rcode, RCODE_REFUSED);
    assert_eq!(
        dns_query(client, listen, 31, "gw.warren.internal", TYPE_A),
        Some(DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(gw.overlay_ip) })
    );
}
