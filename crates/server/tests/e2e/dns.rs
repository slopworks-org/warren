//! End-to-end split DNS and internal device naming tests across real Linux network namespaces.
//!
//! Covers internal device hostname resolution (local stub + `/etc/hosts` fallback),
//! simultaneous split-DNS forwarding through two independent subnet gateways,
//! fault isolation when one gateway's upstream DNS stalls/fails, and local
//! `warren dns --accept off|on` opt-out and re-enable with OS cleanup.

use super::{
    AsRawFd, Client, Command, Duration, Guard, Instant, Netns, Path, PathBuf, Scenario, Stdio, fs, json, must, thread,
    wait_for,
};
use std::collections::HashMap;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use warren_proto::Kv;

const DOMAIN: &str = "test.warren";
const LANA_PREFIX: &str = "10.50.0";
const LANA_CIDR: &str = "10.50.0.0/24";
const LANA_DNS: &str = "10.50.0.2";
const LANB_PREFIX: &str = "10.60.0";
const LANB_CIDR: &str = "10.60.0.0/24";
const LANB_DNS: &str = "10.60.0.2";

const RCODE_NOERROR: u8 = 0;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// Removes `/etc/netns/<name>` on drop so per-namespace `/etc/hosts` bind mounts never leak.
struct NetnsEtcGuard(PathBuf);

impl NetnsEtcGuard {
    fn create(ns_name: &str) -> Self {
        let dir = PathBuf::from(format!("/etc/netns/{ns_name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("hosts"), "127.0.0.1 localhost\n").unwrap();
        Self(dir)
    }

    fn hosts_path(&self) -> PathBuf {
        self.0.join("hosts")
    }
}

impl Drop for NetnsEtcGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A real `warren` agent running inside its own network namespace.
struct Node {
    name: &'static str,
    ns: Netns,
    etc_guard: NetnsEtcGuard,
    bin: PathBuf,
    etc: PathBuf,
    run: PathBuf,
    iface: String,
    id: i64,
    overlay_ip: Ipv4Addr,
    daemon: Guard,
}

impl Node {
    fn enroll(s: &Scenario, dir: &Path, ns: Netns, admin: &Client, base_bin: &Path, name: &'static str) -> Self {
        let etc_guard = NetnsEtcGuard::create(&ns.name);
        let bin = dir.join(format!("warren-{name}"));
        fs::copy(base_bin, &bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let etc = dir.join(name).join("etc");
        let run = dir.join(name).join("run");
        let short = name.replace('-', "");
        let iface = format!("wr{short}{}", s.tag);
        let token = admin.ok("POST", "/devices/tokens", Some(json!({ "name": name })));
        let server_url = format!("http://{}.1:{}", s.subnet, s.http_port);
        let bin_str = bin.to_str().unwrap();
        let etc_str = etc.to_str().unwrap();
        let run_str = run.to_str().unwrap();
        ns.must(&[
            bin_str,
            "up",
            "--server",
            &server_url,
            "--token",
            token["token"].as_str().unwrap(),
            "--config-dir",
            etc_str,
            "--run-dir",
            run_str,
            "--interface",
            &iface,
        ]);
        let device =
            admin.ok("GET", "/devices", None).as_array().unwrap().iter().find(|d| d["name"] == name).unwrap().clone();
        let id = device["id"].as_i64().unwrap();
        let overlay_ip: Ipv4Addr = device["address"].as_str().unwrap().parse().unwrap();
        let daemon = ns.spawn(
            &[bin_str, "run", "--config-dir", etc_str, "--run-dir", run_str, "--interface", &iface],
            &dir.join(format!("{name}.log")),
        );
        Self { name, ns, etc_guard, bin, etc, run, iface, id, overlay_ip, daemon }
    }

    fn run_cli(&self, extra: &[&str]) -> String {
        let mut args = vec![self.bin.to_str().unwrap()];
        args.extend_from_slice(extra);
        args.extend_from_slice(&[
            "--config-dir",
            self.etc.to_str().unwrap(),
            "--run-dir",
            self.run.to_str().unwrap(),
            "--interface",
            &self.iface,
        ]);
        let out = self.ns.exec(&args);
        assert!(out.status.success(), "{} {:?} failed: {}", self.name, extra, String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn status_kv(&self) -> Option<Kv> {
        let text = fs::read_to_string(self.run.join("status")).ok()?;
        Kv::parse(&text).ok()
    }

    fn dns_listen(&self) -> Option<SocketAddrV4> {
        self.status_kv()?.get("dns_listen")?.parse().ok()
    }

    fn has_route(&self, cidr: &str) -> bool {
        let out = self.ns.exec(&["ip", "route", "show", cidr]);
        if !out.status.success() {
            return false;
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|line| line.starts_with(cidr) && line.contains(&format!("dev {}", self.iface)))
    }

    fn hosts_contents(&self) -> String {
        fs::read_to_string(self.etc_guard.hosts_path()).unwrap_or_default()
    }

    fn dns_query(&self, server: SocketAddrV4, id: u16, name: &str, qtype: u16) -> Option<DnsReply> {
        dns_query_in_ns(&self.ns.name, server, id, name, qtype, Duration::from_secs(4))
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DnsReply {
    rcode: u8,
    ancount: u16,
    ip: Option<Ipv4Addr>,
}

fn encode_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&[0; 6]);
    for label in name.trim_end_matches('.').split('.') {
        buf.push(u8::try_from(label.len()).unwrap());
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
    buf
}

fn decode_qname(pkt: &[u8]) -> Option<(String, usize)> {
    let mut off = 12;
    let mut labels = Vec::new();
    loop {
        let &len = pkt.get(off)?;
        if len == 0 {
            return Some((labels.join("."), off + 1));
        }
        let n = usize::from(len);
        let label = std::str::from_utf8(pkt.get(off + 1..off + 1 + n)?).ok()?;
        labels.push(label.to_ascii_lowercase());
        off += 1 + n;
    }
}

fn encode_dns_a_reply(req: &[u8], q_end: usize, ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q_end + 16);
    resp.extend_from_slice(&req[0..2]); // ID
    resp.extend_from_slice(&0x8580u16.to_be_bytes()); // QR=1, AA=1, RD=1, RA=1, NOERROR
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp.extend_from_slice(&[0; 4]);
    resp.extend_from_slice(&req[12..q_end]);
    resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    resp.extend_from_slice(&30u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());
    resp
}

fn encode_dns_empty_reply(req: &[u8], q_end: usize, rcode: u8) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q_end);
    resp.extend_from_slice(&req[0..2]);
    let flags = 0x8580u16 | u16::from(rcode & 0x0F);
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&[0; 6]);
    resp.extend_from_slice(&req[12..q_end]);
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
        let drop_all = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let drop_flag = Arc::clone(&drop_all);
        let stop_flag = Arc::clone(&stop);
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
                let reply = if let Some(&ip) = map.get(&qname) {
                    if qtype == TYPE_A {
                        encode_dns_a_reply(&buf[..n], q_end, ip)
                    } else {
                        encode_dns_empty_reply(&buf[..n], q_end, RCODE_NOERROR)
                    }
                } else {
                    encode_dns_empty_reply(&buf[..n], q_end, RCODE_NXDOMAIN)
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

struct Topology {
    gw_a: Netns,
    gw_b: Netns,
    client: Netns,
}

fn disable_ipv6(ns: &Netns) {
    ns.must(&["sysctl", "-qw", "net.ipv6.conf.default.disable_ipv6=1", "net.ipv6.conf.all.disable_ipv6=1"]);
}

pub(super) fn run_suite(s: &Scenario) {
    // SAFETY: getuid has no preconditions.
    assert_eq!(unsafe { libc::getuid() }, 0, "the end-to-end test needs root; run scripts/e2e.sh");
    let server_bin = PathBuf::from(env!("CARGO_BIN_EXE_warren-server"));
    let agent_bin = server_bin.with_file_name("warren");
    assert!(agent_bin.exists(), "build the agent first (cargo build --workspace)");
    let server_bin = server_bin.to_str().unwrap();

    let dir = PathBuf::from(must(&["mktemp", "-d", &format!("/var/lib/warren-e2e-{}-XXXXXX", s.tag)]).trim());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

    let alpha_gw_ns = Netns::new(&format!("wdga{}", s.tag), s.subnet);
    let beta_gw_ns = Netns::new(&format!("wdgb{}", s.tag), s.gw_subnet);
    let client_ns = Netns::new(&format!("wdcl{}", s.tag), s.lan_subnet);
    for ns in [&alpha_gw_ns, &beta_gw_ns, &client_ns] {
        disable_ipv6(ns);
    }

    let alpha_lan = Netns::behind(&format!("wdla{}", s.tag), &alpha_gw_ns, LANA_PREFIX);
    let beta_lan = Netns::behind(&format!("wdlb{}", s.tag), &beta_gw_ns, LANB_PREFIX);
    disable_ipv6(&alpha_lan);
    disable_ipv6(&beta_lan);

    let dns_a = LanMockDns::start(&alpha_lan, vec![("app.corp1.local", Ipv4Addr::new(10, 50, 0, 10))]);
    let dns_b = LanMockDns::start(&beta_lan, vec![("db.corp2.local", Ipv4Addr::new(10, 60, 0, 20))]);

    let hub_ip = format!("{}.1", s.subnet);
    let server_iface = format!("wrs{}", s.tag);
    let config = dir.join("server.toml");
    fs::write(
        &config,
        format!(
            "domain = \"{DOMAIN}\"\ndata_dir = \"{}\"\nlisten_http = \"0.0.0.0:{}\"\nlisten_https = \"0.0.0.0:{}\"\n\
             [tls]\nmode = \"self-signed\"\n[wireguard]\nbackend = \"{}\"\ninterface = \"{server_iface}\"\nport = {}\n\
             network = \"{}\"\nendpoint = \"{hub_ip}:{}\"\n[log]\nlevel = \"debug\"\n",
            dir.join("data").display(),
            s.http_port,
            s.https_port,
            s.backend,
            s.wg_port,
            s.network,
            s.wg_port
        ),
    )
    .unwrap();
    let cfg = config.to_str().unwrap();

    let mut create = Command::new(server_bin)
        .args(["--config", cfg, "create-admin", "admin", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    create.stdin.take().unwrap().write_all(b"admin-password-1\n").unwrap();
    assert!(create.wait().unwrap().success());

    let log = fs::File::create(dir.join("server.log")).unwrap();
    let mut server = Guard(Some(
        Command::new(server_bin)
            .args(["--config", cfg])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap(),
    ));
    let mut admin = Client::new(&dir, "admin", s.https_port);
    wait_for("the server", Duration::from_secs(20), || {
        admin.try_request("GET", &admin.admin_url("/api/v1/auth/status"), None, &[]).is_some_and(|r| r.status == 200)
    });
    admin.login("admin", "admin-password-1");

    let topo = Topology { gw_a: alpha_gw_ns, gw_b: beta_gw_ns, client: client_ns };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        verify_split_dns(s, &dir, &admin, &agent_bin, topo, &dns_a);
    }));
    drop(dns_a);
    drop(dns_b);
    drop(alpha_lan);
    drop(beta_lan);
    if let Err(panic) = result {
        eprintln!("---- server log ----\n{}", fs::read_to_string(dir.join("server.log")).unwrap_or_default());
        for f in ["gw-a.log", "gw-b.log", "client.log"] {
            eprintln!("---- {f} ----\n{}", fs::read_to_string(dir.join(f)).unwrap_or_default());
        }
        std::panic::resume_unwind(panic);
    }

    server.terminate();
    assert!(warren_wgctl::link_index(&server_iface).is_none(), "hub interface left behind");
    fs::remove_dir_all(dir).unwrap();
}

fn verify_split_dns(s: &Scenario, dir: &Path, admin: &Client, agent_bin: &Path, topo: Topology, dns_a: &LanMockDns) {
    let mut gw_a = Node::enroll(s, dir, topo.gw_a, admin, agent_bin, "gw-a");
    let mut gw_b = Node::enroll(s, dir, topo.gw_b, admin, agent_bin, "gw-b");
    let mut client = Node::enroll(s, dir, topo.client, admin, agent_bin, "client");

    wait_for("all three agents to come online", Duration::from_secs(30), || {
        let devs = admin.ok("GET", "/devices", None);
        let arr = devs.as_array().unwrap();
        arr.len() == 3 && arr.iter().all(|d| d["online"] == json!(true))
    });

    // Enable both gateways and advertise their LAN subnets.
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

    // Configure split DNS rules pointing at the two LAN DNS servers.
    let r1 = admin.api(
        "POST",
        "/dns/rules",
        Some(json!({ "domain": "corp1.local", "nameservers": [LANA_DNS], "label": "Corp 1" })),
    );
    assert_eq!(r1.status, 201, "create corp1.local rule failed: {}", r1.body);
    let r2 = admin.api(
        "POST",
        "/dns/rules",
        Some(json!({ "domain": "corp2.local", "nameservers": [LANB_DNS], "label": "Corp 2" })),
    );
    assert_eq!(r2.status, 201, "create corp2.local rule failed: {}", r2.body);

    wait_for("client to install both LAN routes and split-DNS config", Duration::from_secs(30), || {
        client.has_route(LANA_CIDR)
            && client.has_route(LANB_CIDR)
            && client.dns_listen().is_some()
            && client.status_kv().is_some_and(|kv| {
                kv.get("dns_domain") == Some("warren.internal") && kv.get_all("dns_rule").count() == 2
            })
    });

    let listen = client.dns_listen().unwrap();
    check_internal_and_split_dns(&gw_a, &gw_b, &client, listen);
    check_fault_isolation_and_opt_out(&gw_b, &mut client, listen, dns_a);

    gw_a.daemon.terminate();
    gw_b.daemon.terminate();
}

fn check_internal_and_split_dns(gw_a: &Node, gw_b: &Node, client: &Node, listen: SocketAddrV4) {
    // 1. Verify internal device names resolve via local DNS stub AND `/etc/hosts` fallback.
    for (fqdn, expected_ip) in [
        ("gw-a.warren.internal", gw_a.overlay_ip),
        ("gw-b.warren.internal", gw_b.overlay_ip),
        ("client.warren.internal", client.overlay_ip),
    ] {
        let reply = client.dns_query(listen, 10, fqdn, TYPE_A).expect("internal A reply");
        assert_eq!(reply, DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(expected_ip) }, "{fqdn}");
    }
    let aaaa = client.dns_query(listen, 11, "gw-a.warren.internal", TYPE_AAAA).expect("internal AAAA reply");
    assert_eq!(aaaa, DnsReply { rcode: RCODE_NOERROR, ancount: 0, ip: None }, "AAAA must be NODATA");
    let nx = client.dns_query(listen, 12, "unknown.warren.internal", TYPE_A).expect("internal NXDOMAIN reply");
    assert_eq!(nx.rcode, RCODE_NXDOMAIN);
    let refused = client.dns_query(listen, 13, "example.com", TYPE_A).expect("public REFUSED reply");
    assert_eq!(refused.rcode, RCODE_REFUSED);

    let hosts_text = client.hosts_contents();
    assert!(
        hosts_text.contains("# BEGIN WARREN MANAGED HOSTS")
            && hosts_text.contains(&format!("{} gw-a.warren.internal", gw_a.overlay_ip))
            && hosts_text.contains(&format!("{} gw-b.warren.internal", gw_b.overlay_ip))
            && hosts_text.contains(&format!("{} client.warren.internal", client.overlay_ip)),
        "expected managed /etc/hosts entries:\n{hosts_text}"
    );

    // 2. Verify simultaneous split DNS resolution through Gateway A and Gateway B.
    wait_for("split DNS resolution through both gateways", Duration::from_secs(20), || {
        client.dns_query(listen, 20, "app.corp1.local", TYPE_A)
            == Some(DnsReply { rcode: RCODE_NOERROR, ancount: 1, ip: Some(Ipv4Addr::new(10, 50, 0, 10)) })
            && client.dns_query(listen, 21, "db.corp2.local", TYPE_A)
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
    // 3. Fault isolation: blackhole LAN A's DNS -> corp1.local returns SERVFAIL while
    //    corp2.local and gw-b.warren.internal STILL resolve immediately without stalling.
    dns_a.set_blackhole(true);
    let client_ns_name = client.ns.name.clone();
    let stalled_query = thread::spawn(move || {
        dns_query_in_ns(&client_ns_name, listen, 30, "app.corp1.local", TYPE_A, Duration::from_secs(4))
    });
    thread::sleep(Duration::from_millis(50));

    let healthy_start = Instant::now();
    let corp2 = client.dns_query(listen, 31, "db.corp2.local", TYPE_A).expect("corp2 while corp1 stalled");
    let internal = client.dns_query(listen, 32, "gw-b.warren.internal", TYPE_A).expect("internal while corp1 stalled");
    assert!(
        healthy_start.elapsed() < Duration::from_millis(500),
        "healthy zones stalled behind dead corp1.local: {:?}",
        healthy_start.elapsed()
    );
    assert_eq!(corp2.ip, Some(Ipv4Addr::new(10, 60, 0, 20)));
    assert_eq!(internal.ip, Some(gw_b.overlay_ip));

    let failed = stalled_query.join().unwrap().expect("SERVFAIL reply for blackholed corp1.local");
    assert_eq!(failed.rcode, RCODE_SERVFAIL);

    // 4. Local opt-out via `warren dns --accept off` tears down stub and cleans `/etc/hosts`,
    //    then `warren dns --accept on` restores everything cleanly.
    let off_out = client.run_cli(&["dns", "--accept", "off"]);
    assert!(off_out.contains("Accept DNS:             off"), "unexpected opt-out output: {off_out}");
    wait_for("client to stop local DNS stub and clean /etc/hosts on opt-out", Duration::from_secs(15), || {
        client.dns_listen().is_none()
            && client.status_kv().is_some_and(|kv| kv.get("dns_backend") == Some("opted_out"))
            && !client.hosts_contents().contains("# BEGIN WARREN MANAGED HOSTS")
    });
    assert!(
        dns_query_in_ns(&client.ns.name, listen, 40, "gw-b.warren.internal", TYPE_A, Duration::from_millis(300))
            .is_none(),
        "local stub must stop answering after opt-out"
    );

    let on_out = client.run_cli(&["dns", "--accept", "on"]);
    assert!(on_out.contains("Accept DNS:             on"), "unexpected opt-in output: {on_out}");
    wait_for("client to restart local DNS stub and restore /etc/hosts", Duration::from_secs(15), || {
        client.dns_listen().is_some() && client.hosts_contents().contains("# BEGIN WARREN MANAGED HOSTS")
    });
    let listen_after = client.dns_listen().unwrap();
    let gw_b_after = client.dns_query(listen_after, 41, "gw-b.warren.internal", TYPE_A).expect("internal after opt-in");
    assert_eq!(gw_b_after.ip, Some(gw_b.overlay_ip));
    let corp2_after = client.dns_query(listen_after, 42, "db.corp2.local", TYPE_A).expect("corp2 after opt-in");
    assert_eq!(corp2_after.ip, Some(Ipv4Addr::new(10, 60, 0, 20)));

    // Clean daemon shutdown also strips `/etc/hosts` managed block.
    client.daemon.terminate();
    assert!(
        !client.hosts_contents().contains("# BEGIN WARREN MANAGED HOSTS"),
        "daemon shutdown must strip managed /etc/hosts entries:\n{}",
        client.hosts_contents()
    );
}
