//! End-to-end subnet routing tests across real Linux network namespaces.
//!
//! Covers hybrid gateway opt-in, simultaneous multi-gateway routing with NAT
//! masquerade, direct underlay traffic preservation, device-group / ACL
//! isolation, client local opt-out, and route/gateway teardown cleanup.

use super::{Client, Command, Duration, Guard, Netns, Path, PathBuf, Scenario, Stdio, fs, json, must, wait_for};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

const DOMAIN: &str = "test.warren";
const LAN1_PREFIX: &str = "198.51.100";
const LAN1_CIDR: &str = "198.51.100.0/24";
const LAN1_TARGET: &str = "198.51.100.2";
const LAN2_PREFIX: &str = "203.0.113";
const LAN2_CIDR: &str = "203.0.113.0/24";
const LAN2_TARGET: &str = "203.0.113.2";

/// A test agent running inside its own network namespace with its own binary copy.
struct Node {
    name: &'static str,
    ns: Netns,
    bin: PathBuf,
    etc: PathBuf,
    run: PathBuf,
    iface: String,
    id: i64,
    daemon: Guard,
}

impl Node {
    fn enroll(s: &Scenario, dir: &Path, ns: Netns, admin: &Client, base_bin: &Path, name: &'static str) -> Self {
        let bin = dir.join(format!("warren-{name}"));
        fs::copy(base_bin, &bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let etc = dir.join(name).join("etc");
        let run = dir.join(name).join("run");
        let iface = format!("wr{name}{}", s.tag);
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
        let daemon = ns.spawn(
            &[bin_str, "run", "--config-dir", etc_str, "--run-dir", run_str, "--interface", &iface],
            &dir.join(format!("{name}.log")),
        );
        Self { name, ns, bin, etc, run, iface, id, daemon }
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

    fn has_route(&self, cidr: &str) -> bool {
        let out = self.ns.exec(&["ip", "route", "show", cidr]);
        if !out.status.success() {
            return false;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines().any(|line| line.starts_with(cidr) && line.contains(&format!("dev {}", self.iface)))
    }

    fn can_ping(&self, target: &str) -> bool {
        self.ns.exec(&["ping", "-q", "-c", "1", "-W", "1", target]).status.success()
    }

    fn has_gw_nft_table(&self) -> bool {
        self.ns.exec(&["nft", "list", "table", "inet", "warren_gw"]).status.success()
    }

    fn ip_forward_enabled(&self) -> bool {
        let out = self.ns.exec(&["cat", "/proc/sys/net/ipv4/ip_forward"]);
        out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "1"
    }
}

struct Topology {
    gw1: Netns,
    gw2: Netns,
    client: Netns,
    isolated: Netns,
    _lan1: Netns,
    _lan2: Netns,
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

    let gw1_ns = Netns::new(&format!("wgw1{}", s.tag), s.subnet);
    let gw2_ns = Netns::new(&format!("wgw2{}", s.tag), s.gw_subnet);
    let client_ns = Netns::new(&format!("wcli{}", s.tag), s.lan_subnet);
    let isolated_ns = Netns::new(&format!("wiso{}", s.tag), s.acl_subnet);
    for ns in [&gw1_ns, &gw2_ns, &client_ns, &isolated_ns] {
        disable_ipv6(ns);
    }
    // Start gateways with IPv4 forwarding off so the agent itself must enable and restore it.
    gw1_ns.must(&["sysctl", "-qw", "net.ipv4.ip_forward=0"]);
    gw2_ns.must(&["sysctl", "-qw", "net.ipv4.ip_forward=0"]);

    // Private external LANs behind gw1 and gw2; neither LAN host has a route to 10.77.0.0/16.
    let lan1 = Netns::behind(&format!("wlan1{}", s.tag), &gw1_ns, LAN1_PREFIX);
    let lan2 = Netns::behind(&format!("wlan2{}", s.tag), &gw2_ns, LAN2_PREFIX);
    for lan in [&lan1, &lan2] {
        disable_ipv6(lan);
        let routes = String::from_utf8_lossy(&lan.exec(&["ip", "route", "show"]).stdout).into_owned();
        assert!(!routes.contains("10.77."), "LAN host must not have an overlay route: {routes}");
    }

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

    let topo =
        Topology { gw1: gw1_ns, gw2: gw2_ns, client: client_ns, isolated: isolated_ns, _lan1: lan1, _lan2: lan2 };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        verify_subnet_routing(s, &dir, &admin, &agent_bin, topo);
    }));
    if let Err(panic) = result {
        eprintln!("---- server log ----\n{}", fs::read_to_string(dir.join("server.log")).unwrap_or_default());
        for f in ["gw1.log", "gw2.log", "client.log", "isolated.log"] {
            eprintln!("---- {f} ----\n{}", fs::read_to_string(dir.join(f)).unwrap_or_default());
        }
        std::panic::resume_unwind(panic);
    }

    server.terminate();
    assert!(warren_wgctl::link_index(&server_iface).is_none(), "hub interface left behind");
    assert!(
        !Command::new("nft").args(["list", "table", "inet", "warren"]).output().unwrap().status.success(),
        "nft table inet warren left behind"
    );
    fs::remove_dir_all(dir).unwrap();
}

fn verify_subnet_routing(s: &Scenario, dir: &Path, admin: &Client, agent_bin: &Path, topo: Topology) {
    let mut gw1 = Node::enroll(s, dir, topo.gw1, admin, agent_bin, "gw1");
    let mut gw2 = Node::enroll(s, dir, topo.gw2, admin, agent_bin, "gw2");
    let mut client = Node::enroll(s, dir, topo.client, admin, agent_bin, "client");
    let mut isolated = Node::enroll(s, dir, topo.isolated, admin, agent_bin, "isolated");

    // Place `isolated` in its own device group without ACL rules to the gateways.
    let iso_group = admin.ok("POST", "/groups", Some(json!({ "name": "Isolated" })));
    let iso_group_id = iso_group["id"].as_i64().unwrap();
    admin.ok("PATCH", &format!("/devices/{}", isolated.id), Some(json!({ "group_ids": [iso_group_id] })));

    wait_for("all four agents to come online", Duration::from_secs(30), || {
        let devs = admin.ok("GET", "/devices", None);
        let arr = devs.as_array().unwrap();
        arr.len() == 4 && arr.iter().all(|d| d["online"] == json!(true))
    });

    let r2_id = check_hybrid_and_multi_gateway(admin, &gw1, &gw2, &client);
    check_direct_and_acl_isolation(s, admin, &gw1, &client, &isolated);
    check_client_opt_out_and_teardown(admin, &gw1, &gw2, &client, &isolated, r2_id);

    gw1.daemon.terminate();
    gw2.daemon.terminate();
    client.daemon.terminate();
    isolated.daemon.terminate();
}

/// Verifies hybrid gateway opt-in and simultaneous multi-gateway reachability with status output.
fn check_hybrid_and_multi_gateway(admin: &Client, gw1: &Node, gw2: &Node, client: &Node) -> i64 {
    // 1. Hybrid gateway opt-in: server route alone does not activate forwarding until gateway opts in.
    let r1 = admin.ok(
        "POST",
        &format!("/devices/{}/routes", gw1.id),
        Some(json!({ "cidr": LAN1_CIDR, "label": "Office LAN", "enabled": true })),
    );
    assert_eq!(r1["active"], json!(false), "route must stay inactive while gateway=off");
    let gw1_routes_out = gw1.run_cli(&["routes"]);
    assert!(gw1_routes_out.contains("Gateway:                off"), "expected gateway=off: {gw1_routes_out}");
    assert!(!gw1.has_gw_nft_table(), "gw1 must not create warren_gw table while gateway=off");
    assert!(!client.has_route(LAN1_CIDR), "client must not receive route before gw1 opts in");
    assert!(!client.can_ping(LAN1_TARGET), "client must not reach LAN1 before gw1 opts in");

    let opt_in = gw1.run_cli(&["routes", "--gateway", "on"]);
    assert!(opt_in.contains("Gateway:                on"), "expected gateway=on: {opt_in}");
    wait_for("client to install LAN1 route and reach LAN1 through gw1 NAT", Duration::from_secs(30), || {
        gw1.has_gw_nft_table() && client.has_route(LAN1_CIDR) && client.can_ping(LAN1_TARGET)
    });
    assert!(gw1.ip_forward_enabled(), "gw1 must enable IPv4 forwarding when serving routes");

    // 2. Simultaneous multi-gateway: enable LAN2 on gw2 and verify client reaches both LANs.
    let r2 = admin.ok(
        "POST",
        &format!("/devices/{}/routes", gw2.id),
        Some(json!({ "cidr": LAN2_CIDR, "label": "Lab LAN", "enabled": true })),
    );
    let r2_id = r2["id"].as_i64().unwrap();
    gw2.run_cli(&["routes", "--gateway", "on"]);
    wait_for("client to reach both LAN1 and LAN2 simultaneously", Duration::from_secs(30), || {
        gw2.has_gw_nft_table()
            && client.has_route(LAN1_CIDR)
            && client.has_route(LAN2_CIDR)
            && client.can_ping(LAN1_TARGET)
            && client.can_ping(LAN2_TARGET)
    });

    let client_status = client.run_cli(&["status"]);
    assert!(
        client_status.contains("External routes: accepting")
            && client_status.contains(LAN1_CIDR)
            && client_status.contains("Office LAN")
            && client_status.contains(LAN2_CIDR)
            && client_status.contains("Lab LAN"),
        "unexpected client status:\n{client_status}"
    );
    let gw1_status = gw1.run_cli(&["status"]);
    assert!(
        gw1_status.contains(&format!("Gateway:    enabled — serving {LAN1_CIDR} (Office LAN)")),
        "unexpected gw1 status:\n{gw1_status}"
    );
    r2_id
}

/// Verifies unrelated underlay traffic stays direct and ACLs gate isolated device access.
fn check_direct_and_acl_isolation(s: &Scenario, admin: &Client, gw1: &Node, client: &Node, isolated: &Node) {
    // 3. Unrelated traffic stays direct: no default route via Warren and underlay hosts stay direct.
    let default_route =
        String::from_utf8_lossy(&client.ns.exec(&["ip", "route", "show", "default"]).stdout).into_owned();
    assert!(!default_route.contains(&client.iface), "default route must not traverse Warren: {default_route}");
    let client_underlay_gw = format!("{}.1", s.lan_subnet);
    let hub_underlay_ip = format!("{}.1", s.subnet);
    for direct_ip in [&client_underlay_gw, &hub_underlay_ip] {
        let route_get =
            String::from_utf8_lossy(&client.ns.exec(&["ip", "route", "get", direct_ip]).stdout).into_owned();
        assert!(
            route_get.contains(&format!("dev {}d", client.ns.name)) && !route_get.contains(&client.iface),
            "unrelated underlay traffic to {direct_ip} must stay direct: {route_get}"
        );
        assert!(client.can_ping(direct_ip), "client must still reach {direct_ip} directly");
    }

    // 4. ACL / group isolation: isolated device gets no routes until an ACL grants access to gw1.
    assert!(!isolated.has_route(LAN1_CIDR), "isolated device must not receive LAN1 route without ACL");
    assert!(!isolated.has_route(LAN2_CIDR), "isolated device must not receive LAN2 route without ACL");
    assert!(!isolated.can_ping(LAN1_TARGET), "isolated device must not reach LAN1 without ACL");

    admin.ok(
        "POST",
        "/acl",
        Some(json!({ "src": format!("device:{}", isolated.id), "dst": format!("device:{}", gw1.id) })),
    );
    wait_for("isolated device to receive LAN1 route and reach LAN1 after ACL grant", Duration::from_secs(30), || {
        isolated.has_route(LAN1_CIDR) && isolated.can_ping(LAN1_TARGET)
    });
    assert!(!isolated.has_route(LAN2_CIDR), "isolated device must still not receive gw2's LAN2 route");
    assert!(!isolated.can_ping(LAN2_TARGET), "isolated device must still not reach LAN2");
}

/// Verifies client local opt-out, re-enable, admin disable, and gateway opt-out teardown.
fn check_client_opt_out_and_teardown(
    admin: &Client,
    gw1: &Node,
    gw2: &Node,
    client: &Node,
    isolated: &Node,
    r2_id: i64,
) {
    // 5. Client local opt-out: remove external routes locally, verify status, then opt back in.
    client.run_cli(&["routes", "--accept", "off"]);
    wait_for("client to drop both external routes on local opt-out", Duration::from_secs(15), || {
        !client.has_route(LAN1_CIDR) && !client.has_route(LAN2_CIDR)
    });
    assert!(!client.can_ping(LAN1_TARGET), "opted-out client must not reach LAN1");
    assert!(!client.can_ping(LAN2_TARGET), "opted-out client must not reach LAN2");
    let opted_out_status = client.run_cli(&["status"]);
    assert!(
        opted_out_status.contains("External routes: opted out locally")
            && opted_out_status.contains("[opted out locally]"),
        "expected opted-out status:\n{opted_out_status}"
    );

    client.run_cli(&["routes", "--accept", "on"]);
    wait_for("client to restore both external routes and reachability", Duration::from_secs(20), || {
        client.has_route(LAN1_CIDR)
            && client.has_route(LAN2_CIDR)
            && client.can_ping(LAN1_TARGET)
            && client.can_ping(LAN2_TARGET)
    });

    // 6. Disable / gateway opt-out cleanup: admin disable on gw2 + local opt-out on gw1.
    admin.ok("PATCH", &format!("/devices/{}/routes/{r2_id}", gw2.id), Some(json!({ "enabled": false })));
    wait_for("gw2 disable to withdraw LAN2 route and clean up warren_gw table", Duration::from_secs(20), || {
        !client.has_route(LAN2_CIDR) && !gw2.has_gw_nft_table()
    });
    assert!(!client.can_ping(LAN2_TARGET), "client must not reach LAN2 after admin disable");
    assert!(client.can_ping(LAN1_TARGET), "LAN1 must remain reachable while gw1 is active");

    gw1.run_cli(&["routes", "--gateway", "off"]);
    wait_for("gw1 opt-out to withdraw LAN1 route and remove warren_gw table", Duration::from_secs(20), || {
        !client.has_route(LAN1_CIDR)
            && !isolated.has_route(LAN1_CIDR)
            && !gw1.has_gw_nft_table()
            && !gw1.ip_forward_enabled()
    });
    assert!(!client.can_ping(LAN1_TARGET), "client must not reach LAN1 after gw1 opts out");
}
