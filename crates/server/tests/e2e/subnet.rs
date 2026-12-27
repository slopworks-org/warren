//! End-to-end subnet routing tests across real Linux network namespaces.
//!
//! Covers hybrid gateway opt-in, simultaneous multi-gateway routing with NAT
//! masquerade, direct underlay traffic preservation, device-group / ACL
//! isolation, client local opt-out, and route/gateway teardown cleanup.

use super::{Client, Duration, Netns, Node, Path, Scenario, ServerHarness, json, wait_for};

const LAN1_PREFIX: &str = "198.51.100";
const LAN1_CIDR: &str = "198.51.100.0/24";
const LAN1_TARGET: &str = "198.51.100.2";
const LAN2_PREFIX: &str = "203.0.113";
const LAN2_CIDR: &str = "203.0.113.0/24";
const LAN2_TARGET: &str = "203.0.113.2";

fn has_gw_nft_table(node: &Node) -> bool {
    node.ns.exec(&["nft", "list", "table", "inet", "warren_gw"]).status.success()
}

fn ip_forward_enabled(node: &Node) -> bool {
    let out = node.ns.exec(&["cat", "/proc/sys/net/ipv4/ip_forward"]);
    out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "1"
}

pub(super) fn run_suite(s: &Scenario) {
    let gw1_ns = Netns::new(&format!("wgw1{}", s.tag), s.subnet);
    let gw2_ns = Netns::new(&format!("wgw2{}", s.tag), s.gw_subnet);
    let client_ns = Netns::new(&format!("wcli{}", s.tag), s.lan_subnet);
    let isolated_ns = Netns::new(&format!("wiso{}", s.tag), s.acl_subnet);
    for ns in [&gw1_ns, &gw2_ns, &client_ns, &isolated_ns] {
        ns.disable_ipv6();
    }
    gw1_ns.must(&["sysctl", "-qw", "net.ipv4.ip_forward=0"]);
    gw2_ns.must(&["sysctl", "-qw", "net.ipv4.ip_forward=0"]);

    let lan1 = Netns::behind(&format!("wlan1{}", s.tag), &gw1_ns, LAN1_PREFIX);
    let lan2 = Netns::behind(&format!("wlan2{}", s.tag), &gw2_ns, LAN2_PREFIX);
    for lan in [&lan1, &lan2] {
        lan.disable_ipv6();
        let routes = String::from_utf8_lossy(&lan.exec(&["ip", "route", "show"]).stdout).into_owned();
        assert!(!routes.contains("10.77."), "LAN host must not have an overlay route: {routes}");
    }

    ServerHarness::start(s, true).run(
        &["gw1.log", "gw2.log", "client.log", "isolated.log"],
        true,
        |dir, agent_bin, admin| {
            verify_subnet_routing(s, dir, admin, agent_bin, [gw1_ns, gw2_ns, client_ns, isolated_ns]);
            drop((lan1, lan2));
        },
    );
}

fn verify_subnet_routing(
    s: &Scenario,
    dir: &Path,
    admin: &Client,
    agent_bin: &Path,
    [gw1_ns, gw2_ns, cli_ns, iso_ns]: [Netns; 4],
) {
    let mut gw1 = Node::enroll(s, dir, gw1_ns, admin, agent_bin, "gw1", false);
    let mut gw2 = Node::enroll(s, dir, gw2_ns, admin, agent_bin, "gw2", false);
    let mut client = Node::enroll(s, dir, cli_ns, admin, agent_bin, "client", false);
    let mut isolated = Node::enroll(s, dir, iso_ns, admin, agent_bin, "isolated", false);

    let iso_group_id = admin.ok("POST", "/groups", Some(json!({ "name": "Isolated" })))["id"].as_i64().unwrap();
    admin.ok("PATCH", &format!("/devices/{}", isolated.id), Some(json!({ "group_ids": [iso_group_id] })));

    wait_for("all four agents to come online", Duration::from_secs(30), || {
        let devs = admin.ok("GET", "/devices", None);
        let arr = devs.as_array().unwrap();
        arr.len() == 4 && arr.iter().all(|d| d["online"] == json!(true))
    });

    let r2_id = check_hybrid_and_multi_gateway(admin, &gw1, &gw2, &client);
    check_direct_and_acl_isolation(s, admin, &gw1, &client, &isolated);
    check_client_opt_out_and_teardown(admin, &gw1, &gw2, &client, &isolated, r2_id);

    for n in [&mut gw1, &mut gw2, &mut client, &mut isolated] {
        n.daemon.terminate();
    }
}

fn check_hybrid_and_multi_gateway(admin: &Client, gw1: &Node, gw2: &Node, client: &Node) -> i64 {
    let r1 = admin.ok(
        "POST",
        &format!("/devices/{}/routes", gw1.id),
        Some(json!({ "cidr": LAN1_CIDR, "label": "Office LAN", "enabled": true })),
    );
    assert_eq!(r1["active"], json!(false), "route must stay inactive while gateway=off");
    assert!(gw1.run_cli(&["routes"]).contains("Gateway:                off"));
    assert!(!has_gw_nft_table(gw1) && !client.has_route(LAN1_CIDR) && !client.can_ping(LAN1_TARGET));

    assert!(gw1.run_cli(&["routes", "--gateway", "on"]).contains("Gateway:                on"));
    wait_for("client to install LAN1 route and reach LAN1 through gw1 NAT", Duration::from_secs(30), || {
        has_gw_nft_table(gw1) && client.has_route(LAN1_CIDR) && client.can_ping(LAN1_TARGET)
    });
    assert!(ip_forward_enabled(gw1), "gw1 must enable IPv4 forwarding when serving routes");

    let r2_id = admin.ok(
        "POST",
        &format!("/devices/{}/routes", gw2.id),
        Some(json!({ "cidr": LAN2_CIDR, "label": "Lab LAN", "enabled": true })),
    )["id"]
        .as_i64()
        .unwrap();
    gw2.run_cli(&["routes", "--gateway", "on"]);
    wait_for("client to reach both LAN1 and LAN2 simultaneously", Duration::from_secs(30), || {
        has_gw_nft_table(gw2)
            && client.has_route(LAN1_CIDR)
            && client.has_route(LAN2_CIDR)
            && client.can_ping(LAN1_TARGET)
            && client.can_ping(LAN2_TARGET)
    });

    let client_status = client.run_cli(&["status"]);
    assert!(
        ["External routes: accepting", LAN1_CIDR, "Office LAN", LAN2_CIDR, "Lab LAN"]
            .iter()
            .all(|s| client_status.contains(s)),
        "unexpected client status:\n{client_status}"
    );
    let gw1_status = gw1.run_cli(&["status"]);
    assert!(gw1_status.contains(&format!("Gateway:    enabled — serving {LAN1_CIDR} (Office LAN)")), "{gw1_status}");
    r2_id
}

fn check_direct_and_acl_isolation(s: &Scenario, admin: &Client, gw1: &Node, client: &Node, isolated: &Node) {
    let default_route =
        String::from_utf8_lossy(&client.ns.exec(&["ip", "route", "show", "default"]).stdout).into_owned();
    assert!(!default_route.contains(&client.iface), "default route must not traverse Warren: {default_route}");
    for direct_ip in [format!("{}.1", s.lan_subnet), format!("{}.1", s.subnet)] {
        let route_get =
            String::from_utf8_lossy(&client.ns.exec(&["ip", "route", "get", &direct_ip]).stdout).into_owned();
        assert!(
            route_get.contains(&format!("dev {}d", client.ns.name)) && !route_get.contains(&client.iface),
            "unrelated underlay traffic to {direct_ip} must stay direct: {route_get}"
        );
        assert!(client.can_ping(&direct_ip));
    }

    assert!(!isolated.has_route(LAN1_CIDR) && !isolated.has_route(LAN2_CIDR) && !isolated.can_ping(LAN1_TARGET));
    admin.ok(
        "POST",
        "/acl",
        Some(json!({ "src": format!("device:{}", isolated.id), "dst": format!("device:{}", gw1.id) })),
    );
    wait_for("isolated device to receive LAN1 route and reach LAN1 after ACL grant", Duration::from_secs(30), || {
        isolated.has_route(LAN1_CIDR) && isolated.can_ping(LAN1_TARGET)
    });
    assert!(!isolated.has_route(LAN2_CIDR) && !isolated.can_ping(LAN2_TARGET));
}

fn check_client_opt_out_and_teardown(
    admin: &Client,
    gw1: &Node,
    gw2: &Node,
    client: &Node,
    isolated: &Node,
    r2_id: i64,
) {
    client.run_cli(&["routes", "--accept", "off"]);
    wait_for("client to drop both external routes on local opt-out", Duration::from_secs(15), || {
        !client.has_route(LAN1_CIDR) && !client.has_route(LAN2_CIDR)
    });
    assert!(!client.can_ping(LAN1_TARGET) && !client.can_ping(LAN2_TARGET));
    let opted_out = client.run_cli(&["status"]);
    assert!(opted_out.contains("External routes: opted out locally") && opted_out.contains("[opted out locally]"));

    client.run_cli(&["routes", "--accept", "on"]);
    wait_for("client to restore both external routes and reachability", Duration::from_secs(20), || {
        client.has_route(LAN1_CIDR)
            && client.has_route(LAN2_CIDR)
            && client.can_ping(LAN1_TARGET)
            && client.can_ping(LAN2_TARGET)
    });

    admin.ok("PATCH", &format!("/devices/{}/routes/{r2_id}", gw2.id), Some(json!({ "enabled": false })));
    wait_for("gw2 disable to withdraw LAN2 route and clean up warren_gw table", Duration::from_secs(20), || {
        !client.has_route(LAN2_CIDR) && !has_gw_nft_table(gw2)
    });
    assert!(!client.can_ping(LAN2_TARGET) && client.can_ping(LAN1_TARGET));

    gw1.run_cli(&["routes", "--gateway", "off"]);
    wait_for("gw1 opt-out to withdraw LAN1 route and remove warren_gw table", Duration::from_secs(20), || {
        !client.has_route(LAN1_CIDR)
            && !isolated.has_route(LAN1_CIDR)
            && !has_gw_nft_table(gw1)
            && !ip_forward_enabled(gw1)
    });
    assert!(!client.can_ping(LAN1_TARGET));
}
