//! Integration tests for subnet routing through gateway devices (Issue #119).

#![allow(clippy::unwrap_used, reason = "test fixtures and API replies must satisfy the contract")]

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use warren_proto::{AgentConfig, CONFIG_PATH, Ipv4Cidr, Kv, PeerRoute, SubnetRoute, codec};
use warren_server::acl::Subject;
use warren_server::agent_api::control_router;
use warren_server::api;
use warren_server::config::{Config, TlsMode};
use warren_server::db::Db;
use warren_server::http::ClientIp;
use warren_server::state::AppState;
use warren_server::tls::CertStore;
use warren_server::util::sha256_hex;
use warren_server::wg::Backend;

const E2EE_POLL: &str = "e2ee=1&session=0123456789abcdef0123456789abcdef";

fn make_state() -> Arc<AppState> {
    let config = Config::from_toml("domain = 'warren.test'\n[tls]\nmode = 'self-signed'").unwrap();
    let certs = Arc::new(CertStore::new(TlsMode::SelfSigned, PathBuf::new(), config.admin_host(), None, None).unwrap());
    Arc::new(AppState::new(config, Db::memory().unwrap(), &[2; 32], [3; 32], certs, Backend::None))
}

fn key_for(seed: u8) -> String {
    codec::encode_key(&x25519_dalek::x25519([seed; 32], x25519_dalek::X25519_BASEPOINT_BYTES))
}

fn ip(host: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 77, 0, host)
}

fn add_device(state: &AppState, user_id: i64, name: &str, host: u8, os: &str) -> i64 {
    let id = state.db.create_device(user_id, name, &key_for(host + 10), ip(host)).unwrap();
    if !os.is_empty() {
        state.db.device_report(id, name, os, "0.4.0", None, None, false).unwrap();
    }
    id
}

async fn api_call(
    router: &Router,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .extension(ClientIp(Ipv4Addr::LOCALHOST.into()));
    let body = match body {
        Some(v) => {
            builder = builder.header(CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = router.clone().oneshot(builder.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, val)
}

async fn post_route(router: &Router, token: &str, device_id: i64, body: Value) -> (StatusCode, Value) {
    api_call(router, token, Method::POST, &format!("/devices/{device_id}/routes"), Some(body)).await
}

async fn patch_route(router: &Router, token: &str, device_id: i64, route_id: i64, body: Value) -> (StatusCode, Value) {
    api_call(router, token, Method::PATCH, &format!("/devices/{device_id}/routes/{route_id}"), Some(body)).await
}

async fn poll_config(control: &Router, host: u8, query: &str) -> AgentConfig {
    let req = Request::get(format!("{CONFIG_PATH}?{query}"))
        .extension(ConnectInfo(SocketAddr::from((ip(host), 50505))))
        .body(Body::empty())
        .unwrap();
    let resp = control.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    let kv = Kv::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
    AgentConfig::from_kv(&kv).unwrap()
}

#[tokio::test]
async fn route_crud_audit_and_device_view_active_flag() {
    let state = make_state();
    let alice = state.db.create_user("alice", "h", "user").unwrap().id;
    let bob = state.db.create_user("bob", "h", "user").unwrap().id;
    state.db.create_api_token(alice, "t", &sha256_hex(b"alice-tok")).unwrap();
    state.db.create_api_token(bob, "t", &sha256_hex(b"bob-tok")).unwrap();
    let gw = add_device(&state, alice, "office-gw", 2, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let control = control_router(state.clone());

    // Bob cannot view or manage Alice's device routes.
    let (s, _) = api_call(&app, "bob-tok", Method::GET, &format!("/devices/{gw}/routes"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = api_call(
        &app,
        "bob-tok",
        Method::POST,
        &format!("/devices/{gw}/routes"),
        Some(json!({ "cidr": "192.168.10.0/24" })),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Unknown fields are rejected.
    let (s, _) = api_call(
        &app,
        "alice-tok",
        Method::POST,
        &format!("/devices/{gw}/routes"),
        Some(json!({ "cidr": "192.168.10.0/24", "extra": 1 })),
    )
    .await;
    assert!(s.is_client_error());

    // Create two routes; check canonical ordering, defaults, and active=false before opt-in.
    let (s, r2) = api_call(
        &app,
        "alice-tok",
        Method::POST,
        &format!("/devices/{gw}/routes"),
        Some(json!({ "cidr": "192.168.20.0/24", "label": "  Lab LAN  " })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r2["cidr"], "192.168.20.0/24");
    assert_eq!(r2["label"], "Lab LAN");
    assert_eq!(r2["enabled"], true);
    assert_eq!(r2["active"], false);

    let (s, r1) = api_call(
        &app,
        "alice-tok",
        Method::POST,
        &format!("/devices/{gw}/routes"),
        Some(json!({ "cidr": "192.168.10.0/24", "enabled": false })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r1["enabled"], false);
    assert_eq!(r1["active"], false);
    let r1_id = r1["id"].as_i64().unwrap();
    let r2_id = r2["id"].as_i64().unwrap();

    // GET /devices/{id}/routes returns routes sorted canonically by CIDR.
    let (s, list) = api_call(&app, "alice-tok", Method::GET, &format!("/devices/{gw}/routes"), None).await;
    assert_eq!(s, StatusCode::OK);
    let cidrs: Vec<&str> = list.as_array().unwrap().iter().map(|r| r["cidr"].as_str().unwrap()).collect();
    assert_eq!(cidrs, ["192.168.10.0/24", "192.168.20.0/24"]);

    // Gateway opts in locally -> DeviceView.gateway_enabled=true and enabled route becomes active.
    poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1&gateway=1")).await;
    let (s, dev) = api_call(&app, "alice-tok", Method::GET, &format!("/devices/{gw}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(dev["gateway_enabled"], true);
    let routes = dev["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!((routes[0]["cidr"].as_str(), routes[0]["active"].as_bool()), (Some("192.168.10.0/24"), Some(false)));
    assert_eq!((routes[1]["cidr"].as_str(), routes[1]["active"].as_bool()), (Some("192.168.20.0/24"), Some(true)));

    // Edit label and enable r1.
    let (s, updated) = api_call(
        &app,
        "alice-tok",
        Method::PATCH,
        &format!("/devices/{gw}/routes/{r1_id}"),
        Some(json!({ "label": "Office LAN", "enabled": true })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(updated["label"], "Office LAN");
    assert_eq!(updated["enabled"], true);
    assert_eq!(updated["active"], true);

    // Delete r2, then verify second delete returns 404.
    let (s, _) = api_call(&app, "alice-tok", Method::DELETE, &format!("/devices/{gw}/routes/{r2_id}"), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api_call(&app, "alice-tok", Method::DELETE, &format!("/devices/{gw}/routes/{r2_id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Audit entries recorded for create, update, and delete.
    let audit = state.db.audit_page(Some(alice), None, 50).unwrap();
    let actions: Vec<&str> = audit.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"device.route.create"));
    assert!(actions.contains(&"device.route.update"));
    assert!(actions.contains(&"device.route.delete"));
}

#[tokio::test]
async fn validation_rejects_bad_cidrs_overlay_os_and_labels() {
    let state = make_state();
    let alice = state.db.create_user("alice", "h", "user").unwrap().id;
    state.db.create_api_token(alice, "t", &sha256_hex(b"alice-tok")).unwrap();
    let linux_gw = add_device(&state, alice, "linux-gw", 2, "linux-x86_64");
    let openwrt_gw = add_device(&state, alice, "openwrt-gw", 7, "openwrt-mips");
    let linux_slash_gw = add_device(&state, alice, "linux-slash-gw", 8, "linux/amd64");
    let mac_short = add_device(&state, alice, "mac-short", 3, "macos");
    let mac_arch = add_device(&state, alice, "mac-arch", 4, "macos-aarch64");
    let android_short = add_device(&state, alice, "android-short", 5, "android");
    let android_abi = add_device(&state, alice, "android-abi", 6, "android-arm64-v8a");
    let windows = add_device(&state, alice, "win-box", 9, "windows-x86_64");
    let freebsd = add_device(&state, alice, "bsd-box", 10, "freebsd");
    state.rebuild().unwrap();
    let app = api::router(state.clone());

    for bad_cidr in [
        "0.0.0.0/0",
        "10.0.0.0/7",
        "192.0.0.0/7",
        "192.168.1.5/24",
        "0.0.0.0/8",
        "127.0.0.0/8",
        "127.0.0.1/32",
        "169.254.0.0/16",
        "224.0.0.0/8",
        "240.0.0.0/8",
        "10.77.5.0/24",
        "10.77.0.0/16",
        "10.0.0.0/8",
        "not-a-cidr",
    ] {
        let (s, _) = api_call(
            &app,
            "alice-tok",
            Method::POST,
            &format!("/devices/{linux_gw}/routes"),
            Some(json!({ "cidr": bad_cidr })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "expected 400 for {bad_cidr}");
    }

    // Bad labels rejected; 64-char label accepted.
    for bad_label in ["bad\nlabel", "bad\tlabel", "bad\rlabel", &"a".repeat(65)] {
        let (s, _) = api_call(
            &app,
            "alice-tok",
            Method::POST,
            &format!("/devices/{linux_gw}/routes"),
            Some(json!({ "cidr": "192.168.50.0/24", "label": bad_label })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "expected 400 for label len {}", bad_label.len());
    }
    let ok_label = "x".repeat(64);
    let (s, _) = api_call(
        &app,
        "alice-tok",
        Method::POST,
        &format!("/devices/{linux_gw}/routes"),
        Some(json!({ "cidr": "192.168.50.0/24", "label": ok_label })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // OpenWrt and slash-delimited Linux OS strings are eligible.
    let (s, _) = post_route(&app, "alice-tok", openwrt_gw, json!({ "cidr": "192.168.51.0/24" })).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = post_route(&app, "alice-tok", linux_slash_gw, json!({ "cidr": "192.168.52.0/24" })).await;
    assert_eq!(s, StatusCode::OK);

    // Non-Linux/OpenWrt devices cannot act as subnet gateways.
    for ineligible in [mac_short, mac_arch, android_short, android_abi, windows, freebsd] {
        let (s, body) = api_call(
            &app,
            "alice-tok",
            Method::POST,
            &format!("/devices/{ineligible}/routes"),
            Some(json!({ "cidr": "192.168.60.0/24" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(body["message"], "Only Linux and OpenWrt devices can act as subnet gateways.");
    }
}

#[tokio::test]
async fn overlap_conflict_safety_staging_reenable_and_cross_user_redaction() {
    let state = make_state();
    let alice = state.db.create_user("alice", "h", "user").unwrap().id;
    let bob = state.db.create_user("bob", "h", "user").unwrap().id;
    let admin = state.db.create_user("admin", "h", "admin").unwrap().id;
    for (uid, tok) in [(alice, "alice-tok"), (bob, "bob-tok"), (admin, "admin-tok")] {
        state.db.create_api_token(uid, "t", &sha256_hex(tok.as_bytes())).unwrap();
    }
    let alice_gw1 = add_device(&state, alice, "secret-alice-gw1", 2, "linux-x86_64");
    let alice_gw2 = add_device(&state, alice, "alice-gw2", 3, "linux-x86_64");
    let bob_gw = add_device(&state, bob, "bob-gw", 4, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());

    // Alice adds 192.168.10.0/24 on alice_gw1.
    let (s, r1) = post_route(&app, "alice-tok", alice_gw1, json!({ "cidr": "192.168.10.0/24" })).await;
    assert_eq!(s, StatusCode::OK);
    let r1_id = r1["id"].as_i64().unwrap();

    // Exact duplicate on same device -> 409.
    let (s, _) = post_route(&app, "alice-tok", alice_gw1, json!({ "cidr": "192.168.10.0/24" })).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Subnet & supernet overlap on same device -> 409.
    for overlapping in ["192.168.10.128/25", "192.168.0.0/16"] {
        let (s, body) = post_route(&app, "alice-tok", alice_gw1, json!({ "cidr": overlapping })).await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert!(body["message"].as_str().unwrap().contains("secret-alice-gw1"));
    }

    // Overlap across Bob's device hides Alice's device name and CIDR.
    let (s, bob_err) = post_route(&app, "bob-tok", bob_gw, json!({ "cidr": "192.168.10.0/25" })).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let msg = bob_err["message"].as_str().unwrap();
    assert_eq!(msg, "Subnet overlaps an active route.");
    assert!(!msg.contains("secret-alice-gw1") && !msg.contains("192.168.10.0/24"));

    // Admin (with devices.all) sees Alice's device name and CIDR when adding on bob_gw.
    let (s, admin_err) = post_route(&app, "admin-tok", bob_gw, json!({ "cidr": "192.168.10.0/25" })).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(admin_err["message"].as_str().unwrap().contains("secret-alice-gw1"));
    assert!(admin_err["message"].as_str().unwrap().contains("192.168.10.0/24"));

    // Disabled failover staging on alice_gw2 is allowed; enabling conflicts until r1 is disabled.
    let (s, staged) =
        post_route(&app, "alice-tok", alice_gw2, json!({ "cidr": "192.168.10.0/24", "enabled": false })).await;
    assert_eq!(s, StatusCode::OK);
    let staged_id = staged["id"].as_i64().unwrap();
    let (s, _) = patch_route(&app, "alice-tok", alice_gw2, staged_id, json!({ "enabled": true })).await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, _) = patch_route(&app, "alice-tok", alice_gw1, r1_id, json!({ "enabled": false })).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = patch_route(&app, "alice-tok", alice_gw2, staged_id, json!({ "enabled": true })).await;
    assert_eq!(s, StatusCode::OK);

    // Disabling alice_gw2 frees the subnet for bob_gw; re-enabling alice_gw2 returns 409 (redacted for Alice!).
    let (s, _) =
        api_call(&app, "alice-tok", Method::PATCH, &format!("/devices/{alice_gw2}"), Some(json!({ "enabled": false })))
            .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = post_route(&app, "bob-tok", bob_gw, json!({ "cidr": "192.168.10.0/24" })).await;
    assert_eq!(s, StatusCode::OK);
    let (s, reenable_err) =
        api_call(&app, "alice-tok", Method::PATCH, &format!("/devices/{alice_gw2}"), Some(json!({ "enabled": true })))
            .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(reenable_err["message"], "Subnet overlaps an active route.");
    assert!(!state.db.device(alice_gw2).unwrap().unwrap().enabled);
}

#[tokio::test]
async fn hybrid_gateway_opt_in_and_long_poll_distribution() {
    let state = make_state();
    let alice = state.db.create_user("alice", "h", "user").unwrap().id;
    state.db.create_api_token(alice, "t", &sha256_hex(b"alice-tok")).unwrap();
    let gw = add_device(&state, alice, "gw", 2, "linux-x86_64");
    let _client = add_device(&state, alice, "laptop", 3, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let control = control_router(state.clone());

    // Admin enables a subnet on gw, but gw has NOT opted in locally (gateway=0).
    let (s, _) = api_call(
        &app,
        "alice-tok",
        Method::POST,
        &format!("/devices/{gw}/routes"),
        Some(json!({ "cidr": "192.168.10.0/24", "label": "Office LAN" })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let gw_off =
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1&gateway=0")).await;
    assert_eq!(gw_off.gateway_routes, []);

    let client_before = poll_config(&control, 3, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await;
    let relay_before = client_before.relay.as_ref().unwrap();
    assert_eq!(relay_before.peers[0].allowed_ips, ["10.77.0.2/32"]);
    assert_eq!(relay_before.routes, []);

    // Start a long-poll on laptop waiting for config changes.
    let wait_query = format!("{E2EE_POLL}&agent=0.4.0&subnets=1&v={}&wait=30", client_before.version);
    let waiting = poll_config(&control, 3, &wait_query);
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("long poll returned before gateway opted in"),
        () = tokio::task::yield_now() => {}
    }

    // Gateway opts in locally (gateway=1) -> immediately gets gateway_route AND wakes laptop!
    let gw_on = poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1&gateway=1")).await;
    assert_eq!(
        gw_on.gateway_routes,
        vec![SubnetRoute { cidr: Ipv4Cidr::parse_subnet("192.168.10.0/24").unwrap(), label: "Office LAN".into() }]
    );

    let client_after = tokio::time::timeout(Duration::from_secs(2), waiting).await.unwrap();
    let relay_after = client_after.relay.as_ref().unwrap();
    assert_eq!(relay_after.peers[0].allowed_ips, ["10.77.0.2/32", "192.168.10.0/24"]);
    assert_eq!(
        relay_after.routes,
        vec![PeerRoute {
            gateway: ip(2),
            cidr: Ipv4Cidr::parse_subnet("192.168.10.0/24").unwrap(),
            label: "Office LAN".into(),
        }]
    );

    // Gateway opts back out (gateway=0) -> immediately withdrawn from gateway and waiting peer!
    let wait_withdraw = format!("{E2EE_POLL}&agent=0.4.0&subnets=1&v={}&wait=30", client_after.version);
    let waiting_withdraw = poll_config(&control, 3, &wait_withdraw);
    tokio::pin!(waiting_withdraw);
    tokio::select! {
        biased;
        _ = &mut waiting_withdraw => panic!("long poll returned before gateway opted out"),
        () = tokio::task::yield_now() => {}
    }

    let gw_off_again =
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1&gateway=0")).await;
    assert_eq!(gw_off_again.gateway_routes, []);

    let client_withdrawn = tokio::time::timeout(Duration::from_secs(2), waiting_withdraw).await.unwrap();
    let relay_withdrawn = client_withdrawn.relay.as_ref().unwrap();
    assert_eq!(relay_withdrawn.peers[0].allowed_ips, ["10.77.0.2/32"]);
    assert_eq!(relay_withdrawn.routes, []);
}

#[tokio::test]
async fn access_control_multiple_gateways_and_legacy_backward_compat() {
    let state = make_state();
    let alice = state.db.create_user("alice", "h", "user").unwrap().id;
    let bob = state.db.create_user("bob", "h", "user").unwrap().id;
    let overlay = state.network.cidr();

    // Alice has two gateways and two clients: shared (in Default) and isolated (in separate group).
    let gw1 = add_device(&state, alice, "gw-office", 2, "linux-x86_64");
    let gw2 = add_device(&state, alice, "gw-lab", 3, "linux-aarch64");
    let _alice_shared = add_device(&state, alice, "alice-laptop", 4, "linux-x86_64");
    let alice_isolated = add_device(&state, alice, "alice-isolated", 5, "linux-x86_64");
    let separate_group = state.db.create_device_group(alice, "Separate", false, &[alice_isolated]).unwrap().id;
    state.db.set_device_groups(alice_isolated, alice, &[separate_group]).unwrap();

    // Bob has two clients: one without ACL, one with ACL to gw1.
    let _bob_no_acl = add_device(&state, bob, "bob-blocked", 6, "linux-x86_64");
    let bob_allowed = add_device(&state, bob, "bob-allowed", 7, "linux-x86_64");
    state.db.create_acl_rule(Subject::Device(bob_allowed), Subject::Device(gw1), "allow bob to office gw").unwrap();

    // Configure non-overlapping routes on both gateways and opt both in locally.
    state.db.create_device_route(gw1, "192.168.10.0/24", "Office", true, overlay).unwrap();
    state.db.create_device_route(gw1, "192.168.11.0/24", "Printers", true, overlay).unwrap();
    state.db.create_device_route(gw2, "172.16.20.0/24", "Lab", true, overlay).unwrap();
    state.db.set_device_gateway_enabled(gw1, true).unwrap();
    state.db.set_device_gateway_enabled(gw2, true).unwrap();
    state.rebuild().unwrap();

    let control = control_router(state.clone());

    // 1. Alice's shared-group client (subnets=1) receives routes from BOTH gateways simultaneously.
    let shared_cfg = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await;
    let shared_relay = shared_cfg.relay.as_ref().unwrap();
    let gw1_peer = shared_relay.peers.iter().find(|p| p.overlay_ip() == Some(ip(2))).unwrap();
    let gw2_peer = shared_relay.peers.iter().find(|p| p.overlay_ip() == Some(ip(3))).unwrap();
    assert_eq!(gw1_peer.allowed_ips, ["10.77.0.2/32", "192.168.10.0/24", "192.168.11.0/24"]);
    assert_eq!(gw2_peer.allowed_ips, ["10.77.0.3/32", "172.16.20.0/24"]);
    assert_eq!(shared_relay.routes.len(), 3);

    // 2. Alice's isolated client (different group) receives neither gateway nor any subnets.
    let iso_cfg = poll_config(&control, 5, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await;
    assert_eq!(iso_cfg.relay.as_ref().unwrap().peers, []);
    assert_eq!(iso_cfg.relay.as_ref().unwrap().routes, []);

    // 3. Bob's client without ACL receives nothing.
    let bob_blocked_cfg = poll_config(&control, 6, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await;
    assert_eq!(bob_blocked_cfg.relay.as_ref().unwrap().routes, []);
    assert!(bob_blocked_cfg.relay.as_ref().unwrap().peers.iter().all(|p| p.overlay_ip() != Some(ip(2))));

    // 4. Bob's client WITH ACL to gw1 receives gw1's subnets (and not gw2's).
    let bob_allowed_cfg = poll_config(&control, 7, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await;
    let bob_relay = bob_allowed_cfg.relay.as_ref().unwrap();
    assert!(bob_relay.peers.iter().all(|p| p.overlay_ip() != Some(ip(3))));
    let bob_gw1 = bob_relay.peers.iter().find(|p| p.overlay_ip() == Some(ip(2))).unwrap();
    assert_eq!(bob_gw1.allowed_ips, ["10.77.0.2/32", "192.168.10.0/24", "192.168.11.0/24"]);
    assert_eq!(bob_relay.routes.len(), 2);

    // 5. Legacy client polling WITHOUT subnets=1 receives only single /32 e2ee_peer and no routes.
    let legacy_cfg = poll_config(&control, 4, E2EE_POLL).await;
    assert_eq!(legacy_cfg.gateway_routes, []);
    let legacy_relay = legacy_cfg.relay.as_ref().unwrap();
    assert_eq!(legacy_relay.routes, []);
    for peer in &legacy_relay.peers {
        assert_eq!(peer.allowed_ips.len(), 1, "legacy peer must receive only /32 host route");
        assert!(peer.host_ip().is_some());
    }

    // Legacy gateway poll WITHOUT subnets=1 does not emit gateway_route.
    let legacy_gw_cfg = poll_config(&control, 2, &format!("{E2EE_POLL}&gateway=1")).await;
    assert_eq!(legacy_gw_cfg.gateway_routes, []);
    assert_eq!(legacy_gw_cfg.relay.as_ref().unwrap().routes, []);
}

#[tokio::test]
async fn ineligible_os_poll_cannot_enable_gateway_or_distribute_routes() {
    let state = make_state();
    let alice = state.db.create_user("alice", "h", "user").unwrap().id;
    state.db.create_api_token(alice, "t", &sha256_hex(b"alice-tok")).unwrap();
    // Register with empty OS so routes can be staged before first poll.
    let mac = add_device(&state, alice, "macbook", 2, "");
    let android = add_device(&state, alice, "pixel", 3, "");
    let _peer = add_device(&state, alice, "linux-peer", 4, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let control = control_router(state.clone());

    let (s, _) = post_route(&app, "alice-tok", mac, json!({ "cidr": "192.168.70.0/24" })).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = post_route(&app, "alice-tok", android, json!({ "cidr": "192.168.71.0/24" })).await;
    assert_eq!(s, StatusCode::OK);

    // Crafted or buggy macOS and Android clients polling with gateway=1 must NOT enable gateway mode.
    let mac_cfg =
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=macos-aarch64&subnets=1&gateway=1")).await;
    assert_eq!(mac_cfg.gateway_routes, []);
    let android_cfg =
        poll_config(&control, 3, &format!("{E2EE_POLL}&agent=0.4.0&os=android-arm64-v8a&subnets=1&gateway=1")).await;
    assert_eq!(android_cfg.gateway_routes, []);

    // Omitting os= or agent= on subsequent polls must preserve stored OS and keep gateway_enabled false.
    let mac_omit_os = poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&gateway=1")).await;
    assert_eq!(mac_omit_os.gateway_routes, []);
    let android_no_agent = poll_config(&control, 3, &format!("{E2EE_POLL}&subnets=1&gateway=1")).await;
    assert_eq!(android_no_agent.gateway_routes, []);

    assert!(!state.db.device(mac).unwrap().unwrap().gateway_enabled);
    assert_eq!(state.db.device(mac).unwrap().unwrap().os, "macos-aarch64");
    assert!(!state.db.device(android).unwrap().unwrap().gateway_enabled);
    assert_eq!(state.db.device(android).unwrap().unwrap().os, "android-arm64-v8a");

    // Authorized Linux peer must not receive any subnets from macOS or Android devices.
    let peer_cfg = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1")).await;
    let relay = peer_cfg.relay.as_ref().unwrap();
    assert_eq!(relay.routes, []);
    for p in &relay.peers {
        assert_eq!(p.allowed_ips.len(), 1, "peer must only have /32 for ineligible device");
    }
}

#[tokio::test]
async fn staged_route_blocked_after_ineligible_os_reported_but_cleanup_allowed() {
    let state = make_state();
    let alice = state.db.create_user("alice", "h", "user").unwrap().id;
    state.db.create_api_token(alice, "t", &sha256_hex(b"alice-tok")).unwrap();
    let mac = add_device(&state, alice, "staged-mac", 2, "");
    let android = add_device(&state, alice, "staged-android", 3, "");
    let _peer = add_device(&state, alice, "linux-peer", 4, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let control = control_router(state.clone());

    for (idx, (dev_id, host, os, cidr_en, cidr_dis)) in [
        (mac, 2u8, "macos", "192.168.80.0/24", "192.168.81.0/24"),
        (android, 3u8, "android", "192.168.82.0/24", "192.168.83.0/24"),
    ]
    .into_iter()
    .enumerate()
    {
        // Pre-first-poll staging succeeds for both enabled and disabled routes.
        let (s, r_en) = post_route(&app, "alice-tok", dev_id, json!({ "cidr": cidr_en, "enabled": true })).await;
        assert_eq!(s, StatusCode::OK);
        let (s, r_dis) = post_route(&app, "alice-tok", dev_id, json!({ "cidr": cidr_dis, "enabled": false })).await;
        assert_eq!(s, StatusCode::OK);
        let r_en_id = r_en["id"].as_i64().unwrap();
        let r_dis_id = r_dis["id"].as_i64().unwrap();

        // Device polls and reports ineligible OS (even with gateway=1).
        let dev_cfg =
            poll_config(&control, host, &format!("{E2EE_POLL}&agent=0.4.0&os={os}&subnets=1&gateway=1")).await;
        assert_eq!(dev_cfg.gateway_routes, [], "case {idx}");

        // Device view reports gateway_enabled=false and all staged routes inactive.
        let (s, dev) = api_call(&app, "alice-tok", Method::GET, &format!("/devices/{dev_id}"), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(dev["gateway_enabled"], false);
        assert!(dev["routes"].as_array().unwrap().iter().all(|r| r["active"] == false));

        // Peer config does not include any staged routes from this device.
        let peer_cfg = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1")).await;
        assert_eq!(peer_cfg.relay.as_ref().unwrap().routes, []);

        // Enabling a disabled staged route or creating a new route fails with 400.
        let (s, body) = patch_route(&app, "alice-tok", dev_id, r_dis_id, json!({ "enabled": true })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(body["message"], "Only Linux and OpenWrt devices can act as subnet gateways.");

        let (s, body) = post_route(&app, "alice-tok", dev_id, json!({ "cidr": "192.168.89.0/24" })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(body["message"], "Only Linux and OpenWrt devices can act as subnet gateways.");

        // Editing label, disabling, and deleting pre-existing staged routes still succeed.
        let (s, renamed) = patch_route(&app, "alice-tok", dev_id, r_en_id, json!({ "label": "Cleanup" })).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(renamed["label"], "Cleanup");

        let (s, disabled) = patch_route(&app, "alice-tok", dev_id, r_en_id, json!({ "enabled": false })).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(disabled["enabled"], false);

        for rid in [r_en_id, r_dis_id] {
            let (s, _) =
                api_call(&app, "alice-tok", Method::DELETE, &format!("/devices/{dev_id}/routes/{rid}"), None).await;
            assert_eq!(s, StatusCode::OK);
        }
    }
}
