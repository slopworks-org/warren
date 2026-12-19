//! Integration tests for split DNS and internal device naming (Issue #120).

#![allow(clippy::unwrap_used, reason = "test fixtures and API replies must satisfy the contract")]

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use warren_proto::{AgentConfig, CONFIG_PATH, DnsHost, DnsRule, Kv, codec};
use warren_server::acl::Subject;
use warren_server::agent_api::control_router;
use warren_server::api;
use warren_server::config::{Config, TlsMode};
use warren_server::db::{DEFAULT_DNS_DOMAIN, Db};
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

async fn poll_raw(control: &Router, host: u8, query: &str) -> String {
    let req = Request::get(format!("{CONFIG_PATH}?{query}"))
        .extension(ConnectInfo(SocketAddr::from((ip(host), 50505))))
        .body(Body::empty())
        .unwrap();
    let resp = control.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn poll_config(control: &Router, host: u8, query: &str) -> AgentConfig {
    let body = poll_raw(control, host, query).await;
    let kv = Kv::parse(&body).unwrap();
    AgentConfig::from_kv(&kv).unwrap()
}

#[tokio::test]
async fn dns_rules_crud_permissions_gateway_hints_and_audit() {
    let state = make_state();
    let admin = state.db.create_user("admin", "h", "admin").unwrap().id;
    let alice = state.db.create_user("alice", "h", "user").unwrap().id;
    state.db.create_api_token(admin, "t", &sha256_hex(b"admin-tok")).unwrap();
    state.db.create_api_token(alice, "t", &sha256_hex(b"alice-tok")).unwrap();

    let gw = add_device(&state, admin, "office-gw", 2, "linux-x86_64");
    state.db.create_device_route(gw, "192.168.10.0/24", "Office", true, state.network.cidr()).unwrap();
    state.rebuild().unwrap();

    let app = api::router(state.clone());

    // Non-admin user can read /server (including dns_domain) but cannot manage DNS rules or settings.
    let (s, srv) = api_call(&app, "alice-tok", Method::GET, "/server", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(srv["dns_domain"], DEFAULT_DNS_DOMAIN);

    for (method, path, body) in [
        (Method::GET, "/dns/rules", None),
        (Method::POST, "/dns/rules", Some(json!({ "domain": "corp.local", "nameservers": ["1.1.1.1"] }))),
        (Method::PATCH, "/dns/rules/1", Some(json!({ "enabled": false }))),
        (Method::DELETE, "/dns/rules/1", None),
        (Method::PATCH, "/settings", Some(json!({ "dns_domain": "" }))),
    ] {
        let (s, _) = api_call(&app, "alice-tok", method, path, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    // Create two rules; check 201 Created, normalization, port formatting, and gateway hint (inactive before opt-in).
    let (s, r_corp) = api_call(
        &app,
        "admin-tok",
        Method::POST,
        "/dns/rules",
        Some(json!({
            "domain": "  Corp.Example.COM. ",
            "nameservers": ["192.168.10.53:53", "192.168.10.54:5353"],
            "label": "  Office DNS  "
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(r_corp["domain"], "corp.example.com");
    assert_eq!(r_corp["nameservers"], json!(["192.168.10.53", "192.168.10.54:5353"]));
    assert_eq!(r_corp["label"], "Office DNS");
    assert_eq!(r_corp["enabled"], true);
    assert_eq!(
        r_corp["gateways"],
        json!([{
            "device_id": gw,
            "device_name": "office-gw",
            "cidr": "192.168.10.0/24",
            "active": false
        }])
    );

    // Once gateway opts in, gateway hint flips to active=true.
    state.db.set_device_gateway_enabled(gw, true).unwrap();
    state.rebuild().unwrap();

    let (s, r_alpha) = api_call(
        &app,
        "admin-tok",
        Method::POST,
        "/dns/rules",
        Some(json!({ "domain": "alpha.internal", "nameservers": ["1.1.1.1"], "enabled": false })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(r_alpha["gateways"], json!([]));

    let corp_id = r_corp["id"].as_i64().unwrap();
    let alpha_id = r_alpha["id"].as_i64().unwrap();

    // GET /dns/rules returns canonical order by domain and updated active gateway hint.
    let (s, list) = api_call(&app, "admin-tok", Method::GET, "/dns/rules", None).await;
    assert_eq!(s, StatusCode::OK);
    let arr = list.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["domain"], "alpha.internal");
    assert_eq!(arr[1]["domain"], "corp.example.com");
    assert_eq!(arr[1]["gateways"][0]["active"], true);

    // PATCH updates rule cleanly.
    let (s, updated) = api_call(
        &app,
        "admin-tok",
        Method::PATCH,
        &format!("/dns/rules/{alpha_id}"),
        Some(json!({
            "domain": "beta.internal",
            "nameservers": ["8.8.8.8", "8.8.4.4:8053"],
            "label": "External",
            "enabled": true
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(updated["domain"], "beta.internal");
    assert_eq!(updated["nameservers"], json!(["8.8.8.8", "8.8.4.4:8053"]));
    assert_eq!(updated["label"], "External");
    assert_eq!(updated["enabled"], true);

    // DELETE returns 204 No Content, then 404 on repeat.
    let (s, _) = api_call(&app, "admin-tok", Method::DELETE, &format!("/dns/rules/{corp_id}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = api_call(&app, "admin-tok", Method::DELETE, &format!("/dns/rules/{corp_id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Audit log captured create, update, and delete.
    let audit = state.db.audit_page(Some(admin), None, 50).unwrap();
    let actions: Vec<&str> = audit.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"dns.rule.create"));
    assert!(actions.contains(&"dns.rule.update"));
    assert!(actions.contains(&"dns.rule.delete"));
}

#[tokio::test]
async fn device_dns_name_customization_validation_and_cross_user_privacy() {
    let state = make_state();
    let alice = state.db.create_user("alice", "h", "user").unwrap().id;
    let bob = state.db.create_user("bob", "h", "user").unwrap().id;
    for (uid, tok) in [(alice, "alice-tok"), (bob, "bob-tok")] {
        state.db.create_api_token(uid, "t", &sha256_hex(tok.as_bytes())).unwrap();
    }
    let alice_dev = add_device(&state, alice, "Secret Laptop", 2, "linux-x86_64");
    let bob_dev = add_device(&state, bob, "Secret Laptop", 3, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());

    // Automatic slugification and deduplication + dns_fqdn in DeviceView.
    let (s, d1) = api_call(&app, "alice-tok", Method::GET, &format!("/devices/{alice_dev}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(d1["dns_name"], "secret-laptop");
    assert_eq!(d1["dns_fqdn"], "secret-laptop.warren.internal");

    let (s, d2) = api_call(&app, "bob-tok", Method::GET, &format!("/devices/{bob_dev}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(d2["dns_name"], "secret-laptop-2");
    assert_eq!(d2["dns_fqdn"], "secret-laptop-2.warren.internal");

    // Bob attempting to take Alice's dns_name gets generic 409 without leaking Alice's info.
    let (s, err) = api_call(
        &app,
        "bob-tok",
        Method::PATCH,
        &format!("/devices/{bob_dev}"),
        Some(json!({ "dns_name": "SECRET-LAPTOP" })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(err["message"], "dns name is already in use");

    // Invalid dns_name rejected with 400.
    for bad in ["", "-bad", "bad-", "two.labels", "bad_name", &"a".repeat(64)] {
        let (s, _) =
            api_call(&app, "bob-tok", Method::PATCH, &format!("/devices/{bob_dev}"), Some(json!({ "dns_name": bad })))
                .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad:?}");
    }

    // Valid custom dns_name succeeds and updates dns_fqdn.
    let (s, renamed) = api_call(
        &app,
        "bob-tok",
        Method::PATCH,
        &format!("/devices/{bob_dev}"),
        Some(json!({ "dns_name": "Bob-Workstation" })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(renamed["dns_name"], "bob-workstation");
    assert_eq!(renamed["dns_fqdn"], "bob-workstation.warren.internal");
}

#[tokio::test]
async fn dns_rule_and_domain_validation_and_collisions() {
    let state = make_state();
    let admin = state.db.create_user("admin", "h", "admin").unwrap().id;
    state.db.create_api_token(admin, "t", &sha256_hex(b"admin-tok")).unwrap();
    state.rebuild().unwrap();
    let app = api::router(state.clone());

    // Split DNS validation: unknown field, bad domains, bad/reserved/server/duplicate/>4 nameservers, bad label.
    let (s, _) = api_call(
        &app,
        "admin-tok",
        Method::POST,
        "/dns/rules",
        Some(json!({ "domain": "corp.local", "nameservers": ["1.1.1.1"], "extra": true })),
    )
    .await;
    assert!(s.is_client_error());

    for bad_body in [
        json!({ "domain": "", "nameservers": ["1.1.1.1"] }),
        json!({ "domain": ".bad.com", "nameservers": ["1.1.1.1"] }),
        json!({ "domain": "corp.local", "nameservers": [] }),
        json!({ "domain": "corp.local", "nameservers": ["127.0.0.1"] }),
        json!({ "domain": "corp.local", "nameservers": ["0.0.0.0"] }),
        json!({ "domain": "corp.local", "nameservers": ["169.254.1.1"] }),
        json!({ "domain": "corp.local", "nameservers": ["224.0.0.251"] }),
        json!({ "domain": "corp.local", "nameservers": ["10.77.0.1"] }),
        json!({ "domain": "corp.local", "nameservers": ["1.1.1.1:0"] }),
        json!({ "domain": "corp.local", "nameservers": ["1.1.1.1", "1.1.1.1:53"] }),
        json!({ "domain": "corp.local", "nameservers": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"] }),
        json!({ "domain": "corp.local", "nameservers": ["1.1.1.1"], "label": "bad\nlabel" }),
        json!({ "domain": "corp.local", "nameservers": ["1.1.1.1"], "label": "x".repeat(65) }),
    ] {
        let (s, _) = api_call(&app, "admin-tok", Method::POST, "/dns/rules", Some(bad_body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    // Rule domain colliding with internal dns_domain (exact or subdomain) -> 409.
    for colliding in ["warren.internal", "sub.warren.internal", "a.b.warren.internal"] {
        let (s, _) = api_call(
            &app,
            "admin-tok",
            Method::POST,
            "/dns/rules",
            Some(json!({ "domain": colliding, "nameservers": ["1.1.1.1"] })),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{colliding}");
    }

    // Create corp.example.com and sub.corp.internal, then duplicate -> 409.
    let (s, created) = api_call(
        &app,
        "admin-tok",
        Method::POST,
        "/dns/rules",
        Some(json!({ "domain": "corp.example.com", "nameservers": ["1.1.1.1"] })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let rule_id = created["id"].as_i64().unwrap();
    let (s, _) = api_call(
        &app,
        "admin-tok",
        Method::POST,
        "/dns/rules",
        Some(json!({ "domain": "sub.corp.internal", "nameservers": ["1.1.1.1"] })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = api_call(
        &app,
        "admin-tok",
        Method::POST,
        "/dns/rules",
        Some(json!({ "domain": "CORP.EXAMPLE.COM.", "nameservers": ["8.8.8.8"] })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Updating an existing rule into a subdomain of internal dns_domain -> 409.
    let (s, _) = api_call(
        &app,
        "admin-tok",
        Method::PATCH,
        &format!("/dns/rules/{rule_id}"),
        Some(json!({ "domain": "sub.warren.internal" })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Settings dns_domain validation: single label -> 400, existing rule exact or child domain -> 409.
    let (s, _) =
        api_call(&app, "admin-tok", Method::PATCH, "/settings", Some(json!({ "dns_domain": "singlelabel" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    for conflicting_parent in ["corp.example.com", "corp.internal"] {
        let (s, _) =
            api_call(&app, "admin-tok", Method::PATCH, "/settings", Some(json!({ "dns_domain": conflicting_parent })))
                .await;
        assert_eq!(s, StatusCode::CONFLICT, "{conflicting_parent}");
    }
}

fn setup_acl_dns_fixture() -> (Arc<AppState>, i64) {
    let state = make_state();
    let admin = state.db.create_user("admin", "h", "admin").unwrap().id;
    let alice = state.db.create_user("alice", "h", "user").unwrap().id;
    let bob = state.db.create_user("bob", "h", "user").unwrap().id;
    state.db.create_api_token(admin, "t", &sha256_hex(b"admin-tok")).unwrap();
    let overlay = state.network.cidr();
    let server_ip = state.network.server_ip();

    let gw = add_device(&state, alice, "office-gw", 2, "linux-x86_64");
    let _dns_node = add_device(&state, alice, "dns-node", 3, "linux-x86_64");
    let _alice_laptop = add_device(&state, alice, "alice-laptop", 4, "linux-x86_64");
    let alice_iso = add_device(&state, alice, "alice-iso", 5, "linux-x86_64");
    let iso_group = state.db.create_device_group(alice, "Isolated", false, &[alice_iso]).unwrap().id;
    state.db.set_device_groups(alice_iso, alice, &[iso_group]).unwrap();
    let _bob_denied = add_device(&state, bob, "bob-denied", 6, "linux-x86_64");
    let bob_gw_ok = add_device(&state, bob, "bob-gw-ok", 7, "linux-x86_64");
    state.db.create_acl_rule(Subject::Device(bob_gw_ok), Subject::Device(gw), "allow bob to gw").unwrap();

    state.db.create_device_route(gw, "192.168.10.0/24", "Office", true, overlay).unwrap();
    state
        .db
        .create_dns_rule(
            "corp.local",
            &[SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 53), 53)],
            "Corp",
            true,
            server_ip,
        )
        .unwrap();
    state.db.create_dns_rule("mesh-dns.local", &[SocketAddrV4::new(ip(3), 5353)], "Mesh DNS", true, server_ip).unwrap();
    state
        .db
        .create_dns_rule(
            "hybrid.example",
            &[SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 54), 53), SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)],
            "Hybrid",
            true,
            server_ip,
        )
        .unwrap();
    state
        .db
        .create_dns_rule("disabled.local", &[SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)], "", false, server_ip)
        .unwrap();
    state.rebuild().unwrap();
    (state, gw)
}

#[tokio::test]
async fn acl_filtering_of_hosts_and_rules_and_legacy_capability_gating() {
    let (state, _gw) = setup_acl_dns_fixture();
    let control = control_router(state.clone());

    // Legacy poll WITHOUT dns=1 emits ZERO dns_* lines!
    let legacy_raw = poll_raw(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await;
    assert!(!legacy_raw.contains("dns_domain="));
    assert!(!legacy_raw.contains("dns_rule="));
    assert!(!legacy_raw.contains("dns_host="));

    // Before gw opts in (gateway_enabled=false):
    let before_optin = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!(before_optin.dns.domain.as_deref(), Some("warren.internal"));
    assert_eq!(
        before_optin.dns.hosts,
        vec![
            DnsHost { name: "alice-laptop".into(), address: ip(4) },
            DnsHost { name: "dns-node".into(), address: ip(3) },
            DnsHost { name: "office-gw".into(), address: ip(2) },
        ]
    );
    assert_eq!(
        before_optin.dns.rules,
        vec![
            DnsRule {
                domain: "hybrid.example".into(),
                nameservers: vec![SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)],
                label: "Hybrid".into(),
            },
            DnsRule {
                domain: "mesh-dns.local".into(),
                nameservers: vec![SocketAddrV4::new(ip(3), 5353)],
                label: "Mesh DNS".into(),
            },
        ]
    );

    // Gateway opts in locally -> corp.local & private IP in hybrid.example appear for authorized peers!
    let gw_cfg =
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1&gateway=1&dns=1")).await;
    assert!(gw_cfg.dns.rules.iter().any(|r| r.domain == "corp.local"));

    let alice_after = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!(
        alice_after.dns.rules.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(),
        ["corp.local", "hybrid.example", "mesh-dns.local"]
    );
    let hybrid = alice_after.dns.rules.iter().find(|r| r.domain == "hybrid.example").unwrap();
    assert_eq!(hybrid.nameservers.len(), 2);

    // A dns=1-only peer (without subnets=1) must NOT receive peer-gateway-subnet nameservers,
    // while still receiving internal hosts and direct/overlay rules.
    let dns_only = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&dns=1")).await;
    assert_eq!(dns_only.dns.domain.as_deref(), Some("warren.internal"));
    assert_eq!(dns_only.dns.hosts.len(), 3);
    assert_eq!(
        dns_only.dns.rules,
        vec![
            DnsRule {
                domain: "hybrid.example".into(),
                nameservers: vec![SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)],
                label: "Hybrid".into(),
            },
            DnsRule {
                domain: "mesh-dns.local".into(),
                nameservers: vec![SocketAddrV4::new(ip(3), 5353)],
                label: "Mesh DNS".into(),
            },
        ]
    );

    // Isolated Alice device sees ONLY itself in dns_host and ONLY external fallback in hybrid.example.
    let iso_cfg = poll_config(&control, 5, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!(iso_cfg.dns.hosts, vec![DnsHost { name: "alice-iso".into(), address: ip(5) }]);
    assert_eq!(
        iso_cfg.dns.rules,
        vec![DnsRule {
            domain: "hybrid.example".into(),
            nameservers: vec![SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)],
            label: "Hybrid".into(),
        }]
    );

    // Bob's device with ACL to gw sees office-gw + bob-gw-ok + bob-denied (same default group),
    // receives corp.local (via gw) & both hybrid nameservers, but NOT mesh-dns.local (no ACL to dns-node).
    let bob_ok_cfg = poll_config(&control, 7, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!(
        bob_ok_cfg.dns.hosts,
        vec![
            DnsHost { name: "bob-denied".into(), address: ip(6) },
            DnsHost { name: "bob-gw-ok".into(), address: ip(7) },
            DnsHost { name: "office-gw".into(), address: ip(2) },
        ]
    );
    assert_eq!(
        bob_ok_cfg.dns.rules.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(),
        ["corp.local", "hybrid.example"]
    );

    // Bob's denied device sees NO corp.local and NO mesh-dns.local.
    let bob_denied_cfg = poll_config(&control, 6, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!(bob_denied_cfg.dns.rules.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(), ["hybrid.example"]);
}

#[tokio::test]
async fn settings_dns_domain_changes_toggle_internal_naming_without_affecting_rules() {
    let (state, gw) = setup_acl_dns_fixture();
    state.db.set_device_gateway_enabled(gw, true).unwrap();
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let control = control_router(state.clone());

    // Disabling internal naming via PATCH /settings clears dns_domain & dns_host while keeping split DNS rules!
    let (s, settings) =
        api_call(&app, "admin-tok", Method::PATCH, "/settings", Some(json!({ "dns_domain": "" }))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(settings["dns_domain"], "");

    let disabled_cfg = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!(disabled_cfg.dns.domain, None);
    assert_eq!(disabled_cfg.dns.hosts, []);
    assert_eq!(disabled_cfg.dns.rules.len(), 3);

    let (s, dev_view) = api_call(&app, "admin-tok", Method::GET, &format!("/devices/{gw}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(dev_view["dns_fqdn"], Value::Null);

    // Re-enabling with a custom domain propagates immediately.
    let (s, settings) =
        api_call(&app, "admin-tok", Method::PATCH, "/settings", Some(json!({ "dns_domain": "mesh.example.com" })))
            .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(settings["dns_domain"], "mesh.example.com");
    let custom_cfg = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!(custom_cfg.dns.domain.as_deref(), Some("mesh.example.com"));
    assert_eq!(custom_cfg.dns.hosts.len(), 3);
}

#[tokio::test]
async fn long_poll_pushes_and_withdraws_dns_changes() {
    let state = make_state();
    let admin = state.db.create_user("admin", "h", "admin").unwrap().id;
    state.db.create_api_token(admin, "t", &sha256_hex(b"admin-tok")).unwrap();
    let dev = add_device(&state, admin, "laptop", 2, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let control = control_router(state.clone());

    let initial = poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&dns=1")).await;
    assert_eq!(initial.dns.rules, []);
    assert_eq!(initial.dns.hosts, vec![DnsHost { name: "laptop".into(), address: ip(2) }]);

    // Long-poll waits until a split DNS rule is created.
    let q1 = format!("{E2EE_POLL}&agent=0.4.0&dns=1&v={}&wait=30", initial.version);
    let wait_add = poll_config(&control, 2, &q1);
    tokio::pin!(wait_add);
    tokio::select! {
        biased;
        _ = &mut wait_add => panic!("long poll returned before DNS rule creation"),
        () = tokio::task::yield_now() => {}
    }

    let (s, created) = api_call(
        &app,
        "admin-tok",
        Method::POST,
        "/dns/rules",
        Some(json!({ "domain": "lab.internal", "nameservers": ["1.1.1.1"] })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let rule_id = created["id"].as_i64().unwrap();

    let after_add = tokio::time::timeout(Duration::from_secs(2), wait_add).await.unwrap();
    assert_eq!(after_add.dns.rules.len(), 1);
    assert_eq!(after_add.dns.rules[0].domain, "lab.internal");

    // Long-poll wakes when rule is deleted (withdrawal).
    let q2 = format!("{E2EE_POLL}&agent=0.4.0&dns=1&v={}&wait=30", after_add.version);
    let wait_del = poll_config(&control, 2, &q2);
    tokio::pin!(wait_del);
    tokio::select! {
        biased;
        _ = &mut wait_del => panic!("long poll returned before DNS rule deletion"),
        () = tokio::task::yield_now() => {}
    }

    let (s, _) = api_call(&app, "admin-tok", Method::DELETE, &format!("/dns/rules/{rule_id}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    let after_del = tokio::time::timeout(Duration::from_secs(2), wait_del).await.unwrap();
    assert_eq!(after_del.dns.rules, []);

    // Long-poll wakes when device dns_name is renamed.
    let q3 = format!("{E2EE_POLL}&agent=0.4.0&dns=1&v={}&wait=30", after_del.version);
    let wait_rename = poll_config(&control, 2, &q3);
    tokio::pin!(wait_rename);
    tokio::select! {
        biased;
        _ = &mut wait_rename => panic!("long poll returned before dns_name update"),
        () = tokio::task::yield_now() => {}
    }

    let (s, _) =
        api_call(&app, "admin-tok", Method::PATCH, &format!("/devices/{dev}"), Some(json!({ "dns_name": "workbox" })))
            .await;
    assert_eq!(s, StatusCode::OK);

    let after_rename = tokio::time::timeout(Duration::from_secs(2), wait_rename).await.unwrap();
    assert_eq!(after_rename.dns.hosts, vec![DnsHost { name: "workbox".into(), address: ip(2) }]);
}
