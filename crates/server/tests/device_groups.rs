//! Integration tests for per-user device groups, ACL compilation, and route visibility.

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
use tower::ServiceExt;
use warren_proto::{CONFIG_PATH, Kv, register::RegToken};
use warren_server::agent_api::control_router;
use warren_server::api;
use warren_server::config::{Config, TlsMode};
use warren_server::db::Db;
use warren_server::http::ClientIp;
use warren_server::state::AppState;
use warren_server::tls::CertStore;
use warren_server::util::sha256_hex;
use warren_server::wg::Backend;

fn make_state() -> Arc<AppState> {
    let config = Config::from_toml("domain = 'warren.test'\n[tls]\nmode = 'self-signed'").unwrap();
    let certs = Arc::new(CertStore::new(TlsMode::SelfSigned, PathBuf::new(), config.admin_host(), None, None).unwrap());
    Arc::new(AppState::new(config, Db::memory().unwrap(), &[2; 32], [3; 32], certs, Backend::None))
}

fn file_state(name: &str) -> (Arc<AppState>, PathBuf) {
    let path = std::env::temp_dir().join(format!("warren-{name}-{}.sqlite", std::process::id()));
    let mut state = make_state();
    Arc::get_mut(&mut state).unwrap().db = Db::open(&path).unwrap();
    (state, path)
}

#[test]
fn published_groups_always_have_their_committed_owner() {
    let (state, path) = file_state("snapshot");
    let writer = Db::open(&path).unwrap();
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            for n in 0..192 {
                writer.create_user(&format!("owner-{n}"), "h", "user").unwrap();
            }
        });
        start.wait();
        for _ in 0..96 {
            state.rebuild().unwrap();
            let snap = state.snapshot();
            assert!(snap.groups.values().all(|g| snap.users.contains_key(&g.user_id)));
        }
    });
    drop((state, writer));
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn failed_device_patch_preserves_name_and_memberships() {
    let (state, path) = file_state("device-patch");
    let db = &state.db;
    let owner = db.create_user("owner", "h", "user").unwrap().id;
    db.create_api_token(owner, "test", &sha256_hex(b"owner-token")).unwrap();
    let device =
        db.create_device(owner, "router", "key", Ipv4Addr::LOCALHOST, warren_server::db::DeviceKind::Manual).unwrap();
    let before = db.device_group_members().unwrap();
    state.rebuild().unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER stop_rename BEFORE UPDATE OF name ON devices
         BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END;",
        )
        .unwrap();
    let (status, _) = api_call(
        &api::router(state.clone()),
        "owner-token",
        Method::PATCH,
        &format!("/devices/{device}"),
        Some(json!({"group_ids": [], "name": "new"})),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(db.device(device).unwrap().unwrap().name, "router");
    assert_eq!(db.device_group_members().unwrap(), before);
    drop(state);
    std::fs::remove_file(path).unwrap();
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

async fn control_config(control: &Router, ip: Ipv4Addr, query: &str) -> Kv {
    let req = Request::get(format!("{CONFIG_PATH}?{query}"))
        .extension(ConnectInfo(SocketAddr::from((ip, 50505))))
        .body(Body::empty())
        .unwrap();
    let resp = control.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    Kv::parse(std::str::from_utf8(&bytes).unwrap()).unwrap()
}

async fn route_peer_names(control: &Router, ip: Ipv4Addr) -> Vec<String> {
    control_config(control, ip, "route_peers=1")
        .await
        .get_all("route_peer")
        .map(|row| row.splitn(3, ' ').nth(2).unwrap_or_default().to_string())
        .collect()
}

#[tokio::test]
async fn invalid_historical_keys_are_excluded_from_live_peer_configs() {
    use warren_proto::{AgentConfig, codec::encode_key};
    use warren_server::db::DeviceKind;

    let (state, path) = file_state("historical-device-keys");
    let owner = state.db.create_user("owner", "unused", "user").unwrap().id;
    let db = rusqlite::Connection::open(&path).unwrap();
    let address = |n| Ipv4Addr::new(10, 77, 0, n);
    let mut one = [0; 32];
    one[0] = 1;
    let valid = [11, 12].map(|n| encode_key(&x25519_dalek::x25519([n; 32], x25519_dalek::X25519_BASEPOINT_BYTES)));
    let invalid = [encode_key(&[0; 32]), encode_key(&one), encode_key(&[0xff; 32]), "malformed".into()];
    for (n, key) in (2..).zip(valid.iter().chain(&invalid)) {
        let id = state.db.create_device(owner, "agent", key, address(n), DeviceKind::Agent).unwrap();
        db.execute("INSERT INTO device_e2ee (device_id) VALUES (?1)", [id]).unwrap();
    }
    state.rebuild().unwrap();
    assert_eq!(state.snapshot().peers.iter().map(|p| p.ip).collect::<Vec<_>>(), [address(2), address(3)]);
    let control = control_router(state);
    for (source, peer, key) in [(2, 3, &valid[1]), (3, 2, &valid[0])] {
        let kv = control_config(&control, address(source), "e2ee=1&session=0123456789abcdef0123456789abcdef").await;
        let relay = AgentConfig::from_kv(&kv).unwrap().relay.unwrap();
        assert_eq!(relay.hub_ips, Vec::<Ipv4Addr>::new());
        assert_eq!(relay.peers.len(), 1);
        assert_eq!(&relay.peers[0].public_key, key);
        assert_eq!(relay.peers[0].host_ip(), Some(address(peer)));
    }
    drop((db, control));
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn manual_devices_reject_the_hub_and_low_order_keys_before_allocation() {
    let state = make_state();
    let owner = state.db.create_user("alice", "unused", "user").unwrap().id;
    state.db.create_api_token(owner, "test", &sha256_hex(b"alice-tok")).unwrap();
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let mut one = [0; 32];
    one[0] = 1;
    for key in
        [&state.server_public_key, &warren_proto::codec::encode_key(&[0; 32]), &warren_proto::codec::encode_key(&one)]
    {
        let body = json!({ "name": "phone", "public_key": key });
        assert_eq!(api_call(&app, "alice-tok", Method::POST, "/devices", Some(body)).await.0, StatusCode::BAD_REQUEST);
    }
    assert!(state.db.devices().unwrap().is_empty());
}

#[tokio::test]
async fn overlapping_groups_enforce_ab_and_ac_without_bc() {
    let state = make_state();
    let alice = state.db.create_user("alice", "unused", "user").unwrap().id;
    state.db.create_api_token(alice, "test", &sha256_hex(b"alice-tok")).unwrap();
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let control = control_router(state.clone());

    // Alice starts with an editable Default group.
    let (status, groups) = api_call(&app, "alice-tok", Method::GET, "/groups", None).await;
    assert_eq!(status, StatusCode::OK);
    let default_id = groups[0]["id"].as_i64().unwrap();
    assert_eq!((groups[0]["name"].as_str(), groups[0]["is_default"].as_bool()), (Some("Default"), Some(true)));

    // Create devices A, B, C; all three join Default automatically and can reach each other.
    let mut created = Vec::new();
    for name in ["A", "B", "C"] {
        let (s, v) = api_call(&app, "alice-tok", Method::POST, "/devices", Some(json!({ "name": name }))).await;
        assert_eq!(s, StatusCode::OK);
        let id = v["device"]["id"].as_i64().unwrap();
        let ip: Ipv4Addr = v["device"]["address"].as_str().unwrap().parse().unwrap();
        assert_eq!(v["device"]["group_ids"], json!([default_id]));
        created.push((id, ip));
    }
    let ((dev_a, addr_a), (dev_b, addr_b), (dev_c, addr_c)) = (created[0], created[1], created[2]);
    assert!(state.snapshot().acl.allows(addr_b, addr_c));

    // Edit Default to {A, B} and create Group AC = {A, C}.
    let (s, _) = api_call(
        &app,
        "alice-tok",
        Method::PATCH,
        &format!("/groups/{default_id}"),
        Some(json!({ "name": "Group AB", "device_ids": [dev_a, dev_b] })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, ac) = api_call(
        &app,
        "alice-tok",
        Method::POST,
        "/groups",
        Some(json!({ "name": "Group AC", "device_ids": [dev_a, dev_c] })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let group_ac = ac["id"].as_i64().unwrap();

    // Verify ACL and route directory: A<->B and A<->C allowed; B<->C blocked.
    let acl = &state.snapshot().acl;
    assert!(acl.allows(addr_a, addr_b) && acl.allows(addr_b, addr_a));
    assert!(acl.allows(addr_a, addr_c) && acl.allows(addr_c, addr_a));
    assert!(!acl.allows(addr_b, addr_c) && !acl.allows(addr_c, addr_b));
    assert_eq!(route_peer_names(&control, addr_a).await, vec!["B", "C"]);
    assert_eq!(route_peer_names(&control, addr_b).await, vec!["A"]);
    assert_eq!(route_peer_names(&control, addr_c).await, vec!["A"]);

    // Updating device memberships via PATCH /devices/{id} immediately updates ACL.
    let (s, updated_b) = api_call(
        &app,
        "alice-tok",
        Method::PATCH,
        &format!("/devices/{dev_b}"),
        Some(json!({ "group_ids": [default_id, group_ac] })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(updated_b["group_ids"], json!([default_id, group_ac]));
    assert!(state.snapshot().acl.allows(addr_b, addr_c));
}

#[tokio::test]
async fn group_assignment_tokens_and_cross_user_isolation() {
    let state = make_state();
    let alice = state.db.create_user("alice", "unused", "user").unwrap().id;
    let bob = state.db.create_user("bob", "unused", "user").unwrap().id;
    let admin = state.db.create_user("admin", "unused", "admin").unwrap().id;
    for (uid, secret) in [(alice, "alice-tok"), (bob, "bob-tok"), (admin, "admin-tok")] {
        state.db.create_api_token(uid, "test", &sha256_hex(secret.as_bytes())).unwrap();
    }
    state.rebuild().unwrap();
    let app = api::router(state.clone());

    let (_, groups) = api_call(&app, "alice-tok", Method::GET, "/groups", None).await;
    let default_id = groups[0]["id"].as_i64().unwrap();
    let (_, dev_a_resp) = api_call(&app, "alice-tok", Method::POST, "/devices", Some(json!({ "name": "A" }))).await;
    let dev_a = dev_a_resp["device"]["id"].as_i64().unwrap();
    let (_, ac) = api_call(&app, "alice-tok", Method::POST, "/groups", Some(json!({ "name": "Group AC" }))).await;
    let group_ac = ac["id"].as_i64().unwrap();

    // Explicit group_ids on creation and registration tokens (including empty = isolated).
    let (s, isolated) =
        api_call(&app, "alice-tok", Method::POST, "/devices", Some(json!({ "name": "Isolated", "group_ids": [] })))
            .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(isolated["device"]["group_ids"], json!([]));
    let (s, tok_resp) = api_call(
        &app,
        "alice-tok",
        Method::POST,
        "/devices/tokens",
        Some(json!({ "name": "AgentC", "group_ids": [group_ac] })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let parsed = RegToken::parse(tok_resp["token"].as_str().unwrap()).unwrap();
    let agent_id = state
        .db
        .register_device(&parsed.id_hex(), "AgentC", "agent-key", Ipv4Addr::new(10, 77, 0, 50))
        .unwrap()
        .unwrap();
    state.rebuild().unwrap();
    assert_eq!(state.snapshot().device_groups.get(&agent_id), Some(&vec![group_ac]));

    // Cross-user isolation, duplicate name conflict, and admin access.
    let (s, _) = api_call(&app, "alice-tok", Method::POST, "/groups", Some(json!({ "name": "group ac" }))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) =
        api_call(&app, "bob-tok", Method::PATCH, &format!("/groups/{group_ac}"), Some(json!({ "name": "x" }))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) =
        api_call(&app, "bob-tok", Method::POST, "/groups", Some(json!({ "name": "Group AC", "device_ids": [dev_a] })))
            .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, bob_dev) = api_call(&app, "bob-tok", Method::POST, "/devices", Some(json!({ "name": "BobPhone" }))).await;
    assert_eq!(s, StatusCode::OK);
    let bob_dev_id = bob_dev["device"]["id"].as_i64().unwrap();
    let (s, _) = api_call(
        &app,
        "bob-tok",
        Method::PATCH,
        &format!("/devices/{bob_dev_id}"),
        Some(json!({ "group_ids": [group_ac] })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, all_groups) = api_call(&app, "admin-tok", Method::GET, "/groups", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(all_groups.as_array().unwrap().iter().any(|g| g["user_id"] == json!(alice)));
    assert!(all_groups.as_array().unwrap().iter().any(|g| g["user_id"] == json!(bob)));
    let (s, _) = api_call(&app, "admin-tok", Method::DELETE, &format!("/groups/{default_id}"), None).await;
    assert_eq!(s, StatusCode::OK);
    // After deleting Alice's default group, new devices without explicit group_ids start ungrouped.
    let (s, after_del) =
        api_call(&app, "alice-tok", Method::POST, "/devices", Some(json!({ "name": "AfterDel" }))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(after_del["device"]["group_ids"], json!([]));
}

#[tokio::test]
async fn create_acl_rejects_unknown_ports_field() {
    let state = make_state();
    let admin = state.db.create_user("admin", "unused", "admin").unwrap().id;
    state.db.create_api_token(admin, "test", &sha256_hex(b"admin-tok")).unwrap();
    state.rebuild().unwrap();
    let app = api::router(state.clone());

    let (status, _) = api_call(
        &app,
        "admin-tok",
        Method::POST,
        "/acl",
        Some(json!({ "src": "any", "dst": "any", "ports": "tcp:22" })),
    )
    .await;
    assert!(status.is_client_error(), "expected 4xx, got {status}");
    assert!(state.db.acl_rules().unwrap().is_empty());

    let (status, _) = api_call(
        &app,
        "admin-tok",
        Method::POST,
        "/acl",
        Some(json!({ "src": "any", "dst": "any", "description": "allow all" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state.db.acl_rules().unwrap().len(), 1);
}
