use super::common::*;
use axum::Router;
use http::StatusCode;
use serde_json::json;
use std::net::Ipv4Addr;
use warren_proto::register::RegToken;
use warren_server::agent_api::control_router;
use warren_server::api;
use warren_server::db::{Db, ReceiptSigner};

async fn route_peer_names(control: &Router, host: u16) -> Vec<String> {
    poll(control, host, &format!("{E2EE_POLL}&route_pages=true"), StatusCode::OK)
        .await
        .get_all("route_peer")
        .map(|row| row.splitn(3, ' ').nth(2).unwrap_or_default().to_string())
        .collect()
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
    let owner = add_user(&state, "owner", "user", Some("owner-token"));
    let device = state.db.create_device(owner, "router", "key", Ipv4Addr::LOCALHOST).unwrap();
    let before = state.db.device_group_members().unwrap();
    state.rebuild().unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TRIGGER stop_rename BEFORE UPDATE OF name ON devices BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END;")
        .unwrap();
    let api = Api::new(&api::router(state.clone()), Some("owner-token"));
    assert_eq!(
        api.patch(&format!("/devices/{device}"), json!({"group_ids": [], "name": "new"})).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        (state.db.device(device).unwrap().unwrap().name.as_str(), state.db.device_group_members().unwrap()),
        ("router", before)
    );
    drop((api, state));
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn invalid_historical_keys_are_excluded_from_live_peer_configs() {
    use warren_proto::codec::encode_key;

    let (state, path) = file_state("historical-device-keys");
    let owner = add_user(&state, "owner", "user", None);
    let mut one = [0; 32];
    one[0] = 1;
    let valid = [11, 12].map(key_for);
    let invalid = [encode_key(&[0; 32]), encode_key(&one), encode_key(&[0xff; 32]), "malformed".into()];
    for (n, key) in (2..).zip(valid.iter().chain(&invalid)) {
        state.db.create_device(owner, "agent", key, ip(n)).unwrap();
    }
    state.rebuild().unwrap();
    assert_eq!(state.snapshot().peers.iter().map(|p| p.ip).collect::<Vec<_>>(), [ip(2), ip(3)]);
    let control = control_router(state);
    for (source, peer, key) in [(2, 3, &valid[1]), (3, 2, &valid[0])] {
        let relay = poll_config(&control, source, E2EE_POLL).await.relay.unwrap();
        assert_eq!(relay.peers.len(), 1);
        assert_eq!(
            (&relay.peers[0].public_key, relay.peers[0].overlay_ip(), relay.peers[0].allowed_ips.len()),
            (key, Some(ip(peer)), 1)
        );
    }
    drop(control);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn overlapping_groups_enforce_ab_and_ac_without_bc() {
    let state = make_state("");
    let alice = add_user(&state, "alice", "user", Some("alice-tok"));
    state.rebuild().unwrap();
    let (alice_api, control) =
        (Api::new(&api::router(state.clone()), Some("alice-tok")), control_router(state.clone()));

    let (status, groups) = alice_api.get("/groups").await;
    assert_eq!(status, StatusCode::OK);
    let default_id = groups[0]["id"].as_i64().unwrap();
    assert_eq!((groups[0]["name"].as_str(), groups[0]["is_default"].as_bool()), (Some("Default"), Some(true)));

    let (dev_a, dev_b, dev_c) = (
        add_device(&state, alice, "A", 2, ""),
        add_device(&state, alice, "B", 3, ""),
        add_device(&state, alice, "C", 4, ""),
    );
    state.rebuild().unwrap();
    assert!(state.snapshot().acl.allows(ip(3), ip(4)));

    assert_eq!(
        alice_api
            .patch(&format!("/groups/{default_id}"), json!({ "name": "Group AB", "device_ids": [dev_a, dev_b] }))
            .await
            .0,
        StatusCode::OK
    );
    let (s, ac) = alice_api.post("/groups", Some(json!({ "name": "Group AC", "device_ids": [dev_a, dev_c] }))).await;
    assert_eq!(s, StatusCode::OK);
    let group_ac = ac["id"].as_i64().unwrap();

    let acl = &state.snapshot().acl;
    assert!(
        acl.allows(ip(2), ip(3)) && acl.allows(ip(3), ip(2)) && acl.allows(ip(2), ip(4)) && acl.allows(ip(4), ip(2))
    );
    assert!(!acl.allows(ip(3), ip(4)) && !acl.allows(ip(4), ip(3)));
    assert_eq!(route_peer_names(&control, 2).await, vec!["B", "C"]);
    assert_eq!(route_peer_names(&control, 3).await, vec!["A"]);
    assert_eq!(route_peer_names(&control, 4).await, vec!["A"]);

    let (s, updated_b) =
        alice_api.patch(&format!("/devices/{dev_b}"), json!({ "group_ids": [default_id, group_ac] })).await;
    assert_eq!((s, updated_b["group_ids"].clone()), (StatusCode::OK, json!([default_id, group_ac])));
    assert!(state.snapshot().acl.allows(ip(3), ip(4)));
}

#[tokio::test]
async fn group_assignment_tokens_and_cross_user_isolation() {
    let state = make_state("");
    let alice = add_user(&state, "alice", "user", Some("alice-tok"));
    let bob = add_user(&state, "bob", "user", Some("bob-tok"));
    add_user(&state, "admin", "admin", Some("admin-tok"));
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let (alice_api, bob_api, admin_api) =
        (Api::new(&app, Some("alice-tok")), Api::new(&app, Some("bob-tok")), Api::new(&app, Some("admin-tok")));

    assert_eq!(alice_api.post("/devices", Some(json!({ "name": "manual" }))).await.0, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(alice_api.get("/devices/1/config").await.0, StatusCode::NOT_FOUND);

    let default_id = alice_api.get("/groups").await.1[0]["id"].as_i64().unwrap();
    let dev_a = state.db.create_device(alice, "A", "key-a", ip(2)).unwrap();
    state.rebuild().unwrap();
    let group_ac = alice_api.post("/groups", Some(json!({ "name": "Group AC" }))).await.1["id"].as_i64().unwrap();

    let (s, tok_iso) = alice_api.post("/devices/tokens", Some(json!({ "name": "Isolated", "group_ids": [] }))).await;
    assert_eq!(s, StatusCode::OK);
    let parsed_iso = RegToken::parse(tok_iso["token"].as_str().unwrap()).unwrap();
    let iso_receipt = ReceiptSigner { request_hash: "iso-hash", sign: &|_| String::new() };
    let iso_id =
        state.db.register_device(&parsed_iso.id_hex(), "Isolated", "iso-key", ip(49), iso_receipt).unwrap().unwrap();
    state.rebuild().unwrap();
    assert_eq!(state.snapshot().device_groups.get(&iso_id), None);

    let (s, tok_resp) =
        alice_api.post("/devices/tokens", Some(json!({ "name": "AgentC", "group_ids": [group_ac] }))).await;
    assert_eq!(s, StatusCode::OK);
    let parsed = RegToken::parse(tok_resp["token"].as_str().unwrap()).unwrap();
    let agent_receipt = ReceiptSigner { request_hash: "agent-hash", sign: &|_| String::new() };
    let agent_id =
        state.db.register_device(&parsed.id_hex(), "AgentC", "agent-key", ip(50), agent_receipt).unwrap().unwrap();
    state.rebuild().unwrap();
    assert_eq!(state.snapshot().device_groups.get(&agent_id), Some(&vec![group_ac]));

    assert_eq!(alice_api.post("/groups", Some(json!({ "name": "group ac" }))).await.0, StatusCode::CONFLICT);
    assert_eq!(bob_api.patch(&format!("/groups/{group_ac}"), json!({ "name": "x" })).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        bob_api.post("/groups", Some(json!({ "name": "Group AC", "device_ids": [dev_a] }))).await.0,
        StatusCode::BAD_REQUEST
    );
    let bob_dev_id = state.db.create_device(bob, "BobPhone", "bob-key", ip(60)).unwrap();
    state.rebuild().unwrap();
    assert_eq!(
        bob_api.patch(&format!("/devices/{bob_dev_id}"), json!({ "group_ids": [group_ac] })).await.0,
        StatusCode::BAD_REQUEST
    );
    let (s, all_groups) = admin_api.get("/groups").await;
    assert_eq!(s, StatusCode::OK);
    assert!(all_groups.as_array().unwrap().iter().any(|g| g["user_id"] == json!(alice)));
    assert!(all_groups.as_array().unwrap().iter().any(|g| g["user_id"] == json!(bob)));
    assert_eq!(admin_api.del(&format!("/groups/{default_id}")).await.0, StatusCode::OK);

    let after_del_id = state.db.create_device(alice, "AfterDel", "after-key", ip(61)).unwrap();
    state.rebuild().unwrap();
    let (s, after_del) = alice_api.get(&format!("/devices/{after_del_id}")).await;
    assert_eq!((s, after_del["group_ids"].clone()), (StatusCode::OK, json!([])));
}

#[tokio::test]
async fn create_acl_rejects_unknown_ports_field() {
    let state = make_state("");
    add_user(&state, "admin", "admin", Some("admin-tok"));
    state.rebuild().unwrap();
    let admin = Api::new(&api::router(state.clone()), Some("admin-tok"));

    assert!(
        admin.post("/acl", Some(json!({ "src": "any", "dst": "any", "ports": "tcp:22" }))).await.0.is_client_error()
    );
    assert!(state.db.acl_rules().unwrap().is_empty());
    assert_eq!(
        admin.post("/acl", Some(json!({ "src": "any", "dst": "any", "description": "allow all" }))).await.0,
        StatusCode::OK
    );
    assert_eq!(state.db.acl_rules().unwrap().len(), 1);
}
