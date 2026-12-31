use super::common::*;
use http::StatusCode;
use serde_json::json;
use std::net::Ipv4Addr;
use std::time::Duration;
use warren_proto::ExitNode;
use warren_server::acl::Subject;
use warren_server::agent_api::control_router;
use warren_server::api;

#[tokio::test]
async fn exit_node_approval_opt_in_long_poll_and_audit() {
    let state = make_state("");
    let alice_id = add_user(&state, "alice", "user", Some("alice-tok"));
    add_user(&state, "bob", "user", Some("bob-tok"));
    let exit_gw = add_device(&state, alice_id, "home-exit", 2, "linux-x86_64");
    add_device(&state, alice_id, "laptop", 3, "macos-aarch64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let (alice, bob, control) =
        (Api::new(&app, Some("alice-tok")), Api::new(&app, Some("bob-tok")), control_router(state.clone()));

    // Non-owner cannot approve another user's device.
    assert_eq!(
        bob.patch(&format!("/devices/{exit_gw}"), json!({ "exit_node_approved": true })).await.0,
        StatusCode::NOT_FOUND
    );

    // Initially neither approved nor opted in.
    let (s, dev) = alice.get(&format!("/devices/{exit_gw}")).await;
    assert_eq!(
        (s, &dev["exit_node_enabled"], &dev["exit_node_approved"]),
        (StatusCode::OK, &json!(false), &json!(false))
    );

    // Local opt-in alone is NOT sufficient for exit_self or distribution.
    let gw_optin_only =
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.5.0&os=linux-x86_64&exit_nodes=1&exit_node=1")).await;
    assert!(!gw_optin_only.exit_self && gw_optin_only.exit_nodes.is_empty());
    let client_before = poll_config(&control, 3, &format!("{E2EE_POLL}&agent=0.5.0&exit_nodes=1")).await;
    assert!(!client_before.exit_self && client_before.exit_nodes.is_empty() && client_before.exit_dns.is_empty());

    // Start long-poll on client waiting for exit node to become active.
    let q1 = format!("{E2EE_POLL}&agent=0.5.0&exit_nodes=1&v={}&wait=30", client_before.version);
    let waiting_approve = poll_config(&control, 3, &q1);
    tokio::pin!(waiting_approve);
    tokio::select! { biased; _ = &mut waiting_approve => panic!("long poll returned early"), () = tokio::task::yield_now() => {} }

    // Approve via REST API (independent of gateway_enabled!).
    let (s, updated) = alice.patch(&format!("/devices/{exit_gw}"), json!({ "exit_node_approved": true })).await;
    assert_eq!(
        (s, &updated["gateway_enabled"], &updated["exit_node_enabled"], &updated["exit_node_approved"]),
        (StatusCode::OK, &json!(false), &json!(true), &json!(true))
    );

    // Client wakes up immediately with exit node in e2ee_exit.
    let client_after = tokio::time::timeout(Duration::from_secs(2), waiting_approve).await.unwrap();
    assert_eq!(client_after.exit_nodes, vec![ExitNode { overlay_ip: ip(2), name: "home-exit".into() }]);
    assert_eq!(client_after.exit_dns, Vec::<Ipv4Addr>::new());

    // Exit node itself sees exit_self=1 and does NOT include itself in exit_nodes.
    let gw_active =
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.5.0&os=linux-x86_64&exit_nodes=1&exit_node=1")).await;
    assert!(gw_active.exit_self && gw_active.exit_nodes.is_empty());

    // Turning off local opt-in (exit_node=0) immediately rebuilds and withdraws exit node from clients.
    let q2 = format!("{E2EE_POLL}&agent=0.5.0&exit_nodes=1&v={}&wait=30", client_after.version);
    let waiting_withdraw = poll_config(&control, 3, &q2);
    tokio::pin!(waiting_withdraw);
    tokio::select! { biased; _ = &mut waiting_withdraw => panic!("long poll returned early"), () = tokio::task::yield_now() => {} }

    let gw_off =
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.5.0&os=linux-x86_64&exit_nodes=1&exit_node=0")).await;
    assert!(!gw_off.exit_self);
    let client_withdrawn = tokio::time::timeout(Duration::from_secs(2), waiting_withdraw).await.unwrap();
    assert_eq!(client_withdrawn.exit_nodes, []);

    // Metadata-less poll with exit_node=1 re-enables without touching gateway_enabled.
    let gw_re_on = poll_config(&control, 2, &format!("{E2EE_POLL}&exit_nodes=1&exit_node=1")).await;
    assert!(gw_re_on.exit_self);

    // Audit log recorded exit node approval.
    let audit = state.db.audit_page(Some(alice_id), None, 50).unwrap();
    assert!(audit.iter().any(|e| e.action == "device.update" && e.details.contains("exit node approved")));
}

#[tokio::test]
async fn exit_nodes_acl_gating_multiple_exits_and_legacy_capability_gating() {
    let state = make_state("");
    add_user(&state, "admin", "admin", Some("admin-tok"));
    let (alice, bob) = (add_user(&state, "alice", "user", None), add_user(&state, "bob", "user", None));
    let exit_b = add_device(&state, alice, "exit-west", 10, "linux-x86_64");
    let exit_a = add_device(&state, alice, "exit-east", 2, "openwrt-mips");
    add_device(&state, alice, "alice-laptop", 4, "macos-aarch64");
    let alice_iso = add_device(&state, alice, "alice-isolated", 5, "linux-x86_64");
    let iso_group = state.db.create_device_group(alice, "Isolated", false, &[alice_iso]).unwrap().id;
    set_groups(&state, alice_iso, alice, &[iso_group]);
    add_device(&state, bob, "bob-blocked", 6, "linux-x86_64");
    let bob_allowed = add_device(&state, bob, "bob-allowed", 7, "linux-x86_64");
    state.db.create_acl_rule(Subject::Device(bob_allowed), Subject::Device(exit_b), "allow bob to exit-west").unwrap();

    for dev in [exit_a, exit_b] {
        state.db.set_device_exit_node_enabled(dev, true).unwrap();
        state.db.edit_device(dev, None, None, None, Some(true), None, None).unwrap();
    }
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let (admin, control) = (Api::new(&app, Some("admin-tok")), control_router(state.clone()));

    // Configure custom exit DNS via PATCH /settings.
    let (s, settings) = admin.patch("/settings", json!({ "exit_dns": ["8.8.8.8", "1.1.1.1", "8.8.8.8"] })).await;
    assert_eq!((s, &settings["exit_dns"]), (StatusCode::OK, &json!(["8.8.8.8", "1.1.1.1"])));

    // Alice's laptop sees BOTH active exit nodes sorted deterministically by overlay_ip + custom exit_dns.
    let laptop_cfg = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.5.0&exit_nodes=1")).await;
    assert!(!laptop_cfg.exit_self);
    assert_eq!(
        laptop_cfg.exit_nodes,
        vec![
            ExitNode { overlay_ip: ip(2), name: "exit-east".into() },
            ExitNode { overlay_ip: ip(10), name: "exit-west".into() },
        ]
    );
    assert_eq!(laptop_cfg.exit_dns, vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)]);

    // exit_a sees exit_self=1 AND exit_b (its peer), NOT itself.
    let exit_a_cfg =
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.5.0&os=openwrt-mips&exit_nodes=1&exit_node=1")).await;
    assert!(exit_a_cfg.exit_self);
    assert_eq!(exit_a_cfg.exit_nodes, vec![ExitNode { overlay_ip: ip(10), name: "exit-west".into() }]);
    assert_eq!(exit_a_cfg.exit_dns, vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)]);

    // Isolated device sees NO exit nodes and NO exit_dns (omitted when exit_nodes is empty).
    let iso_raw = poll_raw(&control, 5, &format!("{E2EE_POLL}&agent=0.5.0&exit_nodes=1")).await;
    assert!(!iso_raw.contains("exit_self=") && !iso_raw.contains("e2ee_exit=") && !iso_raw.contains("exit_dns="));

    // Bob's blocked device sees NO exit nodes; Bob's ACL-allowed device sees ONLY exit-west.
    let bob_blocked = poll_config(&control, 6, &format!("{E2EE_POLL}&agent=0.5.0&exit_nodes=1")).await;
    assert!(bob_blocked.exit_nodes.is_empty() && bob_blocked.exit_dns.is_empty());

    let bob_ok = poll_config(&control, 7, &format!("{E2EE_POLL}&agent=0.5.0&exit_nodes=1")).await;
    assert_eq!(bob_ok.exit_nodes, vec![ExitNode { overlay_ip: ip(10), name: "exit-west".into() }]);
    assert_eq!(bob_ok.exit_dns, vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)]);

    // Legacy client omitting exit_nodes=1 receives ZERO exit wire keys (even on an active exit node).
    let legacy_client = poll_raw(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert!(
        !legacy_client.contains("exit_self=")
            && !legacy_client.contains("e2ee_exit=")
            && !legacy_client.contains("exit_dns=")
    );
    let legacy_exit = poll_raw(&control, 2, &format!("{E2EE_POLL}&subnets=1")).await;
    assert!(
        !legacy_exit.contains("exit_self=")
            && !legacy_exit.contains("e2ee_exit=")
            && !legacy_exit.contains("exit_dns=")
    );
}

#[tokio::test]
async fn ineligible_os_and_exit_dns_settings_validation() {
    let state = make_state("");
    let admin_id = add_user(&state, "admin", "admin", Some("admin-tok"));
    let mac = add_device(&state, admin_id, "macbook", 2, "macos-aarch64");
    let android = add_device(&state, admin_id, "pixel", 3, "android-arm64-v8a");
    let staged_mac = add_device(&state, admin_id, "staged-mac", 4, "");
    add_device(&state, admin_id, "client", 5, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let (admin, control) = (Api::new(&app, Some("admin-tok")), control_router(state.clone()));

    // Ineligible OS devices cannot be approved as exit nodes via API.
    for dev in [mac, android] {
        let (s, body) = admin.patch(&format!("/devices/{dev}"), json!({ "exit_node_approved": true })).await;
        assert_eq!(
            (s, &body["message"]),
            (StatusCode::BAD_REQUEST, &json!("Only Linux and OpenWrt devices can act as exit nodes."))
        );
    }

    // Staged approval before OS is reported gets suppressed once macOS reports, but unapproval is allowed.
    assert_eq!(
        admin.patch(&format!("/devices/{staged_mac}"), json!({ "exit_node_approved": true })).await.0,
        StatusCode::OK
    );
    let staged_cfg =
        poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.5.0&os=macos-aarch64&exit_nodes=1&exit_node=1")).await;
    assert!(!staged_cfg.exit_self);
    assert!(!state.db.device(staged_mac).unwrap().unwrap().exit_node_enabled);
    assert_eq!(poll_config(&control, 5, &format!("{E2EE_POLL}&agent=0.5.0&exit_nodes=1")).await.exit_nodes, []);
    assert_eq!(
        admin.patch(&format!("/devices/{staged_mac}"), json!({ "exit_node_approved": false })).await.0,
        StatusCode::OK
    );

    // Settings exit_dns validation via PUT and PATCH.
    for bad in [
        json!(["127.0.0.1"]),
        json!(["0.0.0.0"]),
        json!(["169.254.1.1"]),
        json!(["224.0.0.251"]),
        json!(["240.0.0.1"]),
        json!(["10.77.0.1"]),
        json!(["1.1.1.1:53"]),
        json!(["bad"]),
        json!(["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"]),
    ] {
        assert_eq!(admin.patch("/settings", json!({ "exit_dns": bad })).await.0, StatusCode::BAD_REQUEST, "{bad}");
    }

    let (s, settings) = admin.get("/settings").await;
    assert_eq!((s, &settings["exit_dns"]), (StatusCode::OK, &json!([])));
    let mut put_body = settings.clone();
    put_body["exit_dns"] = json!(["9.9.9.9", "1.1.1.1"]);
    let (s, saved) = admin.put("/settings", put_body).await;
    assert_eq!((s, &saved["exit_dns"]), (StatusCode::OK, &json!(["9.9.9.9", "1.1.1.1"])));
}
