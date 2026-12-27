use super::common::*;
use http::StatusCode;
use serde_json::{Value, json};
use std::time::Duration;
use warren_proto::{Ipv4Cidr, PeerRoute, SubnetRoute};
use warren_server::acl::Subject;
use warren_server::agent_api::control_router;
use warren_server::api;

async fn post_route(api: &Api, device_id: i64, body: Value) -> (StatusCode, Value) {
    api.post(&format!("/devices/{device_id}/routes"), Some(body)).await
}

async fn patch_route(api: &Api, device_id: i64, route_id: i64, body: Value) -> (StatusCode, Value) {
    api.patch(&format!("/devices/{device_id}/routes/{route_id}"), body).await
}

#[tokio::test]
async fn route_crud_audit_and_device_view_active_flag() {
    let state = make_state("");
    let alice_id = add_user(&state, "alice", "user", Some("alice-tok"));
    add_user(&state, "bob", "user", Some("bob-tok"));
    let gw = add_device(&state, alice_id, "office-gw", 2, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let (alice, bob, control) =
        (Api::new(&app, Some("alice-tok")), Api::new(&app, Some("bob-tok")), control_router(state.clone()));

    assert_eq!(bob.get(&format!("/devices/{gw}/routes")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(post_route(&bob, gw, json!({ "cidr": "192.168.10.0/24" })).await.0, StatusCode::NOT_FOUND);
    assert!(post_route(&alice, gw, json!({ "cidr": "192.168.10.0/24", "extra": 1 })).await.0.is_client_error());

    let (s, r2) = post_route(&alice, gw, json!({ "cidr": "192.168.20.0/24", "label": "  Lab LAN  " })).await;
    assert_eq!(
        (s, &r2["cidr"], &r2["label"], &r2["enabled"], &r2["active"]),
        (StatusCode::OK, &json!("192.168.20.0/24"), &json!("Lab LAN"), &json!(true), &json!(false))
    );

    let (s, r1) = post_route(&alice, gw, json!({ "cidr": "192.168.10.0/24", "enabled": false })).await;
    assert_eq!((s, &r1["enabled"], &r1["active"]), (StatusCode::OK, &json!(false), &json!(false)));
    let (r1_id, r2_id) = (r1["id"].as_i64().unwrap(), r2["id"].as_i64().unwrap());

    let (s, list) = alice.get(&format!("/devices/{gw}/routes")).await;
    let cidrs: Vec<&str> = list.as_array().unwrap().iter().map(|r| r["cidr"].as_str().unwrap()).collect();
    assert_eq!((s, cidrs), (StatusCode::OK, vec!["192.168.10.0/24", "192.168.20.0/24"]));

    poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1&gateway=1")).await;
    let (s, dev) = alice.get(&format!("/devices/{gw}")).await;
    let routes = dev["routes"].as_array().unwrap();
    assert_eq!((s, &dev["gateway_enabled"], routes.len()), (StatusCode::OK, &json!(true), 2));
    assert_eq!((routes[0]["cidr"].as_str(), routes[0]["active"].as_bool()), (Some("192.168.10.0/24"), Some(false)));
    assert_eq!((routes[1]["cidr"].as_str(), routes[1]["active"].as_bool()), (Some("192.168.20.0/24"), Some(true)));

    let (s, updated) = patch_route(&alice, gw, r1_id, json!({ "label": "Office LAN", "enabled": true })).await;
    assert_eq!(
        (s, &updated["label"], &updated["enabled"], &updated["active"]),
        (StatusCode::OK, &json!("Office LAN"), &json!(true), &json!(true))
    );

    assert_eq!(alice.del(&format!("/devices/{gw}/routes/{r2_id}")).await.0, StatusCode::OK);
    assert_eq!(alice.del(&format!("/devices/{gw}/routes/{r2_id}")).await.0, StatusCode::NOT_FOUND);

    let audit = state.db.audit_page(Some(alice_id), None, 50).unwrap();
    let actions: Vec<&str> = audit.iter().map(|e| e.action.as_str()).collect();
    assert!(["device.route.create", "device.route.update", "device.route.delete"].iter().all(|a| actions.contains(a)));
}

#[tokio::test]
async fn validation_rejects_bad_cidrs_overlay_os_and_labels() {
    let state = make_state("");
    let alice_id = add_user(&state, "alice", "user", Some("alice-tok"));
    let linux_gw = add_device(&state, alice_id, "linux-gw", 2, "linux-x86_64");
    let openwrt_gw = add_device(&state, alice_id, "openwrt-gw", 7, "openwrt-mips");
    let linux_slash_gw = add_device(&state, alice_id, "linux-slash-gw", 8, "linux/amd64");
    let ineligible = [
        add_device(&state, alice_id, "mac-short", 3, "macos"),
        add_device(&state, alice_id, "mac-arch", 4, "macos-aarch64"),
        add_device(&state, alice_id, "android-short", 5, "android"),
        add_device(&state, alice_id, "android-abi", 6, "android-arm64-v8a"),
        add_device(&state, alice_id, "win-box", 9, "windows-x86_64"),
        add_device(&state, alice_id, "bsd-box", 10, "freebsd"),
    ];
    state.rebuild().unwrap();
    let alice = Api::new(&api::router(state.clone()), Some("alice-tok"));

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
        assert_eq!(
            post_route(&alice, linux_gw, json!({ "cidr": bad_cidr })).await.0,
            StatusCode::BAD_REQUEST,
            "{bad_cidr}"
        );
    }
    for bad_label in ["bad\nlabel", "bad\tlabel", "bad\rlabel", &"a".repeat(65)] {
        assert_eq!(
            post_route(&alice, linux_gw, json!({ "cidr": "192.168.50.0/24", "label": bad_label })).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        post_route(&alice, linux_gw, json!({ "cidr": "192.168.50.0/24", "label": "x".repeat(64) })).await.0,
        StatusCode::OK
    );
    assert_eq!(post_route(&alice, openwrt_gw, json!({ "cidr": "192.168.51.0/24" })).await.0, StatusCode::OK);
    assert_eq!(post_route(&alice, linux_slash_gw, json!({ "cidr": "192.168.52.0/24" })).await.0, StatusCode::OK);

    for dev in ineligible {
        let (s, body) = post_route(&alice, dev, json!({ "cidr": "192.168.60.0/24" })).await;
        assert_eq!(
            (s, &body["message"]),
            (StatusCode::BAD_REQUEST, &json!("Only Linux and OpenWrt devices can act as subnet gateways."))
        );
    }
}

#[tokio::test]
async fn overlap_conflict_safety_staging_reenable_and_cross_user_redaction() {
    let state = make_state("");
    let alice_id = add_user(&state, "alice", "user", Some("alice-tok"));
    let bob_id = add_user(&state, "bob", "user", Some("bob-tok"));
    add_user(&state, "admin", "admin", Some("admin-tok"));
    let alice_gw1 = add_device(&state, alice_id, "secret-alice-gw1", 2, "linux-x86_64");
    let alice_gw2 = add_device(&state, alice_id, "alice-gw2", 3, "linux-x86_64");
    let bob_gw = add_device(&state, bob_id, "bob-gw", 4, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let (alice, bob, admin) =
        (Api::new(&app, Some("alice-tok")), Api::new(&app, Some("bob-tok")), Api::new(&app, Some("admin-tok")));

    let (s, r1) = post_route(&alice, alice_gw1, json!({ "cidr": "192.168.10.0/24" })).await;
    assert_eq!(s, StatusCode::OK);
    let r1_id = r1["id"].as_i64().unwrap();

    assert_eq!(post_route(&alice, alice_gw1, json!({ "cidr": "192.168.10.0/24" })).await.0, StatusCode::CONFLICT);
    for overlapping in ["192.168.10.128/25", "192.168.0.0/16"] {
        let (s, body) = post_route(&alice, alice_gw1, json!({ "cidr": overlapping })).await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert!(body["message"].as_str().unwrap().contains("secret-alice-gw1"));
    }

    let (s, bob_err) = post_route(&bob, bob_gw, json!({ "cidr": "192.168.10.0/25" })).await;
    let msg = bob_err["message"].as_str().unwrap();
    assert_eq!((s, msg), (StatusCode::CONFLICT, "Subnet overlaps an active route."));
    assert!(!msg.contains("secret-alice-gw1") && !msg.contains("192.168.10.0/24"));

    let (s, admin_err) = post_route(&admin, bob_gw, json!({ "cidr": "192.168.10.0/25" })).await;
    let admin_msg = admin_err["message"].as_str().unwrap();
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(admin_msg.contains("secret-alice-gw1") && admin_msg.contains("192.168.10.0/24"));

    let (s, staged) = post_route(&alice, alice_gw2, json!({ "cidr": "192.168.10.0/24", "enabled": false })).await;
    assert_eq!(s, StatusCode::OK);
    let staged_id = staged["id"].as_i64().unwrap();
    assert_eq!(patch_route(&alice, alice_gw2, staged_id, json!({ "enabled": true })).await.0, StatusCode::CONFLICT);
    assert_eq!(patch_route(&alice, alice_gw1, r1_id, json!({ "enabled": false })).await.0, StatusCode::OK);
    assert_eq!(patch_route(&alice, alice_gw2, staged_id, json!({ "enabled": true })).await.0, StatusCode::OK);

    assert_eq!(alice.patch(&format!("/devices/{alice_gw2}"), json!({ "enabled": false })).await.0, StatusCode::OK);
    assert_eq!(post_route(&bob, bob_gw, json!({ "cidr": "192.168.10.0/24" })).await.0, StatusCode::OK);
    let (s, reenable_err) = alice.patch(&format!("/devices/{alice_gw2}"), json!({ "enabled": true })).await;
    assert_eq!((s, &reenable_err["message"]), (StatusCode::CONFLICT, &json!("Subnet overlaps an active route.")));
    assert!(!state.db.device(alice_gw2).unwrap().unwrap().enabled);
}

#[tokio::test]
async fn hybrid_gateway_opt_in_and_long_poll_distribution() {
    let state = make_state("");
    let alice_id = add_user(&state, "alice", "user", Some("alice-tok"));
    let gw = add_device(&state, alice_id, "gw", 2, "linux-x86_64");
    add_device(&state, alice_id, "laptop", 3, "linux-x86_64");
    state.rebuild().unwrap();
    let (alice, control) = (Api::new(&api::router(state.clone()), Some("alice-tok")), control_router(state.clone()));

    assert_eq!(
        post_route(&alice, gw, json!({ "cidr": "192.168.10.0/24", "label": "Office LAN" })).await.0,
        StatusCode::OK
    );
    assert_eq!(
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1&gateway=0"))
            .await
            .gateway_routes,
        []
    );

    let client_before = poll_config(&control, 3, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await;
    let relay_before = client_before.relay.as_ref().unwrap();
    assert_eq!(
        (&relay_before.peers[0].allowed_ips, &relay_before.routes),
        (&vec!["10.77.0.2/32".to_string()], &vec![])
    );

    let q1 = format!("{E2EE_POLL}&agent=0.4.0&subnets=1&v={}&wait=30", client_before.version);
    let waiting = poll_config(&control, 3, &q1);
    tokio::pin!(waiting);
    tokio::select! { biased; _ = &mut waiting => panic!("long poll returned early"), () = tokio::task::yield_now() => {} }

    let gw_on = poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1&gateway=1")).await;
    let cidr = Ipv4Cidr::parse_subnet("192.168.10.0/24").unwrap();
    assert_eq!(gw_on.gateway_routes, vec![SubnetRoute { cidr, label: "Office LAN".into() }]);

    let client_after = tokio::time::timeout(Duration::from_secs(2), waiting).await.unwrap();
    let relay_after = client_after.relay.as_ref().unwrap();
    assert_eq!(relay_after.peers[0].allowed_ips, ["10.77.0.2/32", "192.168.10.0/24"]);
    assert_eq!(relay_after.routes, vec![PeerRoute { gateway: ip(2), cidr, label: "Office LAN".into() }]);

    let q2 = format!("{E2EE_POLL}&agent=0.4.0&subnets=1&v={}&wait=30", client_after.version);
    let waiting_withdraw = poll_config(&control, 3, &q2);
    tokio::pin!(waiting_withdraw);
    tokio::select! { biased; _ = &mut waiting_withdraw => panic!("long poll returned early"), () = tokio::task::yield_now() => {} }

    assert_eq!(
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1&gateway=0"))
            .await
            .gateway_routes,
        []
    );
    let relay_withdrawn = tokio::time::timeout(Duration::from_secs(2), waiting_withdraw).await.unwrap().relay.unwrap();
    assert_eq!(
        (&relay_withdrawn.peers[0].allowed_ips, &relay_withdrawn.routes),
        (&vec!["10.77.0.2/32".to_string()], &vec![])
    );
}

#[tokio::test]
async fn access_control_multiple_gateways_and_legacy_backward_compat() {
    let state = make_state("");
    let (alice, bob) = (add_user(&state, "alice", "user", None), add_user(&state, "bob", "user", None));
    let gw1 = add_device(&state, alice, "gw-office", 2, "linux-x86_64");
    let gw2 = add_device(&state, alice, "gw-lab", 3, "linux-aarch64");
    add_device(&state, alice, "alice-laptop", 4, "linux-x86_64");
    let alice_isolated = add_device(&state, alice, "alice-isolated", 5, "linux-x86_64");
    let separate_group = state.db.create_device_group(alice, "Separate", false, &[alice_isolated]).unwrap().id;
    set_groups(&state, alice_isolated, alice, &[separate_group]);
    add_device(&state, bob, "bob-blocked", 6, "linux-x86_64");
    let bob_allowed = add_device(&state, bob, "bob-allowed", 7, "linux-x86_64");
    state.db.create_acl_rule(Subject::Device(bob_allowed), Subject::Device(gw1), "allow bob to office gw").unwrap();

    state.db.create_device_route(gw1, "192.168.10.0/24", "Office", true, state.network).unwrap();
    state.db.create_device_route(gw1, "192.168.11.0/24", "Printers", true, state.network).unwrap();
    state.db.create_device_route(gw2, "172.16.20.0/24", "Lab", true, state.network).unwrap();
    state.db.set_device_gateway_enabled(gw1, true).unwrap();
    state.db.set_device_gateway_enabled(gw2, true).unwrap();
    state.rebuild().unwrap();
    let control = control_router(state.clone());

    let shared_relay = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await.relay.unwrap();
    assert_eq!(
        shared_relay.peers.iter().find(|p| p.overlay_ip() == Some(ip(2))).unwrap().allowed_ips,
        ["10.77.0.2/32", "192.168.10.0/24", "192.168.11.0/24"]
    );
    assert_eq!(
        shared_relay.peers.iter().find(|p| p.overlay_ip() == Some(ip(3))).unwrap().allowed_ips,
        ["10.77.0.3/32", "172.16.20.0/24"]
    );
    assert_eq!(shared_relay.routes.len(), 3);

    let iso_relay = poll_config(&control, 5, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await.relay.unwrap();
    assert_eq!((&iso_relay.peers, &iso_relay.routes), (&vec![], &vec![]));

    let bob_blocked = poll_config(&control, 6, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await.relay.unwrap();
    assert!(bob_blocked.routes.is_empty() && bob_blocked.peers.iter().all(|p| p.overlay_ip() != Some(ip(2))));

    let bob_relay = poll_config(&control, 7, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await.relay.unwrap();
    assert!(bob_relay.peers.iter().all(|p| p.overlay_ip() != Some(ip(3))));
    assert_eq!(
        bob_relay.peers.iter().find(|p| p.overlay_ip() == Some(ip(2))).unwrap().allowed_ips,
        ["10.77.0.2/32", "192.168.10.0/24", "192.168.11.0/24"]
    );
    assert_eq!(bob_relay.routes.len(), 2);

    let legacy_cfg = poll_config(&control, 4, E2EE_POLL).await;
    assert_eq!(legacy_cfg.gateway_routes, []);
    let legacy_relay = legacy_cfg.relay.unwrap();
    assert!(
        legacy_relay.routes.is_empty()
            && legacy_relay.peers.iter().all(|p| p.allowed_ips.len() == 1 && p.overlay_ip().is_some())
    );

    let legacy_gw = poll_config(&control, 2, &format!("{E2EE_POLL}&gateway=1")).await;
    assert_eq!((&legacy_gw.gateway_routes, &legacy_gw.relay.unwrap().routes), (&vec![], &vec![]));
}

#[tokio::test]
async fn ineligible_os_poll_cannot_enable_gateway_or_distribute_routes() {
    let state = make_state("");
    let alice_id = add_user(&state, "alice", "user", Some("alice-tok"));
    let mac = add_device(&state, alice_id, "macbook", 2, "");
    let android = add_device(&state, alice_id, "pixel", 3, "");
    add_device(&state, alice_id, "linux-peer", 4, "linux-x86_64");
    state.rebuild().unwrap();
    let (alice, control) = (Api::new(&api::router(state.clone()), Some("alice-tok")), control_router(state.clone()));

    assert_eq!(post_route(&alice, mac, json!({ "cidr": "192.168.70.0/24" })).await.0, StatusCode::OK);
    assert_eq!(post_route(&alice, android, json!({ "cidr": "192.168.71.0/24" })).await.0, StatusCode::OK);

    assert_eq!(
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=macos-aarch64&subnets=1&gateway=1"))
            .await
            .gateway_routes,
        []
    );
    assert_eq!(
        poll_config(&control, 3, &format!("{E2EE_POLL}&agent=0.4.0&os=android-arm64-v8a&subnets=1&gateway=1"))
            .await
            .gateway_routes,
        []
    );
    assert_eq!(
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&gateway=1")).await.gateway_routes,
        []
    );
    assert_eq!(poll_config(&control, 3, &format!("{E2EE_POLL}&subnets=1&gateway=1")).await.gateway_routes, []);

    let (m, a) = (state.db.device(mac).unwrap().unwrap(), state.db.device(android).unwrap().unwrap());
    assert_eq!(
        (m.gateway_enabled, m.os.as_str(), a.gateway_enabled, a.os.as_str()),
        (false, "macos-aarch64", false, "android-arm64-v8a")
    );

    let relay =
        poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1")).await.relay.unwrap();
    assert!(relay.routes.is_empty() && relay.peers.iter().all(|p| p.allowed_ips.len() == 1));
}

#[tokio::test]
async fn staged_route_blocked_after_ineligible_os_reported_but_cleanup_allowed() {
    let state = make_state("");
    let alice_id = add_user(&state, "alice", "user", Some("alice-tok"));
    let mac = add_device(&state, alice_id, "staged-mac", 2, "");
    let android = add_device(&state, alice_id, "staged-android", 3, "");
    add_device(&state, alice_id, "linux-peer", 4, "linux-x86_64");
    state.rebuild().unwrap();
    let (alice, control) = (Api::new(&api::router(state.clone()), Some("alice-tok")), control_router(state.clone()));

    for (dev_id, host, os, cidr_en, cidr_dis) in [
        (mac, 2, "macos", "192.168.80.0/24", "192.168.81.0/24"),
        (android, 3, "android", "192.168.82.0/24", "192.168.83.0/24"),
    ] {
        let (s, r_en) = post_route(&alice, dev_id, json!({ "cidr": cidr_en, "enabled": true })).await;
        assert_eq!(s, StatusCode::OK);
        let (s, r_dis) = post_route(&alice, dev_id, json!({ "cidr": cidr_dis, "enabled": false })).await;
        assert_eq!(s, StatusCode::OK);
        let (r_en_id, r_dis_id) = (r_en["id"].as_i64().unwrap(), r_dis["id"].as_i64().unwrap());

        assert_eq!(
            poll_config(&control, host, &format!("{E2EE_POLL}&agent=0.4.0&os={os}&subnets=1&gateway=1"))
                .await
                .gateway_routes,
            []
        );
        let (s, dev) = alice.get(&format!("/devices/{dev_id}")).await;
        assert_eq!((s, &dev["gateway_enabled"]), (StatusCode::OK, &json!(false)));
        assert!(dev["routes"].as_array().unwrap().iter().all(|r| r["active"] == false));
        assert_eq!(
            poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1"))
                .await
                .relay
                .unwrap()
                .routes,
            []
        );

        for (s, body) in [
            patch_route(&alice, dev_id, r_dis_id, json!({ "enabled": true })).await,
            post_route(&alice, dev_id, json!({ "cidr": "192.168.89.0/24" })).await,
        ] {
            assert_eq!(
                (s, &body["message"]),
                (StatusCode::BAD_REQUEST, &json!("Only Linux and OpenWrt devices can act as subnet gateways."))
            );
        }

        let (s, renamed) = patch_route(&alice, dev_id, r_en_id, json!({ "label": "Cleanup" })).await;
        assert_eq!((s, &renamed["label"]), (StatusCode::OK, &json!("Cleanup")));
        let (s, disabled) = patch_route(&alice, dev_id, r_en_id, json!({ "enabled": false })).await;
        assert_eq!((s, &disabled["enabled"]), (StatusCode::OK, &json!(false)));
        for rid in [r_en_id, r_dis_id] {
            assert_eq!(alice.del(&format!("/devices/{dev_id}/routes/{rid}")).await.0, StatusCode::OK);
        }
    }
}
