use super::common::*;
use http::{Method, StatusCode};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use warren_proto::{DnsHost, DnsRule};
use warren_server::acl::Subject;
use warren_server::agent_api::control_router;
use warren_server::api;
use warren_server::config::server_ip;
use warren_server::db::DEFAULT_DNS_DOMAIN;
use warren_server::state::AppState;

#[tokio::test]
async fn dns_rules_crud_permissions_gateway_hints_and_audit() {
    let state = make_state("");
    let admin_id = add_user(&state, "admin", "admin", Some("admin-tok"));
    add_user(&state, "alice", "user", Some("alice-tok"));
    let gw = add_device(&state, admin_id, "office-gw", 2, "linux-x86_64");
    state.db.create_device_route(gw, "192.168.10.0/24", "Office", true, state.network).unwrap();
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let (admin, alice) = (Api::new(&app, Some("admin-tok")), Api::new(&app, Some("alice-tok")));

    let (s, srv) = alice.get("/server").await;
    assert_eq!((s, &srv["dns_domain"]), (StatusCode::OK, &json!(DEFAULT_DNS_DOMAIN)));

    for (method, path, body) in [
        (Method::GET, "/dns/rules", None),
        (Method::POST, "/dns/rules", Some(json!({ "domain": "corp.local", "nameservers": ["1.1.1.1"] }))),
        (Method::PATCH, "/dns/rules/1", Some(json!({ "enabled": false }))),
        (Method::DELETE, "/dns/rules/1", None),
        (Method::PATCH, "/settings", Some(json!({ "dns_domain": "" }))),
    ] {
        assert_eq!(alice.req(method, path, body).await.0, StatusCode::FORBIDDEN);
    }

    let (s, r_corp) = admin
        .post("/dns/rules", Some(json!({ "domain": "  Corp.Example.COM. ", "nameservers": ["192.168.10.53:53", "192.168.10.54:5353"], "label": "  Office DNS  " })))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(
        (&r_corp["domain"], &r_corp["nameservers"], &r_corp["label"], &r_corp["enabled"]),
        (
            &json!("corp.example.com"),
            &json!(["192.168.10.53", "192.168.10.54:5353"]),
            &json!("Office DNS"),
            &json!(true)
        )
    );
    assert_eq!(
        r_corp["gateways"],
        json!([{ "device_id": gw, "device_name": "office-gw", "cidr": "192.168.10.0/24", "active": false }])
    );

    state.db.set_device_gateway_enabled(gw, true).unwrap();
    state.rebuild().unwrap();

    let (s, r_alpha) = admin
        .post("/dns/rules", Some(json!({ "domain": "alpha.internal", "nameservers": ["1.1.1.1"], "enabled": false })))
        .await;
    assert_eq!((s, &r_alpha["gateways"]), (StatusCode::CREATED, &json!([])));
    let (corp_id, alpha_id) = (r_corp["id"].as_i64().unwrap(), r_alpha["id"].as_i64().unwrap());

    let (s, list) = admin.get("/dns/rules").await;
    let arr = list.as_array().unwrap();
    assert_eq!(
        (s, arr.len(), &arr[0]["domain"], &arr[1]["domain"], &arr[1]["gateways"][0]["active"]),
        (StatusCode::OK, 2, &json!("alpha.internal"), &json!("corp.example.com"), &json!(true))
    );

    let (s, updated) = admin
        .patch(&format!("/dns/rules/{alpha_id}"), json!({ "domain": "beta.internal", "nameservers": ["8.8.8.8", "8.8.4.4:8053"], "label": "External", "enabled": true }))
        .await;
    assert_eq!(
        (s, &updated["domain"], &updated["nameservers"], &updated["label"], &updated["enabled"]),
        (
            StatusCode::OK,
            &json!("beta.internal"),
            &json!(["8.8.8.8", "8.8.4.4:8053"]),
            &json!("External"),
            &json!(true)
        )
    );

    assert_eq!(admin.del(&format!("/dns/rules/{corp_id}")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(admin.del(&format!("/dns/rules/{corp_id}")).await.0, StatusCode::NOT_FOUND);

    let audit = state.db.audit_page(Some(admin_id), None, 50).unwrap();
    let actions: Vec<&str> = audit.iter().map(|e| e.action.as_str()).collect();
    assert!(["dns.rule.create", "dns.rule.update", "dns.rule.delete"].iter().all(|a| actions.contains(a)));
}

#[tokio::test]
async fn device_dns_name_customization_validation_and_cross_user_privacy() {
    let state = make_state("");
    let alice_id = add_user(&state, "alice", "user", Some("alice-tok"));
    let bob_id = add_user(&state, "bob", "user", Some("bob-tok"));
    let alice_dev = add_device(&state, alice_id, "Secret Laptop", 2, "linux-x86_64");
    let bob_dev = add_device(&state, bob_id, "Secret Laptop", 3, "linux-x86_64");
    state.rebuild().unwrap();
    let app = api::router(state.clone());
    let (alice, bob) = (Api::new(&app, Some("alice-tok")), Api::new(&app, Some("bob-tok")));

    let (s, d1) = alice.get(&format!("/devices/{alice_dev}")).await;
    assert_eq!(
        (s, &d1["dns_name"], &d1["dns_fqdn"]),
        (StatusCode::OK, &json!("secret-laptop"), &json!("secret-laptop.warren.internal"))
    );
    let (s, d2) = bob.get(&format!("/devices/{bob_dev}")).await;
    assert_eq!(
        (s, &d2["dns_name"], &d2["dns_fqdn"]),
        (StatusCode::OK, &json!("secret-laptop-2"), &json!("secret-laptop-2.warren.internal"))
    );

    let bob_path = format!("/devices/{bob_dev}");
    let (s, err) = bob.patch(&bob_path, json!({ "dns_name": "SECRET-LAPTOP" })).await;
    assert_eq!((s, &err["message"]), (StatusCode::CONFLICT, &json!("dns name is already in use")));

    for bad in ["", "-bad", "bad-", "two.labels", "bad_name", &"a".repeat(64)] {
        assert_eq!(bob.patch(&bob_path, json!({ "dns_name": bad })).await.0, StatusCode::BAD_REQUEST, "{bad:?}");
    }

    let (s, renamed) = bob.patch(&bob_path, json!({ "dns_name": "Bob-Workstation" })).await;
    assert_eq!(
        (s, &renamed["dns_name"], &renamed["dns_fqdn"]),
        (StatusCode::OK, &json!("bob-workstation"), &json!("bob-workstation.warren.internal"))
    );
}

#[tokio::test]
async fn dns_rule_and_domain_validation_and_collisions() {
    let state = make_state("");
    add_user(&state, "admin", "admin", Some("admin-tok"));
    state.rebuild().unwrap();
    let admin = Api::new(&api::router(state.clone()), Some("admin-tok"));

    assert!(
        admin
            .post("/dns/rules", Some(json!({ "domain": "corp.local", "nameservers": ["1.1.1.1"], "extra": true })))
            .await
            .0
            .is_client_error()
    );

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
        assert_eq!(admin.post("/dns/rules", Some(bad_body)).await.0, StatusCode::BAD_REQUEST);
    }

    for colliding in ["warren.internal", "sub.warren.internal", "a.b.warren.internal"] {
        assert_eq!(
            admin.post("/dns/rules", Some(json!({ "domain": colliding, "nameservers": ["1.1.1.1"] }))).await.0,
            StatusCode::CONFLICT,
            "{colliding}"
        );
    }

    let (s, created) =
        admin.post("/dns/rules", Some(json!({ "domain": "corp.example.com", "nameservers": ["1.1.1.1"] }))).await;
    assert_eq!(s, StatusCode::CREATED);
    let rule_id = created["id"].as_i64().unwrap();
    assert_eq!(
        admin.post("/dns/rules", Some(json!({ "domain": "sub.corp.internal", "nameservers": ["1.1.1.1"] }))).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        admin.post("/dns/rules", Some(json!({ "domain": "CORP.EXAMPLE.COM.", "nameservers": ["8.8.8.8"] }))).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        admin.patch(&format!("/dns/rules/{rule_id}"), json!({ "domain": "sub.warren.internal" })).await.0,
        StatusCode::CONFLICT
    );

    assert_eq!(admin.patch("/settings", json!({ "dns_domain": "singlelabel" })).await.0, StatusCode::BAD_REQUEST);
    for parent in ["corp.example.com", "corp.internal"] {
        assert_eq!(admin.patch("/settings", json!({ "dns_domain": parent })).await.0, StatusCode::CONFLICT, "{parent}");
    }
}

fn setup_acl_dns_fixture() -> (Arc<AppState>, i64) {
    let state = make_state("");
    add_user(&state, "admin", "admin", Some("admin-tok"));
    let (alice, bob) = (add_user(&state, "alice", "user", None), add_user(&state, "bob", "user", None));
    let srv_ip = server_ip(state.network);

    let gw = add_device(&state, alice, "office-gw", 2, "linux-x86_64");
    add_device(&state, alice, "dns-node", 3, "linux-x86_64");
    add_device(&state, alice, "alice-laptop", 4, "linux-x86_64");
    let alice_iso = add_device(&state, alice, "alice-iso", 5, "linux-x86_64");
    let iso_group = state.db.create_device_group(alice, "Isolated", false, &[alice_iso]).unwrap().id;
    set_groups(&state, alice_iso, alice, &[iso_group]);
    add_device(&state, bob, "bob-denied", 6, "linux-x86_64");
    let bob_gw_ok = add_device(&state, bob, "bob-gw-ok", 7, "linux-x86_64");
    state.db.create_acl_rule(Subject::Device(bob_gw_ok), Subject::Device(gw), "allow bob to gw").unwrap();

    state.db.create_device_route(gw, "192.168.10.0/24", "Office", true, state.network).unwrap();
    state
        .db
        .create_dns_rule("corp.local", &[SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 53), 53)], "Corp", true, srv_ip)
        .unwrap();
    state.db.create_dns_rule("mesh-dns.local", &[SocketAddrV4::new(ip(3), 5353)], "Mesh DNS", true, srv_ip).unwrap();
    state
        .db
        .create_dns_rule(
            "hybrid.example",
            &[SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 54), 53), SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)],
            "Hybrid",
            true,
            srv_ip,
        )
        .unwrap();
    state
        .db
        .create_dns_rule("disabled.local", &[SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)], "", false, srv_ip)
        .unwrap();
    state.rebuild().unwrap();
    (state, gw)
}

#[tokio::test]
async fn acl_filtering_of_hosts_and_rules_and_legacy_capability_gating() {
    let (state, _gw) = setup_acl_dns_fixture();
    let control = control_router(state.clone());

    let legacy_raw = poll_raw(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1")).await;
    assert!(
        !legacy_raw.contains("dns_domain=") && !legacy_raw.contains("dns_rule=") && !legacy_raw.contains("dns_host=")
    );

    let expected_partial = vec![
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
    ];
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
    assert_eq!(before_optin.dns.rules, expected_partial);

    let gw_cfg =
        poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&os=linux-x86_64&subnets=1&gateway=1&dns=1")).await;
    assert!(gw_cfg.dns.rules.iter().any(|r| r.domain == "corp.local"));

    let alice_after = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!(
        alice_after.dns.rules.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(),
        ["corp.local", "hybrid.example", "mesh-dns.local"]
    );
    assert_eq!(alice_after.dns.rules.iter().find(|r| r.domain == "hybrid.example").unwrap().nameservers.len(), 2);

    let dns_only = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&dns=1")).await;
    assert_eq!(
        (dns_only.dns.domain.as_deref(), dns_only.dns.hosts.len(), dns_only.dns.rules),
        (Some("warren.internal"), 3, expected_partial)
    );

    let iso_cfg = poll_config(&control, 5, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!(iso_cfg.dns.hosts, vec![DnsHost { name: "alice-iso".into(), address: ip(5) }]);
    assert_eq!(
        iso_cfg.dns.rules,
        vec![DnsRule {
            domain: "hybrid.example".into(),
            nameservers: vec![SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)],
            label: "Hybrid".into()
        }]
    );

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

    let bob_denied_cfg = poll_config(&control, 6, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!(bob_denied_cfg.dns.rules.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(), ["hybrid.example"]);
}

#[tokio::test]
async fn settings_dns_domain_changes_toggle_internal_naming_without_affecting_rules() {
    let (state, gw) = setup_acl_dns_fixture();
    state.db.set_device_gateway_enabled(gw, true).unwrap();
    state.rebuild().unwrap();
    let (admin, control) = (Api::new(&api::router(state.clone()), Some("admin-tok")), control_router(state.clone()));

    let (s, settings) = admin.patch("/settings", json!({ "dns_domain": "" })).await;
    assert_eq!((s, &settings["dns_domain"]), (StatusCode::OK, &json!("")));

    let disabled_cfg = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!((disabled_cfg.dns.domain, disabled_cfg.dns.hosts, disabled_cfg.dns.rules.len()), (None, vec![], 3));

    let (s, dev_view) = admin.get(&format!("/devices/{gw}")).await;
    assert_eq!((s, &dev_view["dns_fqdn"]), (StatusCode::OK, &Value::Null));

    let (s, settings) = admin.patch("/settings", json!({ "dns_domain": "mesh.example.com" })).await;
    assert_eq!((s, &settings["dns_domain"]), (StatusCode::OK, &json!("mesh.example.com")));
    let custom_cfg = poll_config(&control, 4, &format!("{E2EE_POLL}&agent=0.4.0&subnets=1&dns=1")).await;
    assert_eq!((custom_cfg.dns.domain.as_deref(), custom_cfg.dns.hosts.len()), (Some("mesh.example.com"), 3));
}

#[tokio::test]
async fn long_poll_pushes_and_withdraws_dns_changes() {
    let state = make_state("");
    let admin_id = add_user(&state, "admin", "admin", Some("admin-tok"));
    let dev = add_device(&state, admin_id, "laptop", 2, "linux-x86_64");
    state.rebuild().unwrap();
    let (admin, control) = (Api::new(&api::router(state.clone()), Some("admin-tok")), control_router(state.clone()));

    let initial = poll_config(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&dns=1")).await;
    assert_eq!(
        (&initial.dns.rules, &initial.dns.hosts),
        (&vec![], &vec![DnsHost { name: "laptop".into(), address: ip(2) }])
    );

    let q1 = format!("{E2EE_POLL}&agent=0.4.0&dns=1&v={}&wait=30", initial.version);
    let wait_add = poll_config(&control, 2, &q1);
    tokio::pin!(wait_add);
    tokio::select! { biased; _ = &mut wait_add => panic!("long poll returned early"), () = tokio::task::yield_now() => {} }

    let (s, created) =
        admin.post("/dns/rules", Some(json!({ "domain": "lab.internal", "nameservers": ["1.1.1.1"] }))).await;
    assert_eq!(s, StatusCode::CREATED);
    let rule_id = created["id"].as_i64().unwrap();
    let after_add = tokio::time::timeout(Duration::from_secs(2), wait_add).await.unwrap();
    assert_eq!((after_add.dns.rules.len(), after_add.dns.rules[0].domain.as_str()), (1, "lab.internal"));

    let q2 = format!("{E2EE_POLL}&agent=0.4.0&dns=1&v={}&wait=30", after_add.version);
    let wait_del = poll_config(&control, 2, &q2);
    tokio::pin!(wait_del);
    tokio::select! { biased; _ = &mut wait_del => panic!("long poll returned early"), () = tokio::task::yield_now() => {} }
    assert_eq!(admin.del(&format!("/dns/rules/{rule_id}")).await.0, StatusCode::NO_CONTENT);
    let after_del = tokio::time::timeout(Duration::from_secs(2), wait_del).await.unwrap();
    assert_eq!(after_del.dns.rules, []);

    let q3 = format!("{E2EE_POLL}&agent=0.4.0&dns=1&v={}&wait=30", after_del.version);
    let wait_rename = poll_config(&control, 2, &q3);
    tokio::pin!(wait_rename);
    tokio::select! { biased; _ = &mut wait_rename => panic!("long poll returned early"), () = tokio::task::yield_now() => {} }
    assert_eq!(admin.patch(&format!("/devices/{dev}"), json!({ "dns_name": "workbox" })).await.0, StatusCode::OK);
    let after_rename = tokio::time::timeout(Duration::from_secs(2), wait_rename).await.unwrap();
    assert_eq!(after_rename.dns.hosts, vec![DnsHost { name: "workbox".into(), address: ip(2) }]);
}
