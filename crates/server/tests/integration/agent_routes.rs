use super::common::*;
use axum::Router;
use axum::body::to_bytes;
use http::StatusCode;
use std::collections::HashMap;
use std::sync::Arc;
use warren_proto::{AgentConfig, Kv, codec};
use warren_server::acl::Subject;
use warren_server::agent_api::control_router;
use warren_server::update::Release;
use warren_server::wg::PeerStats;

const PAGED_CONFIG: &str =
    "/agent/v1/config?e2ee=1&session=0123456789abcdef0123456789abcdef&route_peers=1&route_pages=true";
const PAGE_LIMIT: usize = 64 * 1024;
const CONFIG_LIMIT: usize = 256 * 1024;

async fn upd(api: &Api, id: i64) -> StatusCode {
    api.post(&format!("/devices/{id}/update"), None).await.0
}

#[tokio::test]
async fn update_requests_are_per_device_and_require_current_local_consent() {
    let state = make_state("[wireguard]\nlan_peers = false\n");
    let owner = add_user(&state, "owner", "user", Some("owner-secret"));
    let _other = add_user(&state, "other", "user", Some("other-secret"));
    let (first, second) = (add_device(&state, owner, "router", 2, ""), add_device(&state, owner, "router", 3, ""));
    state.rebuild().unwrap();
    *state.latest_release.write().unwrap() =
        Some(Release { version: "9.0.0".into(), tag: "v9.0.0".into(), url: String::new() });
    let admin = warren_server::api::router(state.clone());
    let (owner_api, other_api, control) =
        (Api::new(&admin, Some("owner-secret")), Api::new(&admin, Some("other-secret")), control_router(state.clone()));
    let legacy = format!("{E2EE_POLL}&agent=0.4.0");
    let off = format!("{E2EE_POLL}&agent=0.4.0&remote_updates=0");
    let on = format!("{E2EE_POLL}&agent=0.4.0&remote_updates=1");
    for query in [&legacy, &off] {
        assert!(poll(&control, 2, query, StatusCode::OK).await.get("update").is_none());
        assert_eq!(upd(&owner_api, first).await, StatusCode::CONFLICT);
    }
    let cfg = poll(&control, 2, &on, StatusCode::OK).await;
    poll(&control, 3, &on, StatusCode::OK).await;
    assert_eq!(upd(&other_api, first).await, StatusCode::NOT_FOUND);
    let query = format!("{on}&v={}&wait=30", cfg.req("version").unwrap());
    let waiting = poll(&control, 2, &query, StatusCode::OK);
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("unchanged poll returned before the update request"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(upd(&owner_api, first).await, StatusCode::OK);
    let reply = tokio::time::timeout(std::time::Duration::from_secs(1), waiting).await.unwrap();
    assert_eq!(reply.get("update"), Some("9.0.0"));
    assert_eq!(upd(&owner_api, first).await, StatusCode::OK);
    let audit = state.db.audit_page(Some(owner), None, 50).unwrap();
    assert_eq!(audit.iter().filter(|e| e.action == "device.update.request").count(), 1);
    assert!(poll(&control, 3, &on, StatusCode::OK).await.get("update").is_none());
    assert!(state.db.device(second).unwrap().unwrap().update_target.is_none());

    assert!(poll(&control, 2, &off, StatusCode::OK).await.get("update").is_none());
    let device = state.db.device(first).unwrap().unwrap();
    assert_eq!((device.remote_updates, device.update_target), (Some(false), None));
    assert_eq!(upd(&owner_api, first).await, StatusCode::CONFLICT);
    poll(&control, 2, &on, StatusCode::OK).await;
    assert_eq!(upd(&owner_api, first).await, StatusCode::OK);
    let updated = poll(&control, 2, &format!("{E2EE_POLL}&agent=9.0.0&remote_updates=1"), StatusCode::OK).await;
    assert!(updated.get("update").is_none());
    assert!(state.db.device(first).unwrap().unwrap().update_target.is_none());

    let epoch = "0123456789abcdef0123456789abcdef";
    let query = |generation| format!("{on}&update_generation={epoch}%3A{generation}");
    poll(&control, 2, &query(1), StatusCode::OK).await;
    assert_eq!(upd(&owner_api, first).await, StatusCode::OK);
    let first_hint = poll(&control, 2, &query(1), StatusCode::OK).await;
    assert_eq!(first_hint.get("update"), Some("9.0.0"));
    assert_eq!(first_hint.get("update_generation"), Some(format!("{epoch}:1").as_str()));
    let reenabled = poll(&control, 2, &query(3), StatusCode::OK).await;
    assert!(reenabled.get("update").is_none());
    assert!(state.db.device(first).unwrap().unwrap().update_target.is_none());
    assert_eq!(upd(&owner_api, first).await, StatusCode::OK);
    let fresh = poll(&control, 2, &query(3), StatusCode::OK).await;
    assert_eq!(fresh.get("update"), Some("9.0.0"));
    assert_eq!(fresh.get("update_generation"), Some(format!("{epoch}:3").as_str()));
}

#[tokio::test]
async fn changing_the_channel_clears_queued_targets_and_uses_the_new_catalog() {
    let state = make_state("[wireguard]\nlan_peers = false\n");
    let owner = add_user(&state, "owner", "user", Some("secret"));
    let id = add_device(&state, owner, "router", 2, "");
    state.rebuild().unwrap();
    let main = "0.4.0-main.65.g0012345";
    *state.latest_main.write().unwrap() =
        Some(Release { version: main.into(), tag: "main-65-g0012345".into(), url: String::new() });
    *state.latest_release.write().unwrap() =
        Some(Release { version: "0.4.0".into(), tag: "v0.4.0".into(), url: String::new() });
    let (api, control) =
        (Api::new(&warren_server::api::router(state.clone()), Some("secret")), control_router(state.clone()));
    let path = format!("/devices/{id}/update");
    let report = |v, ch| format!("{E2EE_POLL}&agent={v}&remote_updates=1&update_channel={ch}");
    let on_main = report("0.4.0", "main");
    poll(&control, 2, &on_main, StatusCode::OK).await;
    let view =
        serde_json::to_value(state.device_view(&state.snapshot(), &state.db.device(id).unwrap().unwrap())).unwrap();
    assert_eq!(
        (&view["update_channel"], &view["agent_outdated"], &view["agent_latest_version"]),
        (&"main".into(), &true.into(), &main.into())
    );
    assert_eq!(api.post(&path, None).await.0, StatusCode::OK);
    assert_eq!(poll(&control, 2, &on_main, StatusCode::OK).await.get("update"), Some(main));
    let release = report(main, "release");
    assert!(poll(&control, 2, &release, StatusCode::OK).await.get("update").is_none());
    assert!(state.db.device(id).unwrap().unwrap().update_target.is_none());
    assert_eq!(api.post(&path, None).await.0, StatusCode::OK);
    assert_eq!(poll(&control, 2, &release, StatusCode::OK).await.get("update"), Some("0.4.0"));
    assert!(poll(&control, 2, &report("0.3.0", "main"), StatusCode::OK).await.get("update").is_none());
    assert!(state.db.device(id).unwrap().unwrap().update_target.is_none());
}

fn rows(reply: &Kv) -> Vec<(&str, &str, &str)> {
    assert!(matches!(reply.get("route_peers"), Some("1" | "2")));
    reply
        .get_all("route_peer")
        .map(|row| {
            let mut fields = row.splitn(3, ' ');
            let id = fields.next().unwrap();
            assert_eq!(codec::hex_decode(id).unwrap().len(), 16);
            (id, fields.next().unwrap(), fields.next().unwrap_or_default())
        })
        .collect()
}

fn continuation(page: &Kv) -> String {
    let revision = page.req("route_revision").unwrap();
    match page.req("route_next").unwrap() {
        "start" => format!("/agent/v1/routes?revision={revision}"),
        cursor => format!("/agent/v1/routes?revision={revision}&after={cursor}"),
    }
}

async fn enumerate(router: &Router, first: &Kv) -> Vec<(String, Kv)> {
    let mut page = first;
    let mut rest = Vec::new();
    while page.get("route_next") != Some("end") {
        assert!(rest.len() < 3);
        let path = continuation(page);
        let next = control_kv(router, 2, &path, StatusCode::OK, PAGE_LIMIT).await;
        assert_eq!(next.get("route_revision"), first.get("route_revision"));
        rest.push((path, next));
        page = &rest.last().unwrap().1;
    }
    rest
}

#[tokio::test]
async fn route_display_follows_symmetric_acl_and_live_device_state() {
    let state = make_state("[wireguard]\nlan_peers = false\n");
    let (owner, other, blocked) = (
        add_user(&state, "owner", "user", None),
        add_user(&state, "other", "user", None),
        add_user(&state, "blocked", "user", None),
    );
    let phone = add_device(&state, owner, "Phone", 2, "");
    let nas = add_device(&state, owner, "Home NAS", 3, "");
    let peer_a = add_device(&state, other, "Peer A", 4, "");
    let peer_b = add_device(&state, other, "Symmetric peer", 5, "");
    let disabled = add_device(&state, owner, "Disabled", 6, "");
    let blocked_peer = add_device(&state, blocked, "Blocked owner", 7, "");
    edit_dev(&state, disabled, None, Some(false));
    state.db.update_user(blocked, None, Some(true)).unwrap();
    let rule = state.db.create_acl_rule(Subject::Device(phone), Subject::Device(peer_a), "Peer A").unwrap();
    let sym_rule = state.db.create_acl_rule(Subject::Device(peer_b), Subject::Device(phone), "Symmetric peer").unwrap();
    state.db.create_acl_rule(Subject::Device(phone), Subject::Device(blocked_peer), "Blocked").unwrap();
    state.rebuild().unwrap();
    let router = control_router(state.clone());

    let base = poll(&router, 2, E2EE_POLL, StatusCode::OK).await;
    let display = poll(&router, 2, &format!("{E2EE_POLL}&route_peers=1"), StatusCode::OK).await;
    let peers = rows(&display);
    assert_eq!(
        peers.iter().map(|&(_, address, name)| (address, name)).collect::<Vec<_>>(),
        [("10.77.0.3", "Home NAS"), ("10.77.0.4", "Peer A"), ("10.77.0.5", "Symmetric peer")]
    );
    assert_eq!(base.get("route_peers"), None);
    let small = control_kv(&router, 2, PAGED_CONFIG, StatusCode::OK, PAGE_LIMIT).await;
    assert_eq!(small.get("route_next"), Some("end"));
    assert_eq!(rows(&small), peers);
    let mut actual = AgentConfig::from_kv(&display).unwrap();
    let expected = AgentConfig::from_kv(&base).unwrap();
    assert_ne!(actual.version, expected.version);
    actual.version = expected.version;
    assert_eq!(actual, expected);
    let acl = &state.snapshot().acl;
    assert!(
        acl.allows(ip(2), ip(4)) && acl.allows(ip(4), ip(2)) && acl.allows(ip(2), ip(5)) && acl.allows(ip(5), ip(2))
    );
    for h in [6, 7] {
        assert_eq!(
            poll(&router, h, &format!("{E2EE_POLL}&route_peers=1"), StatusCode::FORBIDDEN).await.get("route_peers"),
            None
        );
    }

    let version = display.req("version").unwrap();
    poll(&router, 2, &format!("{E2EE_POLL}&route_peers=1&v={version}"), StatusCode::NOT_MODIFIED).await;
    let query = format!("{E2EE_POLL}&route_peers=1&v={version}&wait=30");
    let pending = poll(&router, 2, &query, StatusCode::OK);
    tokio::pin!(pending);
    assert!(!tokio::select! { biased; _ = &mut pending => true, () = tokio::task::yield_now() => false });
    state.db.delete_acl_rule(rule).unwrap();
    state.db.delete_acl_rule(sym_rule).unwrap();
    edit_dev(&state, nas, Some("Renamed NAS"), None);
    state.rebuild().unwrap();
    let changed = tokio::time::timeout(std::time::Duration::from_secs(1), pending).await.unwrap();
    assert_eq!(rows(&changed), [(peers[0].0, "10.77.0.3", "Renamed NAS")]);

    state.db.delete_device(nas).unwrap();
    state.rebuild().unwrap();
    let query = format!("{E2EE_POLL}&route_peers=1&v={}", changed.req("version").unwrap());
    assert_eq!(rows(&poll(&router, 2, &query, StatusCode::OK).await), []);
    poll(&router, 2, &format!("{E2EE_POLL}&v={}", base.req("version").unwrap()), StatusCode::OK).await;
}

#[tokio::test]
async fn route_display_is_bounded_and_ordered() {
    let state = make_state("[wireguard]\nlan_peers = false\n");
    let owner = add_user(&state, "owner", "user", None);
    add_device(&state, owner, "Phone", 2, "");
    for host in (3..270).rev() {
        let name = if host == 3 { "🖥".repeat(70) } else { "x".into() };
        add_device(&state, owner, &name, host, "");
    }
    state.rebuild().unwrap();
    let router = control_router(state);
    let reply = poll(&router, 2, &format!("{E2EE_POLL}&route_peers=1"), StatusCode::OK).await;
    let peers = rows(&reply);
    assert_eq!(peers.len(), 256);
    for (host, (_, address, name)) in (3..).zip(peers) {
        assert_eq!(address, ip(host).to_string());
        assert_eq!(name.chars().count(), if host == 3 { 64 } else { 1 });
    }
    let first = control_kv(&router, 2, PAGED_CONFIG, StatusCode::OK, PAGE_LIMIT).await;
    assert_eq!(rows(&first).len(), 256);
    let rest = enumerate(&router, &first).await;
    assert_eq!(
        (rest.len(), rows(&rest[0].1).len(), rows(&rest[0].1).last().unwrap().1),
        (1, 11, ip(269).to_string().as_str())
    );
}

#[tokio::test]
async fn config_without_room_for_a_row_can_start_on_the_routes_endpoint() {
    let state = make_state("[wireguard]\nlan_peers = false\n");
    let owner = add_user(&state, "owner", "user", None);
    let phone = add_device(&state, owner, "Phone", 2, "");
    add_device(&state, owner, &"🖥".repeat(64), 3, "");
    state.rebuild().unwrap();
    let router = control_router(state.clone());
    let base = poll(&router, 2, E2EE_POLL, StatusCode::OK).await;
    let name = "x".repeat(CONFIG_LIMIT - base.encode().len() - 180);
    edit_dev(&state, phone, Some(&name), None);
    state.rebuild().unwrap();
    let first = control_kv(&router, 2, PAGED_CONFIG, StatusCode::OK, CONFIG_LIMIT).await;
    assert_eq!((first.get("route_next"), rows(&first)), (Some("start"), vec![]));
    let rest = enumerate(&router, &first).await;
    assert_eq!((rest.len(), rows(&rest[0].1)[0].1), (1, "10.77.0.3"));

    let name = "x".repeat(CONFIG_LIMIT - base.encode().len() - 10);
    edit_dev(&state, phone, Some(&name), None);
    state.rebuild().unwrap();
    let fallback = control_response(&router, 2, PAGED_CONFIG).await;
    assert_eq!(fallback.status(), StatusCode::OK);
    let header = fallback.headers()["warren-route-page"].to_str().unwrap().to_owned();
    let (version, page) = header.split_once(' ').unwrap();
    assert_eq!(page, format!("{} start", first.req("route_revision").unwrap()));
    let body = to_bytes(fallback.into_body(), CONFIG_LIMIT).await.unwrap();
    let config = Kv::parse(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!((config.req("name").unwrap(), config.get("version")), (name.as_str(), None));
    control_kv(&router, 2, &format!("{PAGED_CONFIG}&v={version}"), StatusCode::NOT_MODIFIED, CONFIG_LIMIT).await;
}

#[tokio::test]
async fn paged_route_directory_rechecks_acl_and_covers_the_entire_revision() {
    let state = make_state("[wireguard]\nlan_peers = false\n");
    let (owner, ports, denied) = (
        add_user(&state, "owner", "user", None),
        add_user(&state, "ports", "user", None),
        add_user(&state, "denied", "user", None),
    );
    let phone = add_device(&state, owner, "Phone", 2, "");
    let stranger = add_device(&state, denied, "Never visible", 270, "");
    let mut extra_rules = HashMap::new();
    for host in (3..270).rev() {
        let name = format!("peer-{host} {}", "🖥".repeat(64));
        if host % 2 == 0 {
            add_device(&state, owner, &name, host, "");
        } else {
            let id = add_device(&state, ports, &name, host, "");
            let rule = state.db.create_acl_rule(Subject::Device(phone), Subject::Device(id), "").unwrap();
            extra_rules.insert(host, (id, rule));
        }
    }
    state.rebuild().unwrap();
    let router = control_router(state.clone());
    let first = control_kv(&router, 2, PAGED_CONFIG, StatusCode::OK, CONFIG_LIMIT).await;
    assert_eq!(first.get("route_peers"), Some("2"));
    assert!(first.encode().len() >= PAGE_LIMIT - 320 && rows(&first).len() < 256);
    let first_path = continuation(&first);
    control_kv(&router, 270, &first_path, StatusCode::CONFLICT, PAGE_LIMIT).await;

    edit_dev(&state, stranger, Some("Renamed denied peer"), None);
    state.rebuild().unwrap();
    let unchanged = format!("{PAGED_CONFIG}&v={}", first.req("version").unwrap());
    control_kv(&router, 2, &unchanged, StatusCode::NOT_MODIFIED, PAGE_LIMIT).await;
    let rest = enumerate(&router, &first).await;
    let all: Vec<_> = std::iter::once(&first).chain(rest.iter().map(|(_, p)| p)).flat_map(rows).collect();
    assert_eq!(all.len(), 267);
    for (host, (_, address, name)) in (3..270).zip(all) {
        assert_eq!(address, ip(host).to_string());
        assert!(name.starts_with(&format!("peer-{host} ")) && name.chars().count() == 64);
    }
    assert!(state.snapshot().acl.allows(ip(2), ip(267)) && state.snapshot().acl.allows(ip(267), ip(2)));

    state.db.delete_acl_rule(extra_rules[&269].1).unwrap();
    state.rebuild().unwrap();
    let conflict = control_kv(&router, 2, &first_path, StatusCode::CONFLICT, PAGE_LIMIT).await;
    assert_eq!(conflict.get_all("route_peer").count(), 0);
    let changed = control_kv(&router, 2, &unchanged, StatusCode::OK, CONFIG_LIMIT).await;
    assert_ne!(changed.get("route_revision"), first.get("route_revision"));
    assert_eq!(rows(&changed), rows(&first));

    state.db.delete_device(extra_rules[&3].0).unwrap();
    state.rebuild().unwrap();
    let fresh = control_kv(&router, 2, PAGED_CONFIG, StatusCode::OK, CONFIG_LIMIT).await;
    let fresh_rest = enumerate(&router, &fresh).await;
    let hosts: Vec<_> = std::iter::once(&fresh)
        .chain(fresh_rest.iter().map(|(_, p)| p))
        .flat_map(rows)
        .map(|(_, a, _)| a.to_owned())
        .collect();
    assert_eq!(hosts, (4..269).map(|h| ip(h).to_string()).collect::<Vec<_>>());

    let empty = control_kv(&router, 270, PAGED_CONFIG, StatusCode::OK, PAGE_LIMIT).await;
    assert_eq!((empty.get("route_next"), rows(&empty)), (Some("end"), vec![]));
    edit_dev(&state, phone, None, Some(false));
    state.rebuild().unwrap();
    control_kv(&router, 2, &first_path, StatusCode::FORBIDDEN, PAGE_LIMIT).await;

    if let Some(path) = std::env::var_os("WARREN_ROUTE_TEST_TRANSCRIPT") {
        let mut transcript = String::new();
        let mut record = |path: &str, status: u16, body: &Kv| {
            use std::fmt::Write as _;
            write!(transcript, "{status}\n{path}\n{}\0", body.encode()).unwrap();
        };
        record(PAGED_CONFIG, 200, &first);
        for (p, page) in &rest {
            record(p, 200, page);
        }
        record(&first_path, 409, &conflict);
        record(PAGED_CONFIG, 200, &fresh);
        for (p, page) in &fresh_rest {
            record(p, 200, page);
        }
        record(PAGED_CONFIG, 200, &empty);
        std::fs::write(path, transcript).unwrap();
    }
}

#[tokio::test]
async fn all_peers_require_e2ee_and_hub_collision_is_excluded() {
    let mut state = make_state("[wireguard]\nlan_peers = false\n");
    let user = add_user(&state, "owner", "user", None);
    let (a, b) = (add_device(&state, user, "agent", 2, ""), add_device(&state, user, "agent", 3, ""));
    let future_hub = key_for(17);
    state.db.create_device(user, "old hub collision", &future_hub, ip(5)).unwrap();
    state.rebuild().unwrap();
    poll(&control_router(Arc::clone(&state)), 5, E2EE_POLL, StatusCode::OK).await;
    Arc::get_mut(&mut state).unwrap().server_public_key = future_hub;
    state.rebuild().unwrap();
    let control = control_router(Arc::clone(&state));
    poll(&control, 5, E2EE_POLL, StatusCode::FORBIDDEN).await;
    assert!(state.snapshot().peers.iter().all(|peer| peer.ip != ip(5)));
    for q in ["e2ee=1", "e2ee=1&session=", "e2ee=1&session=1234", "e2ee=1&session=0123456789abcdef0123456789abcdeg"] {
        poll(&control, 2, q, StatusCode::BAD_REQUEST).await;
    }
    for q in ["", "agent=old", "e2ee=0&session=0123456789abcdef0123456789abcdef"] {
        poll(&control, 2, q, StatusCode::UPGRADE_REQUIRED).await;
    }
    let config = poll_config(&control, 2, E2EE_POLL).await;
    assert_eq!(config.peers[0].allowed_ips, ["10.77.0.0/16"]);
    let mine = config.relay.unwrap();
    assert_eq!((mine.peers.len(), &mine.peers[0].allowed_ips), (1, &vec!["10.77.0.3/32".to_string()]));
    let other = poll_config(&control, 3, E2EE_POLL).await.relay.unwrap();
    assert_eq!(
        (&other.peers[0].allowed_ips, other.peers[0].endpoint.as_str()),
        (&vec!["10.77.0.2/32".to_string()], "")
    );
    assert_ne!(mine.secret, other.secret);
    assert!(state.snapshot().acl.e2ee.contains(&(ip(2), ip(3))));
    let d = state.db.device(a).unwrap().unwrap();
    assert_eq!(state.device_view(&state.snapshot(), &d).e2ee_peer_count, 1);
    set_groups(&state, b, user, &[]);
    state.rebuild().unwrap();
    assert_eq!(poll_config(&control, 2, E2EE_POLL).await.relay.unwrap().peers, []);
    assert!(!state.snapshot().acl.e2ee.contains(&(ip(2), ip(3))));
    assert_eq!(state.device_view(&state.snapshot(), &d).e2ee_peer_count, 0);
}

#[tokio::test]
async fn only_a_fresh_poll_reissues_an_evicted_credential_after_reenable() {
    let state = make_state("[wireguard]\nlan_peers = false\n");
    let user = add_user(&state, "owner", "user", None);
    let id = add_device(&state, user, "agent", 2, "");
    state.rebuild().unwrap();
    let control = control_router(Arc::clone(&state));
    let original = poll(&control, 2, E2EE_POLL, StatusCode::OK).await;
    let query = format!("{E2EE_POLL}&wait=50&v={}", original.req("version").unwrap());
    let waiting = poll(&control, 2, &query, StatusCode::CONFLICT);
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("unchanged poll returned before disable"),
        () = tokio::task::yield_now() => {}
    }
    for enabled in [false, true] {
        edit_dev(&state, id, None, Some(enabled));
        state.rebuild().unwrap();
    }
    let conflict = tokio::time::timeout(std::time::Duration::from_secs(1), waiting).await.unwrap();
    assert_eq!(conflict.get("error"), Some("relay session superseded"));
    let fresh = poll(&control, 2, E2EE_POLL, StatusCode::OK).await;
    assert_ne!(fresh.req("relay_secret").unwrap(), original.req("relay_secret").unwrap());
    assert_ne!(fresh.req("version").unwrap(), original.req("version").unwrap());
    poll(&control, 2, &format!("{E2EE_POLL}&v={}", fresh.req("version").unwrap()), StatusCode::NOT_MODIFIED).await;
}

#[tokio::test]
async fn lan_report_accepts_direct_port_without_mesh_or_legacy_port() {
    let state = make_state("[wireguard]\nlan_peers = true\n");
    let user = add_user(&state, "owner", "user", None);
    let (a, b) = (add_device(&state, user, "a", 2, ""), add_device(&state, user, "b", 3, ""));
    state.rebuild().unwrap();
    state.record_peer_stats(HashMap::from([
        (a, PeerStats { endpoint: Some("203.0.113.5:51820".parse().unwrap()), ..PeerStats::default() }),
        (b, PeerStats { endpoint: Some("203.0.113.5:51821".parse().unwrap()), ..PeerStats::default() }),
    ]));
    let control = control_router(Arc::clone(&state));
    poll(&control, 2, &format!("{E2EE_POLL}&agent=0.4.0&lan=192.168.1.10/24&direct_port=41001"), StatusCode::OK).await;
    let relay_b = poll_config(
        &control,
        3,
        &format!("{E2EE_POLL}&agent=0.4.0&mesh=2&port=41002&direct_port=41002&lan=192.168.1.11/24"),
    )
    .await
    .relay
    .unwrap();
    assert_eq!((relay_b.peers.len(), relay_b.peers[0].endpoint.as_str()), (1, "192.168.1.10:41001"));
    let relay_a = poll_config(&control, 2, E2EE_POLL).await.relay.unwrap();
    assert_eq!((relay_a.peers.len(), relay_a.peers[0].endpoint.as_str()), (1, "192.168.1.11:41002"));
}

#[tokio::test]
async fn lan_paired_peer_wakes_immediately_from_23s_long_poll() {
    let state = make_state("[wireguard]\nlan_peers = true\n");
    let user = add_user(&state, "owner", "user", None);
    let (a, b) = (add_device(&state, user, "a", 2, ""), add_device(&state, user, "b", 3, ""));
    state.rebuild().unwrap();
    state.record_peer_stats(HashMap::from([
        (a, PeerStats { endpoint: Some("203.0.113.5:51820".parse().unwrap()), ..PeerStats::default() }),
        (b, PeerStats { endpoint: Some("203.0.113.5:51821".parse().unwrap()), ..PeerStats::default() }),
    ]));
    let control = control_router(Arc::clone(&state));
    let query_a = format!("{E2EE_POLL}&agent=0.4.0&lan=192.168.1.10/24&direct_port=41001");
    poll(&control, 2, &query_a, StatusCode::OK).await;
    poll(&control, 3, &format!("{E2EE_POLL}&agent=0.4.0&lan=192.168.1.11/24&direct_port=41002"), StatusCode::OK).await;
    let initial = poll(&control, 2, &query_a, StatusCode::OK).await;
    let initial_cfg = AgentConfig::from_kv(&initial).unwrap();
    let initial_relay = initial_cfg.relay.unwrap();
    assert_eq!((initial_relay.peers.len(), initial_relay.peers[0].endpoint.as_str()), (1, "192.168.1.11:41002"));

    let wait_endpoint = format!("{query_a}&v={}&wait=23", initial.req("version").unwrap());
    let waiting = poll(&control, 2, &wait_endpoint, StatusCode::OK);
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("unchanged 23s long-poll returned before peer endpoint changed"),
        () = tokio::task::yield_now() => {}
    }
    poll(&control, 3, &format!("{E2EE_POLL}&agent=0.4.0&lan=192.168.1.11/24&direct_port=41003"), StatusCode::OK).await;
    let updated = tokio::time::timeout(std::time::Duration::from_secs(1), waiting).await.unwrap();
    let updated_cfg = AgentConfig::from_kv(&updated).unwrap();
    let updated_relay = updated_cfg.relay.unwrap();
    assert_eq!((updated_relay.peers.len(), updated_relay.peers[0].endpoint.as_str()), (1, "192.168.1.11:41003"));

    let wait_revoke = format!("{query_a}&v={}&wait=23", updated.req("version").unwrap());
    let waiting = poll(&control, 2, &wait_revoke, StatusCode::FORBIDDEN);
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("unchanged 23s long-poll returned before device was disabled"),
        () = tokio::task::yield_now() => {}
    }
    edit_dev(&state, a, None, Some(false));
    state.rebuild().unwrap();
    let revoked = tokio::time::timeout(std::time::Duration::from_secs(1), waiting).await.unwrap();
    assert_eq!(revoked.get("error"), Some("device disabled or revoked"));
}
