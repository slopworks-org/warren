use super::common::*;
use http::StatusCode;
use serde_json::{Value, json};
use warren_server::api;
use warren_server::update::{Release, self_update_blocker};

fn release(version: &str, tag: &str) -> Release {
    Release {
        version: version.into(),
        tag: tag.into(),
        url: format!("https://github.com/slopworks-org/warren/releases/tag/{tag}"),
    }
}

#[tokio::test]
async fn server_info_reports_channel_aware_update_metadata() {
    let state = make_state("");
    add_user(&state, "admin", "admin", Some("admin-tok"));
    state.rebuild().unwrap();
    let admin = Api::new(&api::router(state.clone()), Some("admin-tok"));

    let (status, info) = admin.get("/server").await;
    assert_eq!(
        (status, &info["update"], &info["self_update"]),
        (StatusCode::OK, &Value::Null, &json!(self_update_blocker().is_none()))
    );

    *state.latest_main.write().unwrap() = Some(release("99.0.0-main.5.g1234567", "main-5-g1234567"));
    assert_eq!(admin.get("/server").await.1["update"], Value::Null);

    *state.latest_release.write().unwrap() = Some(release("0.0.1", "v0.0.1"));
    assert_eq!(admin.get("/server").await.1["update"], Value::Null);

    let newer = release("99.0.0", "v99.0.0");
    *state.latest_release.write().unwrap() = Some(newer.clone());
    let (_, info) = admin.get("/server").await;
    assert_eq!(
        (&info["update"]["version"], &info["update"]["tag"], &info["update"]["url"]),
        (&json!(newer.version), &json!(newer.tag), &json!(newer.url))
    );

    let main_state = make_state("[update]\nchannel = 'main'\n");
    add_user(&main_state, "admin", "admin", Some("main-tok"));
    main_state.rebuild().unwrap();
    *main_state.latest_release.write().unwrap() = Some(newer);
    let main_api = Api::new(&api::router(main_state.clone()), Some("main-tok"));
    assert_eq!(main_api.get("/server").await.1["update"], Value::Null);

    *main_state.latest_main.write().unwrap() = Some(release("99.0.0-main.5.g1234567", "main-5-g1234567"));
    let (_, info) = main_api.get("/server").await;
    assert_eq!(
        (&info["update"]["version"], &info["update"]["tag"]),
        (&json!("99.0.0-main.5.g1234567"), &json!("main-5-g1234567"))
    );
}

#[tokio::test]
async fn server_update_endpoints_require_settings_permission_and_refuse_unready_install() {
    let state = make_state("");
    add_user(&state, "alice", "user", Some("user-tok"));
    add_user(&state, "admin", "admin", Some("admin-tok"));
    state.rebuild().unwrap();
    let app = api::router(state);
    let (anon, user, admin) =
        (Api::new(&app, None), Api::new(&app, Some("user-tok")), Api::new(&app, Some("admin-tok")));

    for path in ["/server/update", "/server/update/check"] {
        assert_eq!(anon.post(path, None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(user.post(path, None).await.0, StatusCode::FORBIDDEN);
    }
    let (status, body) = admin.post("/server/update", None).await;
    assert_eq!((status, &body["error"]), (StatusCode::CONFLICT, &json!("conflict")));
}

#[tokio::test]
async fn server_update_channel_endpoint_persists_validates_and_audits() {
    let state = make_state("[update]\nchannel = 'main'\n");
    add_user(&state, "alice", "user", Some("user-tok"));
    add_user(&state, "admin", "admin", Some("admin-tok"));
    state.rebuild().unwrap();
    *state.latest_release.write().unwrap() = Some(release("99.0.0", "v99.0.0"));
    *state.latest_main.write().unwrap() = Some(release("99.0.0-main.5.g1234567", "main-5-g1234567"));
    let app = api::router(state.clone());
    let (anon, user, admin) =
        (Api::new(&app, None), Api::new(&app, Some("user-tok")), Api::new(&app, Some("admin-tok")));

    assert_eq!(anon.put("/server/update/channel", json!({ "channel": "release" })).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(user.put("/server/update/channel", json!({ "channel": "release" })).await.0, StatusCode::FORBIDDEN);
    let (s, body) = admin.put("/server/update/channel", json!({ "channel": "nightly" })).await;
    assert_eq!((s, &body["error"]), (StatusCode::BAD_REQUEST, &json!("bad_request")));

    let (_, info) = admin.get("/server").await;
    assert_eq!(
        (&info["update_channel"], &info["update"]["version"]),
        (&json!("main"), &json!("99.0.0-main.5.g1234567"))
    );

    let (s, reply) = admin.put("/server/update/channel", json!({ "channel": "release" })).await;
    assert_eq!(
        (s, &reply["update_channel"], &reply["update"]["version"]),
        (StatusCode::OK, &json!("release"), &json!("99.0.0"))
    );

    state.rebuild().unwrap();
    let (_, info) = admin.get("/server").await;
    assert_eq!((&info["update_channel"], &info["update"]["version"]), (&json!("release"), &json!("99.0.0")));

    assert_eq!(admin.put("/server/update/channel", json!({ "channel": "release" })).await.0, StatusCode::OK);
    let (s, reply) = admin.put("/server/update/channel", json!({ "channel": "main" })).await;
    assert_eq!(
        (s, &reply["update_channel"], &reply["update"]["version"]),
        (StatusCode::OK, &json!("main"), &json!("99.0.0-main.5.g1234567"))
    );

    let entries = state.db.audit_page(None, None, 10).unwrap();
    let audits: Vec<_> = entries
        .iter()
        .filter(|e| e.action == "server.update_channel")
        .map(|e| (e.target.as_str(), e.details.as_str()))
        .collect();
    assert_eq!(audits, vec![("server", "release → main"), ("server", "main → release")]);
}
