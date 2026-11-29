//! Integration tests for server update metadata and admin update endpoints.

#![allow(clippy::unwrap_used, reason = "test fixtures and API replies must satisfy the contract")]

use axum::Router;
use axum::body::{Body, to_bytes};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;
use warren_server::api;
use warren_server::config::{Config, TlsMode};
use warren_server::db::Db;
use warren_server::http::ClientIp;
use warren_server::state::AppState;
use warren_server::tls::CertStore;
use warren_server::update::{Release, self_update_blocker};
use warren_server::util::sha256_hex;
use warren_server::wg::Backend;

fn make_state(extra_toml: &str) -> Arc<AppState> {
    let toml = format!("domain = 'warren.test'\n[tls]\nmode = 'self-signed'\n{extra_toml}");
    let config = Config::from_toml(&toml).unwrap();
    let certs = Arc::new(CertStore::new(TlsMode::SelfSigned, PathBuf::new(), config.admin_host(), None, None).unwrap());
    Arc::new(AppState::new(config, Db::memory().unwrap(), &[2; 32], [3; 32], certs, Backend::None))
}

async fn api_call(router: &Router, token: Option<&str>, method: Method, path: &str) -> (StatusCode, Value) {
    api_json(router, token, method, path, None).await
}

async fn api_json(
    router: &Router,
    token: Option<&str>,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder =
        Request::builder().method(method).uri(format!("/api/v1{path}")).extension(ClientIp(Ipv4Addr::LOCALHOST.into()));
    if let Some(tok) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req_body = match body {
        Some(v) => {
            builder = builder.header(CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = router.clone().oneshot(builder.body(req_body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn server_info_reports_channel_aware_update_metadata() {
    let state = make_state("");
    let admin = state.db.create_user("admin", "unused", "admin").unwrap().id;
    state.db.create_api_token(admin, "test", &sha256_hex(b"admin-tok")).unwrap();
    state.rebuild().unwrap();
    let app = api::router(state.clone());

    let (status, info) = api_call(&app, Some("admin-tok"), Method::GET, "/server").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info["update"], Value::Null);
    assert_eq!(info["self_update"], json!(self_update_blocker().is_none()));

    // A build cached on the other channel does not trigger an update on `release`.
    *state.latest_main.write().unwrap() = Some(Release {
        version: "99.0.0-main.5.g1234567".into(),
        tag: "main-5-g1234567".into(),
        url: "https://github.com/slopworks-org/warren/releases/tag/main-5-g1234567".into(),
    });
    let (_, info) = api_call(&app, Some("admin-tok"), Method::GET, "/server").await;
    assert_eq!(info["update"], Value::Null);

    // A release that is not newer is ignored; a newer release is surfaced.
    *state.latest_release.write().unwrap() = Some(Release {
        version: "0.0.1".into(),
        tag: "v0.0.1".into(),
        url: "https://github.com/slopworks-org/warren/releases/tag/v0.0.1".into(),
    });
    let (_, info) = api_call(&app, Some("admin-tok"), Method::GET, "/server").await;
    assert_eq!(info["update"], Value::Null);

    let newer = Release {
        version: "99.0.0".into(),
        tag: "v99.0.0".into(),
        url: "https://github.com/slopworks-org/warren/releases/tag/v99.0.0".into(),
    };
    *state.latest_release.write().unwrap() = Some(newer.clone());
    let (_, info) = api_call(&app, Some("admin-tok"), Method::GET, "/server").await;
    assert_eq!(info["update"]["version"], json!(newer.version));
    assert_eq!(info["update"]["tag"], json!(newer.tag));
    assert_eq!(info["update"]["url"], json!(newer.url));

    // When configured for `main`, `GET /api/v1/server` checks `latest_main` instead.
    let main_state = make_state("[update]\nchannel = 'main'\n");
    let main_admin = main_state.db.create_user("admin", "unused", "admin").unwrap().id;
    main_state.db.create_api_token(main_admin, "test", &sha256_hex(b"main-tok")).unwrap();
    main_state.rebuild().unwrap();
    *main_state.latest_release.write().unwrap() = Some(newer);
    let main_app = api::router(main_state.clone());
    let (_, info) = api_call(&main_app, Some("main-tok"), Method::GET, "/server").await;
    assert_eq!(info["update"], Value::Null);

    *main_state.latest_main.write().unwrap() = Some(Release {
        version: "99.0.0-main.5.g1234567".into(),
        tag: "main-5-g1234567".into(),
        url: "https://github.com/slopworks-org/warren/releases/tag/main-5-g1234567".into(),
    });
    let (_, info) = api_call(&main_app, Some("main-tok"), Method::GET, "/server").await;
    assert_eq!(info["update"]["version"], json!("99.0.0-main.5.g1234567"));
    assert_eq!(info["update"]["tag"], json!("main-5-g1234567"));
}

#[tokio::test]
async fn server_update_endpoints_require_settings_permission_and_refuse_unready_install() {
    let state = make_state("");
    let user = state.db.create_user("alice", "unused", "user").unwrap().id;
    let admin = state.db.create_user("admin", "unused", "admin").unwrap().id;
    state.db.create_api_token(user, "test", &sha256_hex(b"user-tok")).unwrap();
    state.db.create_api_token(admin, "test", &sha256_hex(b"admin-tok")).unwrap();
    state.rebuild().unwrap();
    let app = api::router(state);

    for path in ["/server/update", "/server/update/check"] {
        let (status, _) = api_call(&app, None, Method::POST, path).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = api_call(&app, Some("user-tok"), Method::POST, path).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    let (status, body) = api_call(&app, Some("admin-tok"), Method::POST, "/server/update").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], json!("conflict"));
}

#[tokio::test]
async fn server_update_channel_endpoint_persists_validates_and_audits() {
    let state = make_state("[update]\nchannel = 'main'\n");
    let user = state.db.create_user("alice", "unused", "user").unwrap().id;
    let admin = state.db.create_user("admin", "unused", "admin").unwrap().id;
    state.db.create_api_token(user, "test", &sha256_hex(b"user-tok")).unwrap();
    state.db.create_api_token(admin, "test", &sha256_hex(b"admin-tok")).unwrap();
    state.rebuild().unwrap();
    *state.latest_release.write().unwrap() = Some(Release {
        version: "99.0.0".into(),
        tag: "v99.0.0".into(),
        url: "https://github.com/slopworks-org/warren/releases/tag/v99.0.0".into(),
    });
    *state.latest_main.write().unwrap() = Some(Release {
        version: "99.0.0-main.5.g1234567".into(),
        tag: "main-5-g1234567".into(),
        url: "https://github.com/slopworks-org/warren/releases/tag/main-5-g1234567".into(),
    });
    let app = api::router(state.clone());

    // Authz and validation.
    let (status, _) =
        api_json(&app, None, Method::PUT, "/server/update/channel", Some(json!({ "channel": "release" }))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) =
        api_json(&app, Some("user-tok"), Method::PUT, "/server/update/channel", Some(json!({ "channel": "release" })))
            .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) =
        api_json(&app, Some("admin-tok"), Method::PUT, "/server/update/channel", Some(json!({ "channel": "nightly" })))
            .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], json!("bad_request"));

    // Starts on `main` from config; switching to `release` overrides config and switches update metadata.
    let (_, info) = api_call(&app, Some("admin-tok"), Method::GET, "/server").await;
    assert_eq!(info["update_channel"], json!("main"));
    assert_eq!(info["update"]["version"], json!("99.0.0-main.5.g1234567"));

    let (status, reply) =
        api_json(&app, Some("admin-tok"), Method::PUT, "/server/update/channel", Some(json!({ "channel": "release" })))
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reply["update_channel"], json!("release"));
    assert_eq!(reply["update"]["version"], json!("99.0.0"));

    // Rebuilding from the database keeps the override even when server.toml says `main`.
    state.rebuild().unwrap();
    let (_, info) = api_call(&app, Some("admin-tok"), Method::GET, "/server").await;
    assert_eq!(info["update_channel"], json!("release"));
    assert_eq!(info["update"]["version"], json!("99.0.0"));

    // Saving the same channel is a no-op in the audit log; switching back audits the transition.
    let (status, _) =
        api_json(&app, Some("admin-tok"), Method::PUT, "/server/update/channel", Some(json!({ "channel": "release" })))
            .await;
    assert_eq!(status, StatusCode::OK);
    let (status, reply) =
        api_json(&app, Some("admin-tok"), Method::PUT, "/server/update/channel", Some(json!({ "channel": "main" })))
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reply["update_channel"], json!("main"));
    assert_eq!(reply["update"]["version"], json!("99.0.0-main.5.g1234567"));

    let entries = state.db.audit_page(None, None, 10).unwrap();
    let channel_audits: Vec<(&str, &str)> = entries
        .iter()
        .filter(|e| e.action == "server.update_channel")
        .map(|e| (e.target.as_str(), e.details.as_str()))
        .collect();
    assert_eq!(channel_audits, vec![("server", "release → main"), ("server", "main → release")]);
}
