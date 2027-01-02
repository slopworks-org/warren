use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;
use warren_proto::{AgentConfig, CONFIG_PATH, Kv, codec};
use warren_server::config::{Config, TlsMode};
use warren_server::db::{Db, UpdateConsent};
use warren_server::http::ClientIp;
use warren_server::state::AppState;
use warren_server::tls::CertStore;
use warren_server::util::sha256_hex;
use warren_server::wg::Backend;

pub const E2EE_POLL: &str = "session=0123456789abcdef0123456789abcdef";

pub fn make_state(extra_toml: &str) -> Arc<AppState> {
    let toml = format!("domain = 'warren.test'\n{extra_toml}\n[tls]\nmode = 'self-signed'\n");
    let config = Config::from_toml(&toml).unwrap();
    let certs = Arc::new(CertStore::new(TlsMode::SelfSigned, PathBuf::new(), config.admin_host(), None, None).unwrap());
    Arc::new(AppState::new(config, Db::memory().unwrap(), &[2; 32], [3; 32], certs, Backend::None))
}

pub fn file_state(name: &str) -> (Arc<AppState>, PathBuf) {
    let path = std::env::temp_dir().join(format!("warren-{name}-{}.sqlite", std::process::id()));
    let mut state = make_state("");
    Arc::get_mut(&mut state).unwrap().db = Db::open(&path).unwrap();
    (state, path)
}

pub fn key_for(seed: u8) -> String {
    codec::encode_key(&x25519_dalek::x25519([seed; 32], x25519_dalek::X25519_BASEPOINT_BYTES))
}

pub fn ip(host: u16) -> Ipv4Addr {
    let [hi, lo] = host.to_be_bytes();
    Ipv4Addr::new(10, 77, hi, lo)
}

pub fn add_user(state: &AppState, name: &str, role: &str, token: Option<&str>) -> i64 {
    let id = state.db.create_user(name, "unused", role).unwrap().id;
    if let Some(tok) = token {
        state.db.create_api_token(id, "test", &sha256_hex(tok.as_bytes())).unwrap();
    }
    id
}

pub fn add_device(state: &AppState, owner: i64, name: &str, host: u16, os: &str) -> i64 {
    let mut secret = [1u8; 32];
    secret[1..3].copy_from_slice(&host.to_be_bytes());
    let encoded = codec::encode_key(&x25519_dalek::x25519(secret, x25519_dalek::X25519_BASEPOINT_BYTES));
    let id = state.db.create_device(owner, name, &encoded, ip(host)).unwrap();
    if !os.is_empty() {
        state.db.device_report(id, name, os, "0.4.0", UpdateConsent::Unreported, None, false, false).unwrap();
    }
    id
}

pub fn edit_dev(state: &AppState, id: i64, name: Option<&str>, enabled: Option<bool>) {
    state.db.edit_device(id, name, None, enabled, None, None, None).unwrap();
}

pub fn set_groups(state: &AppState, id: i64, user: i64, groups: &[i64]) {
    state.db.edit_device(id, None, None, None, None, Some((user, groups)), None).unwrap();
}

#[derive(Clone)]
pub struct Api {
    router: Router,
    token: Option<&'static str>,
}

impl Api {
    pub fn new(router: &Router, token: Option<&'static str>) -> Self {
        Self { router: router.clone(), token }
    }
    pub async fn req(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .extension(ClientIp(Ipv4Addr::LOCALHOST.into()));
        if let Some(tok) = self.token {
            builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
        }
        let body = match body {
            Some(v) => {
                builder = builder.header(CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let resp = self.router.clone().oneshot(builder.body(body).unwrap()).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
        let val = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        (status, val)
    }
    pub async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.req(Method::GET, path, None).await
    }
    pub async fn post(&self, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.req(Method::POST, path, body).await
    }
    pub async fn patch(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.req(Method::PATCH, path, Some(body)).await
    }
    pub async fn put(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.req(Method::PUT, path, Some(body)).await
    }
    pub async fn del(&self, path: &str) -> (StatusCode, Value) {
        self.req(Method::DELETE, path, None).await
    }
}

pub async fn control_response(router: &Router, host: u16, path: &str) -> Response<Body> {
    let req =
        Request::get(path).extension(ConnectInfo(SocketAddr::from((ip(host), 50505)))).body(Body::empty()).unwrap();
    router.clone().oneshot(req).await.unwrap()
}

pub async fn control_kv(router: &Router, host: u16, path: &str, expected: StatusCode, limit: usize) -> Kv {
    let reply = control_response(router, host, path).await;
    assert_eq!(reply.status(), expected);
    let bytes = to_bytes(reply.into_body(), limit).await.unwrap();
    Kv::parse(std::str::from_utf8(&bytes).unwrap()).unwrap()
}

pub async fn poll(router: &Router, host: u16, query: &str, expected: StatusCode) -> Kv {
    control_kv(router, host, &format!("{CONFIG_PATH}?{query}"), expected, 256 * 1024).await
}

pub async fn poll_raw(router: &Router, host: u16, query: &str) -> String {
    let reply = control_response(router, host, &format!("{CONFIG_PATH}?{query}")).await;
    assert_eq!(reply.status(), StatusCode::OK);
    String::from_utf8(to_bytes(reply.into_body(), 256 * 1024).await.unwrap().to_vec()).unwrap()
}

pub async fn poll_config(router: &Router, host: u16, query: &str) -> AgentConfig {
    AgentConfig::from_kv(&poll(router, host, query, StatusCode::OK).await).unwrap()
}
