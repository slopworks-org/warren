//! Endpoints the agent talks to: registration (plain HTTP, MAC-authenticated)
//! and the config long-poll (inside the tunnel).

mod routes;

use crate::db::{DbError, Device, ReceiptSigner, is_gateway_eligible_os};
use crate::lan::LanReport;
use crate::state::{AppState, ClientCaps, Snapshot};
use crate::util::{fnv64, now, sha256_hex};
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Query, State};
use axum::routing::get;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use warren_proto::{Kv, LONG_POLL_SECS, codec, register};

// Keep the opt-in response within the Android client's read limit.
pub(crate) const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_ROUTE_PEERS: usize = 256;

fn text(status: StatusCode, body: String) -> Response<Body> {
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = status;
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r
}

fn error(status: StatusCode, msg: &str) -> Response<Body> {
    let mut kv = Kv::new();
    kv.push("error", msg);
    text(status, kv.encode())
}

/// Device names: printable, at most 64 characters.
#[must_use]
pub fn clean_name(name: &str) -> Option<String> {
    let n: String = name.trim().chars().filter(|c| !c.is_control()).take(64).collect();
    (!n.is_empty()).then_some(n)
}

/// Handles one-time and resumable registration on their respective paths.
pub async fn register(state: Arc<AppState>, ip: IpAddr, req: Request<Incoming>, resumable: bool) -> Response<Body> {
    if !state.limits.register_ip.check(&crate::auth::rate_key(ip)) {
        return error(StatusCode::TOO_MANY_REQUESTS, "too many attempts; wait a minute");
    }
    let Ok(body) = Limited::new(req.into_body(), 8192).collect().await else {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "request too large");
    };
    let Some(kv) = std::str::from_utf8(&body.to_bytes()).ok().and_then(|t| Kv::parse(t).ok()) else {
        return error(StatusCode::BAD_REQUEST, "malformed request");
    };
    if resumable && !kv.get_all("resume").eq(["1"]) {
        return error(StatusCode::BAD_REQUEST, "invalid registration mode");
    }
    register_request(&state, ip, &kv, resumable)
}

fn denied() -> Response<Body> {
    error(StatusCode::FORBIDDEN, "invalid, used or expired token")
}

fn receipt_response(
    state: &AppState,
    token_id: &str,
    request_hash: &str,
    pubkey: &str,
) -> Result<Option<Response<Body>>, DbError> {
    let Some((id, receipt)) = state.db.registration_receipt(token_id, request_hash)? else { return Ok(None) };
    if state.device_key(pubkey).is_none() {
        return Ok(Some(error(StatusCode::BAD_REQUEST, "invalid device public key")));
    }
    // A previous attempt may have committed before it could update the hub.
    if state.snapshot().devices.get(&id).is_none_or(|d| d.public_key != pubkey) {
        state.rebuild()?;
    }
    let mut response = text(StatusCode::OK, receipt);
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(Some(response))
}

fn register_request(state: &AppState, ip: IpAddr, kv: &Kv, resumable: bool) -> Response<Body> {
    let Some(token_id) = kv.get("token_id") else { return denied() };
    let Some(pubkey) = kv.get("pubkey").filter(|k| kv.get_all("pubkey").eq([*k])) else {
        return error(StatusCode::BAD_REQUEST, "invalid device public key");
    };
    let request_hash = resumable.then(|| sha256_hex(kv.encode().as_bytes()));
    let recover = || {
        let hash = request_hash.as_ref()?;
        receipt_response(state, token_id, hash, pubkey).unwrap_or_else(|e| {
            tracing::error!(error = %e, "recovering registration receipt");
            Some(error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
        })
    };
    let token = match state.db.reg_token(token_id) {
        Ok(Some(t)) if t.used_at.is_none() && t.expires_at > now() => t,
        Ok(_) => return recover().unwrap_or_else(denied),
        Err(e) => {
            tracing::error!(error = %e, "looking up registration token");
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let verify = if resumable { register::verify_resumable_request } else { register::verify_request };
    if !verify(&token.secret, kv) {
        tracing::warn!(%ip, token = token_id, "registration with a bad MAC");
        return denied();
    }
    if state.device_key(pubkey).is_none() {
        return error(StatusCode::BAD_REQUEST, "invalid device public key");
    }
    let Some(nonce) = kv.get("nonce") else { return error(StatusCode::BAD_REQUEST, "missing nonce") };
    let name =
        clean_name(&token.name).or_else(|| kv.get("name").and_then(clean_name)).unwrap_or_else(|| "device".to_string());

    let sign = |device: &crate::db::Device| {
        let mut receipt = state.enrollment_config(device).to_kv();
        if resumable {
            receipt.push("resume", "1");
        }
        receipt.push("e2ee", "1");
        register::sign_reply(&token.secret, nonce, &mut receipt);
        receipt.encode()
    };
    let created = state.allocate(|addr| {
        let receipt = request_hash.as_deref().map(|request_hash| ReceiptSigner { request_hash, sign: &sign });
        state.db.register_device(token_id, &name, pubkey, addr, receipt)
    });
    let id = match created {
        Ok(Some(id)) => id,
        Ok(None) => return recover().unwrap_or_else(denied),
        Err(crate::state::AllocError::Db(DbError::Conflict)) => {
            return error(StatusCode::CONFLICT, "this key is already registered");
        }
        Err(e) => {
            if let Some(reply) = recover() {
                return reply;
            }
            tracing::error!(error = %e, "registering device");
            return error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string());
        }
    };
    let field = |k| kv.get(k).unwrap_or_default();
    let os = clip(field("os"), 64);
    if let Err(e) = state.db.device_report(
        id,
        &clip(field("hostname"), 64),
        &os,
        &clip(field("version"), MAX_VERSION_LEN),
        None,
        None,
        false,
        false,
    ) {
        tracing::warn!(error = %e, "recording agent details");
    }
    if let Err(e) = state.rebuild() {
        tracing::error!(error = %e, "reloading state");
    }
    let Ok(Some(device)) = state.db.device(id) else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let snap = state.snapshot();
    let owner = snap.users.get(&device.user_id);
    state.audit(owner, &ip.to_string(), "device.register", &format!("device:{id} {name}"), &os);

    if resumable {
        return recover().unwrap_or_else(denied);
    }
    text(StatusCode::OK, sign(&device))
}

// Includes room for four u64 numbers and a full commit hash in a main version.
const MAX_VERSION_LEN: usize = 160;

fn clip(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct PollQuery {
    v: u64,
    wait: u64,
    agent: String,
    remote_updates: Option<u8>,
    update_channel: Option<String>,
    update_generation: Option<String>,
    os: String,
    hostname: String,
    lan: String,
    e2ee: u8,
    session: String,
    direct_port: u16,
    wan: Option<u8>,
    route_peers: u8,
    route_pages: bool,
    gateway: Option<u8>,
    subnets: Option<u8>,
    dns: Option<u8>,
    exit_nodes: Option<u8>,
    exit_node: Option<u8>,
}

impl PollQuery {
    fn channel(&self) -> Option<warren_proto::UpdateChannel> {
        self.update_channel.as_deref().and_then(warren_proto::UpdateChannel::parse)
    }

    fn update_consent(&self) -> Option<(bool, Option<&str>)> {
        let enabled = self.remote_updates? == 1;
        match self.update_generation.as_deref() {
            Some(generation) if enabled && valid_update_generation(generation) => Some((true, Some(generation))),
            Some(_) => Some((false, None)),
            None => Some((enabled, None)),
        }
    }
}

fn valid_update_generation(generation: &str) -> bool {
    generation.split_once(':').is_some_and(|(epoch, counter)| {
        epoch.len() == 32
            && epoch.bytes().all(|b| b.is_ascii_hexdigit())
            && counter.len() <= 20
            && counter.bytes().all(|b| b.is_ascii_digit())
            && counter.parse::<u64>().is_ok()
    })
}

// Read outgoing pairs from the compiled symmetric ACL, ordered by overlay address.
fn route_display(snap: &Snapshot, source: Ipv4Addr, budget: usize) -> String {
    const MARKER: &str = "route_peers=1\n";
    if budget < MARKER.len() {
        return String::new();
    }
    let mut display = MARKER.to_string();
    let range = (source, Ipv4Addr::UNSPECIFIED)..=(source, Ipv4Addr::BROADCAST);
    let peers = snap.acl.e2ee.range(range).filter_map(|(_, ip)| snap.active_device_at(*ip));
    for device in peers.take(MAX_ROUTE_PEERS) {
        let row = routes::row(device);
        if display.len() + row.len() > budget {
            break;
        }
        display.push_str(&row);
    }
    display
}

fn config_body(
    state: &AppState,
    snap: &Snapshot,
    device: &Device,
    q: &PollQuery,
    secret: [u8; 32],
    relay_bindings: &HashMap<Ipv4Addr, SocketAddr>,
) -> (u64, String, Option<HeaderValue>) {
    let caps = ClientCaps {
        subnets: q.subnets == Some(1),
        dns: q.dns == Some(1),
        exit_nodes: q.exit_nodes == Some(1),
        wan: q.wan == Some(1),
    };
    let mut cfg = state.encrypted_config(snap, device, secret, caps, relay_bindings);
    if let Some((true, generation)) = q.update_consent() {
        match state.db.agent_update_target(device.id, generation) {
            Ok(Some(target))
                if warren_proto::is_update_available(q.channel().unwrap_or_default(), &target, &q.agent) =>
            {
                cfg.update = target;
                cfg.update_generation = generation.map(str::to_string);
                cfg.version = 0;
                crate::state::trim_dns_hosts_to_budget(&mut cfg, MAX_CONFIG_BYTES);
                cfg.version = fnv64(cfg.to_kv().encode().as_bytes()) >> 1;
            }
            Err(e) => tracing::warn!(error = %e, "reading agent update request"),
            _ => {}
        }
    }
    let mut body = cfg.to_kv().encode();
    if q.route_pages || q.route_peers == 1 {
        // Reserve room for the new version (a positive 63-bit integer).
        let budget = MAX_CONFIG_BYTES.saturating_sub(body.len() + 19 - cfg.version.to_string().len());
        let page = q.route_pages.then(|| routes::first_page(state, snap, device, budget));
        let display = page.as_ref().map_or_else(|| route_display(snap, device.address, budget), routes::Page::encode);
        if !display.is_empty() {
            body.push_str(&display);
            cfg.version = fnv64(body.as_bytes()) >> 1;
            if display.len() > budget
                && let Some(header) = page.and_then(|p| p.config_header(cfg.version))
            {
                // If there is no room for even the metadata, move it and the
                // version to a header. No directory rows fit in this case.
                return (cfg.version, cfg.to_kv().encode_without("version"), Some(header));
            }
            body = cfg.to_kv().encode();
            body.push_str(&display);
        }
    }
    (cfg.version, body, None)
}

/// Handles `GET /agent/v1/config`: answers at once if the agent's version is
/// stale, otherwise waits up to `wait` seconds for a change.
async fn config(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(q): Query<PollQuery>,
) -> Response<Body> {
    // The source address identifies the device: WireGuard only accepts
    // packets from a peer's own tunnel address.
    let IpAddr::V4(ip) = peer.ip() else { return error(StatusCode::FORBIDDEN, "unknown device") };
    let snap = state.snapshot();
    let Some(device) = snap.active_device_at(ip) else {
        return error(StatusCode::FORBIDDEN, "unknown device");
    };
    let (id, key, stored_os) = (device.id, device.public_key.clone(), device.os.clone());
    drop(snap);
    if q.e2ee != 1 {
        return error(StatusCode::UPGRADE_REQUIRED, "this server requires an E2EE-capable client");
    }
    let Some(client): Option<[u8; 16]> = codec::hex_decode(&q.session).and_then(|v| v.try_into().ok()) else {
        return error(StatusCode::BAD_REQUEST, "invalid relay session");
    };
    let effective_os = if q.os.trim().is_empty() { stored_os.as_str() } else { q.os.as_str() };
    let eligible_os = is_gateway_eligible_os(effective_os);
    let gateway_enabled = q.gateway == Some(1) && eligible_os;
    let exit_node_enabled = q.exit_node == Some(1) && eligible_os;
    if q.agent.is_empty() {
        if q.gateway.is_some() {
            state.record_gateway_enabled(id, gateway_enabled);
        }
        if q.exit_node.is_some() {
            state.record_exit_node_enabled(id, exit_node_enabled);
        }
    } else {
        state.record_agent_report(
            id,
            &clip(&q.hostname, 64),
            &clip(effective_os, 64),
            &clip(&q.agent, MAX_VERSION_LEN),
            q.update_consent(),
            q.channel(),
            gateway_enabled,
            exit_node_enabled,
        );
        state.record_lan(id, LanReport::parse(&q.lan, q.direct_port));
    }
    state.record_wan_capable(id, q.wan == Some(1));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(q.wait.min(LONG_POLL_SECS + 5));
    let mut rx = state.subscribe();
    let mut new_poll = true;
    loop {
        let (config, binding_cleared) = {
            // Rebuild publishes the snapshot and evicts revoked sessions under this lock.
            let mut relay = state.relay.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let snap = state.snapshot();
            let Some(device) = snap.active_device(id).filter(|d| d.address == ip && d.public_key == key) else {
                return error(StatusCode::FORBIDDEN, "device disabled or revoked");
            };
            let Some((secret, binding_cleared)) = relay.credential(device, client, new_poll) else {
                return error(StatusCode::CONFLICT, "relay session superseded");
            };
            let relay_bindings = if q.wan == Some(1) && state.config.wireguard.wan_peers {
                relay.bound_addresses(Instant::now())
            } else {
                HashMap::new()
            };
            drop(relay);
            let cfg =
                state.policy_installed(&snap).then(|| config_body(&state, &snap, device, &q, secret, &relay_bindings));
            (cfg, binding_cleared)
        };
        if binding_cleared {
            state.notify_agents();
        }
        new_poll = false;
        let Some((version, body, page_header)) = config else {
            if tokio::time::timeout(Duration::from_secs(2), rx.changed()).await.is_err() {
                return error(StatusCode::SERVICE_UNAVAILABLE, "waiting for hub policy");
            }
            continue;
        };
        if q.route_pages && body.len() > MAX_CONFIG_BYTES {
            return error(StatusCode::SERVICE_UNAVAILABLE, "tunnel configuration exceeds the response limit");
        }
        if version != q.v {
            let mut reply = text(StatusCode::OK, body);
            reply.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Some(header) = page_header {
                reply.headers_mut().insert("warren-route-page", header);
            }
            return reply;
        }
        if tokio::time::Instant::now() >= deadline {
            return text(StatusCode::NOT_MODIFIED, String::new());
        }
        let _ = tokio::time::timeout_at(deadline, rx.changed()).await;
    }
}

/// Router for the control listener.
pub fn control_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(warren_proto::CONFIG_PATH, get(config))
        .route("/agent/v1/routes", get(routes::continuation))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, TlsMode};
    use crate::db::Db;
    use crate::tls::CertStore;
    use crate::wg::Backend;
    use axum::body::to_bytes;
    use std::path::PathBuf;
    use tower::ServiceExt;
    use warren_proto::AgentConfig;

    #[test]
    fn names() {
        assert_eq!(super::clean_name("  box\n1 ").as_deref(), Some("box1"));
        assert_eq!(super::clean_name(" \t"), None);
        assert_eq!(super::clean_name(&"x".repeat(100)).unwrap().len(), 64);
    }

    #[tokio::test]
    async fn config_poll_gates_wan_endpoints_on_wan_query_param() {
        let config = Config::from_toml("domain = 'warren.test'\n[tls]\nmode = 'self-signed'").unwrap();
        let certs =
            Arc::new(CertStore::new(TlsMode::SelfSigned, PathBuf::new(), config.admin_host(), None, None).unwrap());
        let state = Arc::new(AppState::new(config, Db::memory().unwrap(), &[2; 32], [3; 32], certs, Backend::None));
        let user = state.db.create_user("alice", "unused", "user").unwrap();
        let key = |b: u8| codec::encode_key(&x25519_dalek::x25519([b; 32], x25519_dalek::X25519_BASEPOINT_BYTES));
        let ip_a = Ipv4Addr::new(10, 77, 0, 2);
        let ip_b = Ipv4Addr::new(10, 77, 0, 3);
        state.db.create_device(user.id, "a", &key(4), ip_a).unwrap();
        state.db.create_device(user.id, "b", &key(5), ip_b).unwrap();
        state.rebuild().unwrap();

        let router = control_router(Arc::clone(&state));
        let poll_cfg = |ip: Ipv4Addr, query: &str| {
            let router = router.clone();
            let uri = format!("{}?{query}", warren_proto::CONFIG_PATH);
            async move {
                let req = Request::get(&uri)
                    .extension(ConnectInfo(SocketAddr::from((ip, 50505))))
                    .body(Body::empty())
                    .unwrap();
                let resp = router.oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let bytes = to_bytes(resp.into_body(), MAX_CONFIG_BYTES).await.unwrap();
                AgentConfig::from_kv(&Kv::parse(std::str::from_utf8(&bytes).unwrap()).unwrap()).unwrap()
            }
        };

        let base = "e2ee=1&session=0123456789abcdef0123456789abcdef";
        // Establish relay sessions for both devices.
        let _ = poll_cfg(ip_a, &format!("{base}&wan=1")).await;
        let _ = poll_cfg(ip_b, base).await;
        {
            let mut relay = state.relay.lock().unwrap();
            let now = Instant::now();
            relay.set_bound_for_test(ip_a, "198.51.100.10:41001".parse().unwrap(), now);
            relay.set_bound_for_test(ip_b, "203.0.113.20:41002".parse().unwrap(), now);
        }

        // B did not send wan=1 -> neither A nor B gets a WAN endpoint.
        let cfg_a = poll_cfg(ip_a, &format!("{base}&wan=1")).await;
        assert_eq!(cfg_a.relay.unwrap().peers[0].endpoint, "");
        let cfg_b = poll_cfg(ip_b, base).await;
        assert_eq!(cfg_b.relay.unwrap().peers[0].endpoint, "");

        // Once B sends wan=1, both receive each other's WAN endpoint.
        let cfg_b = poll_cfg(ip_b, &format!("{base}&wan=1")).await;
        assert_eq!(cfg_b.relay.unwrap().peers[0].endpoint, "198.51.100.10:41001");
        let cfg_a = poll_cfg(ip_a, &format!("{base}&wan=1")).await;
        assert_eq!(cfg_a.relay.unwrap().peers[0].endpoint, "203.0.113.20:41002");
    }
}
