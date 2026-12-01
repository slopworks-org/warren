//! Devices: registration tokens, agentless configs, rename, disable, revoke.

use super::profile::qr_svg;
use super::{ApiError, ApiResult, Auth, Caller, JsonResult, ServerState, rebuild, required_name};
use crate::agent_api::clean_name;
use crate::auth::Perm;
use crate::db::{Device, DeviceKind, RegTokenRow, UpdateRequest};
use crate::state::AppState;
use crate::util::{now, random};
use axum::Json;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use http::header::CACHE_CONTROL;
use serde::Deserialize;
use serde_json::json;
use warren_proto::codec;
use warren_proto::register::{RegToken, TOKEN_ID_LEN, TOKEN_SECRET_LEN};

/// A device the caller may see: their own, or any with `devices.all`.
fn visible(state: &AppState, auth: &Auth, id: i64) -> ApiResult<Device> {
    state.db.device(id)?.filter(|d| auth.sees_devices_of(d.user_id)).ok_or(ApiError::NotFound)
}

/// Resolves the owner for a new device or group: the caller, or (with
/// `devices.all`) another active user.
pub(super) fn owner_for(state: &AppState, auth: &Auth, user_id: Option<i64>) -> ApiResult<i64> {
    let id = user_id.unwrap_or(auth.user.id);
    if id == auth.user.id {
        return Ok(id);
    }
    auth.require(Perm::AllDevices)?;
    state.snapshot().users.get(&id).filter(|u| !u.disabled).map(|u| u.id).ok_or_else(|| ApiError::bad("no such user"))
}

/// `GET /api/v1/devices`.
pub async fn list(State(state): ServerState, auth: Auth) -> JsonResult {
    let snap = state.snapshot();
    let mut views: Vec<_> = state
        .db
        .devices()?
        .iter()
        .filter(|d| auth.sees_devices_of(d.user_id))
        .map(|d| state.device_view(&snap, d))
        .collect();
    views.sort_by_key(|v| v.device.name.to_lowercase());
    Ok(Json(json!(views)))
}

/// `GET /api/v1/devices/{id}`.
pub async fn get_one(State(state): ServerState, auth: Auth, Path(id): Path<i64>) -> JsonResult {
    let d = visible(&state, &auth, id)?;
    Ok(Json(json!(state.device_view(&state.snapshot(), &d))))
}

/// `POST /api/v1/devices/{id}/update`: requests the current release for an opted-in device.
pub async fn request_update(caller: Caller, Path(id): Path<i64>) -> JsonResult {
    let device = visible(&caller.state, &caller.auth, id)?;
    if device.kind != DeviceKind::Agent || !device.enabled || device.remote_updates != Some(true) {
        return Err(ApiError::Conflict("This device must be enabled and allow updates locally.".into()));
    }
    let target = caller
        .state
        .latest_agent_version(device.update_channel)
        .filter(|version| warren_proto::is_update_available(device.update_channel, version, &device.agent_version))
        .ok_or_else(|| ApiError::Conflict("No newer agent release is available.".into()))?;
    match caller.state.db.request_agent_update(&device, &target)? {
        UpdateRequest::Queued => {
            caller.state.notify_agents();
            caller.audit("device.update.request", &format!("device:{id} {}", device.name), &target);
        }
        UpdateRequest::AlreadyQueued => {}
        UpdateRequest::DeviceChanged => {
            return Err(ApiError::Conflict("The device changed. Refresh its state and try again.".into()));
        }
    }
    Ok(Json(json!({ "version": target })))
}

#[derive(Deserialize)]
pub struct TokenReq {
    name: Option<String>,
    user_id: Option<i64>,
    ttl_minutes: Option<u32>,
    #[serde(default)]
    android_qr: bool,
    group_ids: Option<Vec<i64>>,
}

/// `POST /api/v1/devices/tokens`: a one-time agent token, optionally with an Android QR.
pub async fn create_token(caller: Caller, Json(req): Json<TokenReq>) -> ApiResult<impl IntoResponse> {
    let owner = owner_for(&caller.state, &caller.auth, req.user_id)?;
    if let Some(ids) = &req.group_ids {
        caller.state.db.validate_user_groups(owner, ids)?;
    }
    let ttl = req.ttl_minutes.unwrap_or(caller.state.snapshot().settings.token_ttl_minutes).clamp(5, 24 * 60);
    let token = RegToken { id: random::<TOKEN_ID_LEN>(), secret: random::<TOKEN_SECRET_LEN>() };
    let name = req.name.as_deref().and_then(clean_name).unwrap_or_default();
    let expires_at = now() + i64::from(ttl) * 60;
    let server = caller.state.config.https_origin(caller.state.config.admin_host());
    let encoded = token.encode();
    let mut response = json!({
        "token": encoded,
        "expires_at": expires_at,
        "command": format!("warren up --server {server} --token {encoded}"),
    });
    if req.android_qr {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("v", "1")
            .append_pair("server", &server)
            .append_pair("token", &encoded)
            .finish();
        response["qr_svg"] = json!(qr_svg(&format!("warren://enroll?{query}"))?);
    }
    caller.state.db.create_reg_token(&RegTokenRow {
        id: token.id_hex(),
        user_id: owner,
        secret: token.secret.to_vec(),
        name: name.clone(),
        group_ids: req.group_ids,
        expires_at,
        used_at: None,
    })?;
    caller.audit("device.token", &format!("user:{owner}"), &format!("token {} {name}", token.id_hex()));
    Ok(([(CACHE_CONTROL, "no-store")], Json(response)))
}

#[derive(Deserialize)]
pub struct ManualReq {
    name: String,
    public_key: Option<String>,
    user_id: Option<i64>,
    group_ids: Option<Vec<i64>>,
}

/// `POST /api/v1/devices`: a device without the agent. Unless the caller
/// brings its own public key, a key pair is generated and the private key
/// appears only in this response's config; it is never stored.
pub async fn create_manual(caller: Caller, Json(req): Json<ManualReq>) -> JsonResult {
    let owner = owner_for(&caller.state, &caller.auth, req.user_id)?;
    let name = required_name(&req.name, "device")?;
    let (public, private) = if let Some(k) = req.public_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        (k.to_owned(), None)
    } else {
        let mut sk = random::<32>();
        sk[0] &= 0xf8;
        sk[31] = (sk[31] & 0x7f) | 0x40;
        (
            codec::encode_key(&x25519_dalek::x25519(sk, x25519_dalek::X25519_BASEPOINT_BYTES)),
            Some(codec::encode_key(&sk)),
        )
    };
    if caller.state.device_key(&public).is_none() {
        return Err(ApiError::bad("invalid device public key"));
    }
    let id = caller.state.allocate(|addr| {
        caller.state.db.create_device_in_groups(
            owner,
            &name,
            &public,
            addr,
            DeviceKind::Manual,
            req.group_ids.as_deref(),
        )
    })?;
    rebuild(&caller.state)?;
    let device = caller.state.db.device(id)?.ok_or(ApiError::Internal)?;
    caller.audit("device.create", &format!("device:{id} {name}"), "manual WireGuard config");
    let config = caller.state.wg_quick_config(&device, private.as_deref());
    let qr = if private.is_some() { Some(qr_svg(&config)?) } else { None };
    Ok(Json(json!({
        "device": caller.state.device_view(&caller.state.snapshot(), &device),
        "config": config,
        "qr_svg": qr,
        "private_key_included": private.is_some(),
    })))
}

/// `GET /api/v1/devices/{id}/config`: the config with a placeholder key.
pub async fn config(State(state): ServerState, auth: Auth, Path(id): Path<i64>) -> JsonResult {
    let d = visible(&state, &auth, id)?;
    Ok(Json(json!({ "config": state.wg_quick_config(&d, None) })))
}

#[derive(Deserialize)]
pub struct UpdateReq {
    name: Option<String>,
    enabled: Option<bool>,
    group_ids: Option<Vec<i64>>,
}

/// `PATCH /api/v1/devices/{id}`: rename, disable/enable, or update group memberships.
pub async fn update(caller: Caller, Path(id): Path<i64>, Json(req): Json<UpdateReq>) -> JsonResult {
    let d = visible(&caller.state, &caller.auth, id)?;
    let name = req.name.as_deref().map(|name| required_name(name, "device")).transpose()?;
    let groups = req.group_ids.as_deref().map(|ids| (d.user_id, ids));
    caller.state.db.edit_device(id, name.as_deref(), req.enabled, groups)?;
    rebuild(&caller.state)?;
    let mut what = Vec::new();
    if let Some(n) = &name {
        what.push(format!("renamed {:?} to {n:?}", d.name));
    }
    if let Some(e) = req.enabled {
        what.push(if e { "enabled".into() } else { "disabled".into() });
    }
    if req.group_ids.is_some() {
        what.push("groups updated".into());
    }
    caller.audit("device.update", &format!("device:{id} {}", d.name), &what.join(", "));
    let d = caller.state.db.device(id)?.ok_or(ApiError::NotFound)?;
    Ok(Json(json!(caller.state.device_view(&caller.state.snapshot(), &d))))
}

/// `DELETE /api/v1/devices/{id}`: revokes the device; its key leaves the hub
/// immediately.
pub async fn remove(caller: Caller, Path(id): Path<i64>) -> JsonResult {
    let d = visible(&caller.state, &caller.auth, id)?;
    caller.state.db.delete_device(id)?;
    rebuild(&caller.state)?;
    caller.audit("device.revoke", &format!("device:{id} {}", d.name), "");
    Ok(Json(json!({ "ok": true })))
}
