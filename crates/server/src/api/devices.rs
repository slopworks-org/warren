//! Devices: registration tokens, rename, disable, revoke.

use super::profile::qr_svg;
use super::routes::map_route_db_err;
use super::{ApiError, ApiResult, Auth, Caller, JsonResult, ServerState, ok, rebuild, required_name};
use crate::agent_api::clean_name;
use crate::auth::Perm;
use crate::db::{Device, DeviceKind, RegTokenRow, UpdateRequest, is_gateway_eligible_device};
use crate::state::AppState;
use crate::util::{now, random};
use axum::Json;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use http::header::CACHE_CONTROL;
use serde::Deserialize;
use serde_json::json;
use warren_proto::register::{RegToken, TOKEN_ID_LEN, TOKEN_SECRET_LEN};

/// A device the caller may see: their own, or any with `devices.all`.
pub(super) fn visible(state: &AppState, auth: &Auth, id: i64) -> ApiResult<Device> {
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
pub struct UpdateReq {
    name: Option<String>,
    dns_name: Option<String>,
    enabled: Option<bool>,
    exit_node_approved: Option<bool>,
    group_ids: Option<Vec<i64>>,
}

/// `PATCH /api/v1/devices/{id}`: rename, update DNS name, disable/enable, approve exit node, or update group memberships.
pub async fn update(caller: Caller, Path(id): Path<i64>, Json(req): Json<UpdateReq>) -> JsonResult {
    let d = visible(&caller.state, &caller.auth, id)?;
    if d.kind != DeviceKind::Agent && req.enabled == Some(true) {
        return Err(ApiError::Conflict("legacy manual devices cannot be enabled; enroll with the Warren agent".into()));
    }
    if req.exit_node_approved == Some(true) && !is_gateway_eligible_device(&d) {
        return Err(ApiError::bad("Only Linux and OpenWrt devices can act as exit nodes."));
    }
    let name = req.name.as_deref().map(|name| required_name(name, "device")).transpose()?;
    let groups = req.group_ids.as_deref().map(|ids| (d.user_id, ids));
    caller
        .state
        .db
        .edit_device(
            id,
            name.as_deref(),
            req.dns_name.as_deref(),
            req.enabled,
            req.exit_node_approved,
            groups,
            Some(caller.state.network),
        )
        .map_err(|e| map_route_db_err(&caller.auth, e))?;
    rebuild(&caller.state)?;
    let updated = caller.state.db.device(id)?.ok_or(ApiError::NotFound)?;
    let mut what = Vec::new();
    if let Some(n) = &name {
        what.push(format!("renamed {:?} to {n:?}", d.name));
    }
    if req.dns_name.is_some() {
        what.push(format!("dns_name {:?} → {:?}", d.dns_name, updated.dns_name));
    }
    if let Some(e) = req.enabled {
        what.push(if e { "enabled".into() } else { "disabled".into() });
    }
    if let Some(approved) = req.exit_node_approved {
        what.push(if approved { "exit node approved".into() } else { "exit node unapproved".into() });
    }
    if req.group_ids.is_some() {
        what.push("groups updated".into());
    }
    caller.audit("device.update", &format!("device:{id} {}", d.name), &what.join(", "));
    Ok(Json(json!(caller.state.device_view(&caller.state.snapshot(), &updated))))
}

/// `DELETE /api/v1/devices/{id}`: revokes the device; its key leaves the hub
/// immediately.
pub async fn remove(caller: Caller, Path(id): Path<i64>) -> JsonResult {
    let d = visible(&caller.state, &caller.auth, id)?;
    caller.state.db.delete_device(id)?;
    rebuild(&caller.state)?;
    caller.audit("device.revoke", &format!("device:{id} {}", d.name), "");
    Ok(ok())
}
