//! Subnet routes configured on gateway devices.

use super::devices::visible;
use super::{ApiError, Auth, Caller, JsonResult, ServerState, rebuild};
use crate::db::{DbError, is_gateway_eligible_device};
use crate::state::DeviceRouteView;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use serde_json::json;

const INELIGIBLE_GATEWAY_MSG: &str = "Only Linux and OpenWrt devices can act as subnet gateways.";

fn default_enabled() -> bool {
    true
}

/// Maps database errors from route mutations or device re-enablement to API errors,
/// redacting conflicting device details the caller is not allowed to see.
pub(super) fn map_route_db_err(auth: &Auth, err: DbError) -> ApiError {
    match err {
        DbError::Conflict => ApiError::Conflict("That subnet is already configured on this device.".into()),
        DbError::OverlayConflict => ApiError::Conflict("Subnet overlaps the Warren overlay network.".into()),
        DbError::RouteOverlap { cidr, device_user_id, device_name, .. } => {
            if auth.sees_devices_of(device_user_id) {
                ApiError::Conflict(format!("Subnet overlaps active route {cidr} on {device_name}."))
            } else {
                ApiError::Conflict("Subnet overlaps an active route.".into())
            }
        }
        other => other.into(),
    }
}

/// `GET /api/v1/devices/{id}/routes`.
pub async fn list(State(state): ServerState, auth: Auth, Path(id): Path<i64>) -> JsonResult {
    let device = visible(&state, &auth, id)?;
    let routes: Vec<DeviceRouteView> = state
        .db
        .device_routes(device.id)?
        .into_iter()
        .map(|route| DeviceRouteView::from_parts(&device, route))
        .collect();
    Ok(Json(json!(routes)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRouteReq {
    cidr: String,
    #[serde(default)]
    label: String,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

/// `POST /api/v1/devices/{id}/routes`.
pub async fn create(caller: Caller, Path(id): Path<i64>, Json(req): Json<CreateRouteReq>) -> JsonResult {
    let device = visible(&caller.state, &caller.auth, id)?;
    if !is_gateway_eligible_device(&device) {
        return Err(ApiError::bad(INELIGIBLE_GATEWAY_MSG));
    }
    let route = caller
        .state
        .db
        .create_device_route(device.id, &req.cidr, &req.label, req.enabled, caller.state.network.cidr())
        .map_err(|e| map_route_db_err(&caller.auth, e))?;
    rebuild(&caller.state)?;
    let mut details = route.cidr.clone();
    if !route.label.is_empty() {
        details.push_str(" (");
        details.push_str(&route.label);
        details.push(')');
    }
    if !route.enabled {
        details.push_str(" [disabled]");
    }
    caller.audit("device.route.create", &format!("device:{id} {}", device.name), &details);
    let device = caller.state.db.device(id)?.ok_or(ApiError::NotFound)?;
    Ok(Json(json!(DeviceRouteView::from_parts(&device, route))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRouteReq {
    label: Option<String>,
    enabled: Option<bool>,
}

/// `PATCH /api/v1/devices/{id}/routes/{route_id}`.
pub async fn update(
    caller: Caller,
    Path((id, route_id)): Path<(i64, i64)>,
    Json(req): Json<UpdateRouteReq>,
) -> JsonResult {
    let device = visible(&caller.state, &caller.auth, id)?;
    let existing = caller.state.db.device_route(device.id, route_id)?.ok_or(ApiError::NotFound)?;
    if req.enabled == Some(true) && !is_gateway_eligible_device(&device) {
        return Err(ApiError::bad(INELIGIBLE_GATEWAY_MSG));
    }
    let route = caller
        .state
        .db
        .update_device_route(device.id, route_id, req.label.as_deref(), req.enabled, caller.state.network.cidr())
        .map_err(|e| map_route_db_err(&caller.auth, e))?
        .ok_or(ApiError::NotFound)?;
    rebuild(&caller.state)?;
    let mut what = Vec::new();
    if req.label.is_some() {
        what.push(format!("label {:?}", route.label));
    }
    if let Some(enabled) = req.enabled {
        what.push(if enabled { "enabled".into() } else { "disabled".into() });
    }
    caller.audit("device.route.update", &format!("device:{id} {} {}", device.name, existing.cidr), &what.join(", "));
    let device = caller.state.db.device(id)?.ok_or(ApiError::NotFound)?;
    Ok(Json(json!(DeviceRouteView::from_parts(&device, route))))
}

/// `DELETE /api/v1/devices/{id}/routes/{route_id}`.
pub async fn remove(caller: Caller, Path((id, route_id)): Path<(i64, i64)>) -> JsonResult {
    let device = visible(&caller.state, &caller.auth, id)?;
    let existing = caller.state.db.device_route(device.id, route_id)?.ok_or(ApiError::NotFound)?;
    if !caller.state.db.delete_device_route(device.id, route_id)? {
        return Err(ApiError::NotFound);
    }
    rebuild(&caller.state)?;
    caller.audit("device.route.delete", &format!("device:{id} {}", device.name), &existing.cidr);
    Ok(Json(json!({ "ok": true })))
}
