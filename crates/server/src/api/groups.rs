//! Per-user device groups: CRUD and device membership management.

use super::devices::owner_for;
use super::{ApiError, ApiResult, Auth, Caller, JsonResult, ServerState, rebuild, required_name};
use crate::db::DeviceGroup;
use crate::state::{AppState, Snapshot};
use axum::Json;
use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Serialize)]
struct GroupView {
    #[serde(flatten)]
    group: DeviceGroup,
    owner: String,
    device_ids: Vec<i64>,
}

fn view(snap: &Snapshot, group: DeviceGroup) -> GroupView {
    let owner = snap.users.get(&group.user_id).map(|u| u.username.clone()).unwrap_or_default();
    let device_ids = snap.group_devices.get(&group.id).cloned().unwrap_or_default();
    GroupView { group, owner, device_ids }
}

fn visible(state: &AppState, auth: &Auth, id: i64) -> ApiResult<DeviceGroup> {
    state.db.device_group(id)?.filter(|g| auth.sees_devices_of(g.user_id)).ok_or(ApiError::NotFound)
}

/// `GET /api/v1/groups`.
pub async fn list(State(state): ServerState, auth: Auth) -> JsonResult {
    let snap = state.snapshot();
    let mut views: Vec<GroupView> = state
        .db
        .device_groups()?
        .into_iter()
        .filter(|g| auth.sees_devices_of(g.user_id))
        .map(|g| view(&snap, g))
        .collect();
    views.sort_by_key(|v| (!v.group.is_default, v.group.name.to_lowercase(), v.group.id));
    Ok(Json(json!(views)))
}

#[derive(Deserialize)]
pub struct CreateGroupReq {
    name: String,
    user_id: Option<i64>,
    #[serde(default)]
    is_default: bool,
    #[serde(default)]
    device_ids: Vec<i64>,
}

/// `POST /api/v1/groups`.
pub async fn create(caller: Caller, Json(req): Json<CreateGroupReq>) -> JsonResult {
    let owner = owner_for(&caller.state, &caller.auth, req.user_id)?;
    let name = required_name(&req.name, "group")?;
    let group = caller.state.db.create_device_group(owner, &name, req.is_default, &req.device_ids)?;
    rebuild(&caller.state)?;
    let snap = caller.state.snapshot();
    let count = snap.group_devices.get(&group.id).map_or(0, Vec::len);
    let details = if group.is_default { format!("default, {count} devices") } else { format!("{count} devices") };
    caller.audit("group.create", &format!("group:{} {}", group.id, group.name), &details);
    Ok(Json(json!(view(&snap, group))))
}

#[derive(Deserialize)]
pub struct UpdateGroupReq {
    name: Option<String>,
    is_default: Option<bool>,
    device_ids: Option<Vec<i64>>,
}

/// `PATCH /api/v1/groups/{id}`.
pub async fn update(caller: Caller, Path(id): Path<i64>, Json(req): Json<UpdateGroupReq>) -> JsonResult {
    let existing = visible(&caller.state, &caller.auth, id)?;
    let name = req.name.as_deref().map(|name| required_name(name, "group")).transpose()?;
    let group = caller
        .state
        .db
        .update_device_group(id, name.as_deref(), req.is_default, req.device_ids.as_deref())?
        .ok_or(ApiError::NotFound)?;
    rebuild(&caller.state)?;
    let snap = caller.state.snapshot();
    let mut what = Vec::new();
    if let Some(n) = &name {
        what.push(format!("renamed {:?} to {n:?}", existing.name));
    }
    if let Some(def) = req.is_default {
        what.push(if def { "set as default".into() } else { "unset as default".into() });
    }
    if req.device_ids.is_some() {
        let count = snap.group_devices.get(&group.id).map_or(0, Vec::len);
        what.push(format!("{count} devices"));
    }
    caller.audit("group.update", &format!("group:{id} {}", group.name), &what.join(", "));
    Ok(Json(json!(view(&snap, group))))
}

/// `DELETE /api/v1/groups/{id}`.
pub async fn remove(caller: Caller, Path(id): Path<i64>) -> JsonResult {
    let existing = visible(&caller.state, &caller.auth, id)?;
    caller.state.db.delete_device_group(id)?;
    rebuild(&caller.state)?;
    caller.audit("group.delete", &format!("group:{id} {}", existing.name), "");
    Ok(Json(json!({ "ok": true })))
}
