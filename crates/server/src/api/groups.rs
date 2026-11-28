//! Per-user device groups: CRUD and device membership management.

use super::devices::owner_for;
use super::{ApiError, ApiResult, Auth, Ip, rebuild};
use crate::agent_api::clean_name;
use crate::auth::Perm;
use crate::db::DeviceGroup;
use crate::state::{AppState, Snapshot};
use axum::Json;
use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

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
    state
        .db
        .device_group(id)?
        .filter(|g| g.user_id == auth.user.id || auth.can(Perm::AllDevices))
        .ok_or(ApiError::NotFound)
}

/// `GET /api/v1/groups`.
pub async fn list(State(state): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Value>> {
    let snap = state.snapshot();
    let mut views: Vec<GroupView> = state
        .db
        .device_groups()?
        .into_iter()
        .filter(|g| g.user_id == auth.user.id || auth.can(Perm::AllDevices))
        .map(|g| view(&snap, g))
        .collect();
    views.sort_by(|a, b| {
        (!a.group.is_default, a.group.name.to_lowercase(), a.group.id).cmp(&(
            !b.group.is_default,
            b.group.name.to_lowercase(),
            b.group.id,
        ))
    });
    Ok(Json(json!(views)))
}

#[derive(Deserialize)]
pub struct CreateGroupReq {
    name: String,
    #[serde(default)]
    user_id: Option<i64>,
    #[serde(default)]
    is_default: bool,
    #[serde(default)]
    device_ids: Vec<i64>,
}

/// `POST /api/v1/groups`.
pub async fn create(
    State(state): State<Arc<AppState>>,
    ip: Ip,
    auth: Auth,
    Json(req): Json<CreateGroupReq>,
) -> ApiResult<Json<Value>> {
    let owner = owner_for(&state, &auth, req.user_id)?;
    let name = clean_name(&req.name).ok_or_else(|| ApiError::bad("give the group a name"))?;
    let group = state.db.create_device_group(owner, &name, req.is_default, &req.device_ids)?;
    rebuild(&state)?;
    let snap = state.snapshot();
    let count = snap.group_devices.get(&group.id).map_or(0, Vec::len);
    let details = if group.is_default { format!("default, {count} devices") } else { format!("{count} devices") };
    state.audit(Some(&auth.user), &ip, "group.create", &format!("group:{} {}", group.id, group.name), &details);
    Ok(Json(json!(view(&snap, group))))
}

#[derive(Deserialize)]
pub struct UpdateGroupReq {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    is_default: Option<bool>,
    #[serde(default)]
    device_ids: Option<Vec<i64>>,
}

/// `PATCH /api/v1/groups/{id}`.
pub async fn update(
    State(state): State<Arc<AppState>>,
    ip: Ip,
    auth: Auth,
    Path(id): Path<i64>,
    Json(req): Json<UpdateGroupReq>,
) -> ApiResult<Json<Value>> {
    let existing = visible(&state, &auth, id)?;
    let name = match &req.name {
        Some(n) => Some(clean_name(n).ok_or_else(|| ApiError::bad("give the group a name"))?),
        None => None,
    };
    let group = state
        .db
        .update_device_group(id, name.as_deref(), req.is_default, req.device_ids.as_deref())?
        .ok_or(ApiError::NotFound)?;
    rebuild(&state)?;
    let snap = state.snapshot();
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
    state.audit(Some(&auth.user), &ip, "group.update", &format!("group:{id} {}", group.name), &what.join(", "));
    Ok(Json(json!(view(&snap, group))))
}

/// `DELETE /api/v1/groups/{id}`.
pub async fn remove(
    State(state): State<Arc<AppState>>,
    ip: Ip,
    auth: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let existing = visible(&state, &auth, id)?;
    state.db.delete_device_group(id)?;
    rebuild(&state)?;
    state.audit(Some(&auth.user), &ip, "group.delete", &format!("group:{id} {}", existing.name), "");
    Ok(Json(json!({ "ok": true })))
}
