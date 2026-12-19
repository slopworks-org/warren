//! Administration: users, roles, invites, settings, ACL rules, audit log.

use super::session::hash_password;
use super::{ApiError, ApiResult, Auth, Caller, JsonResult, PendingAuth, ServerState, rebuild, valid_username};
use crate::acl::Subject;
use crate::auth::{Perm, password_ok};
use crate::db::{Registration, Settings};
use crate::state::AppState;
use crate::util::{now, sha256_hex, token};
use axum::Json;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use warren_proto::UpdateChannel;
use warren_proto::codec::b64url_encode;
use warren_proto::dns::normalize_internal_domain;

/// `GET /api/v1/server`: facts about this server.
pub async fn server_info(State(state): ServerState, _auth: PendingAuth) -> Json<Value> {
    let c = &state.config;
    let snap = state.snapshot();
    Json(json!({
        "version": warren_proto::VERSION,
        "update_channel": state.update_channel().as_str(),
        "update": crate::update::available(&state),
        "self_update": crate::update::self_update_blocker().is_none(),
        "domain": c.domain,
        "dns_domain": snap.settings.dns_domain,
        "admin_host": c.admin_host(),
        "admin_url": c.https_origin(c.admin_host()),
        "wg_endpoint": c.wg_endpoint(),
        "network": state.network.to_string(),
        "server_ip": state.network.server_ip().to_string(),
        "public_key": state.server_public_key,
        "backend": state.backend.name(),
        "tls_mode": format!("{:?}", c.tls.mode).to_lowercase(),
    }))
}

/// `POST /api/v1/server/update/check`: refreshes the configured channel and returns any available update.
pub async fn check_server_update(State(state): ServerState, auth: Auth) -> JsonResult {
    use crate::update::{Fetcher, check};
    auth.require(Perm::ManageSettings)?;
    let fetcher = Fetcher::new().map_err(ApiError::internal)?;
    let update = check(&state, &fetcher).await.map_err(|e| {
        tracing::warn!(error = %e, "checking for a new release");
        ApiError::Conflict(format!("cannot check for updates: {e}"))
    })?;
    Ok(Json(json!({
        "update_channel": state.update_channel().as_str(),
        "update": update,
    })))
}

#[derive(Deserialize)]
pub struct UpdateChannelReq {
    channel: String,
}

/// `PUT /api/v1/server/update/channel`: switches the server's update channel.
pub async fn set_server_update_channel(caller: Caller, Json(req): Json<UpdateChannelReq>) -> JsonResult {
    caller.auth.require(Perm::ManageSettings)?;
    let channel = UpdateChannel::parse(&req.channel)
        .ok_or_else(|| ApiError::bad("update channel must be \"release\" or \"main\""))?;
    if crate::update::is_updating() {
        return Err(ApiError::Conflict(crate::update::UpdateError::Busy.to_string()));
    }
    let old = caller.state.update_channel();
    caller.state.db.set_server_update_channel(channel)?;
    rebuild(&caller.state)?;
    if channel != old {
        caller.audit("server.update_channel", "server", &format!("{old} → {channel}"));
    }
    Ok(Json(json!({
        "update_channel": channel.as_str(),
        "update": crate::update::available(&caller.state),
    })))
}

/// `POST /api/v1/server/update`: downloads the latest build on the configured channel and restarts into it.
pub async fn update_server(caller: Caller) -> JsonResult {
    use crate::update::{Fetcher, UpdateError, stage};
    caller.auth.require(Perm::ManageSettings)?;
    let fetcher = Fetcher::new().map_err(ApiError::internal)?;
    let release = stage(&caller.state, &fetcher).await.map_err(|e| match e {
        UpdateError::Unsupported(_) | UpdateError::UpToDate | UpdateError::Busy => ApiError::Conflict(e.to_string()),
        other => {
            tracing::warn!(error = %other, "installing the new release");
            ApiError::Conflict(format!("cannot install the update: {other}"))
        }
    })?;
    caller.audit("server.update", "server", &format!("to {}", release.version));
    // Give the HTTP response a moment to flush before the server exits into `apply-update`.
    let restart = Arc::clone(&caller.state);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        restart.restart.notify_one();
    });
    Ok(Json(json!({ "version": release.version })))
}

/// `GET /api/v1/users`.
pub async fn users(State(state): ServerState, auth: Auth) -> JsonResult {
    auth.require(Perm::ManageUsers)?;
    Ok(Json(json!(state.db.users()?)))
}

/// `GET /api/v1/roles`: visible to signed-in users.
pub async fn roles(State(state): ServerState, _auth: Auth) -> JsonResult {
    Ok(Json(json!(state.db.roles()?)))
}

fn check_role(state: &AppState, role: &str) -> ApiResult<()> {
    if state.snapshot().roles.contains_key(role) { Ok(()) } else { Err(ApiError::bad("no such role")) }
}

/// Uses the supplied password or generates one to display to the administrator once.
fn admin_password(password: Option<String>) -> ApiResult<(String, bool)> {
    match password.filter(|p| !p.is_empty()) {
        Some(p) if password_ok(&p) => Ok((p, false)),
        Some(_) => Err(ApiError::bad(format!("passwords need at least {} characters", crate::auth::MIN_PASSWORD))),
        None => Ok((b64url_encode(&crate::util::random::<12>()), true)),
    }
}

#[derive(Deserialize)]
pub struct CreateUserReq {
    username: String,
    password: Option<String>,
    #[serde(default = "default_role")]
    role: String,
}

fn default_role() -> String {
    "user".into()
}

/// `POST /api/v1/users`: without a password, one is generated and returned once.
pub async fn create_user(caller: Caller, Json(req): Json<CreateUserReq>) -> JsonResult {
    caller.auth.require(Perm::ManageUsers)?;
    if !valid_username(&req.username) {
        return Err(ApiError::bad("user names are 1–32 letters, digits, dots, dashes or underscores"));
    }
    check_role(&caller.state, &req.role)?;
    let (password, generated) = admin_password(req.password)?;
    let user = caller.state.db.create_user(&req.username, &hash_password(password.clone()).await?, &req.role)?;
    rebuild(&caller.state)?;
    caller.audit("user.create", &format!("user:{} {}", user.id, user.username), &format!("role {}", user.role));
    Ok(Json(json!({ "user": user, "password": generated.then_some(password) })))
}

#[derive(Deserialize)]
pub struct UpdateUserReq {
    role: Option<String>,
    disabled: Option<bool>,
}

/// `PATCH /api/v1/users/{id}`: role and blocked state. Administrators cannot
/// block or demote themselves, so the server never loses its last admin by accident.
pub async fn update_user(caller: Caller, Path(id): Path<i64>, Json(req): Json<UpdateUserReq>) -> JsonResult {
    caller.auth.require(Perm::ManageUsers)?;
    let target = caller.state.db.user(id)?.ok_or(ApiError::NotFound)?;
    if id == caller.auth.user.id && (req.disabled == Some(true) || req.role.as_ref().is_some_and(|r| *r != target.role))
    {
        return Err(ApiError::Conflict("you cannot block or demote yourself".into()));
    }
    if let Some(r) = &req.role {
        check_role(&caller.state, r)?;
    }
    caller.state.db.update_user(id, req.role.as_deref(), req.disabled)?;
    rebuild(&caller.state)?;
    let mut what = Vec::new();
    if let Some(r) = &req.role {
        what.push(format!("role {} → {r}", target.role));
    }
    if let Some(d) = req.disabled {
        what.push(if d { "blocked".into() } else { "unblocked".into() });
    }
    caller.audit("user.update", &format!("user:{id} {}", target.username), &what.join(", "));
    Ok(Json(json!(caller.state.db.user(id)?)))
}

/// `DELETE /api/v1/users/{id}`: also deletes the user's devices.
pub async fn delete_user(caller: Caller, Path(id): Path<i64>) -> JsonResult {
    caller.auth.require(Perm::ManageUsers)?;
    if id == caller.auth.user.id {
        return Err(ApiError::Conflict("you cannot delete yourself".into()));
    }
    let target = caller.state.db.user(id)?.ok_or(ApiError::NotFound)?;
    caller.state.db.delete_user(id)?;
    rebuild(&caller.state)?;
    caller.audit("user.delete", &format!("user:{id} {}", target.username), "");
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct ResetReq {
    password: Option<String>,
    #[serde(default)]
    reset_2fa: bool,
}

/// `POST /api/v1/users/{id}/password`: sets or generates a password, signs
/// the user out everywhere and optionally removes their 2FA.
pub async fn reset_password(caller: Caller, Path(id): Path<i64>, Json(req): Json<ResetReq>) -> JsonResult {
    caller.auth.require(Perm::ManageUsers)?;
    let target = caller.state.db.user(id)?.ok_or(ApiError::NotFound)?;
    let (password, generated) = admin_password(req.password)?;
    caller.state.db.set_password(id, &hash_password(password.clone()).await?)?;
    if req.reset_2fa {
        caller.state.db.set_totp(id, None, false)?;
    }
    rebuild(&caller.state)?;
    let details = if req.reset_2fa { "password reset, 2FA removed" } else { "password reset" };
    caller.audit("user.password_reset", &format!("user:{id} {}", target.username), details);
    Ok(Json(json!({ "ok": true, "password": generated.then_some(password) })))
}

/// `GET /api/v1/invites`.
pub async fn invites(State(state): ServerState, auth: Auth) -> JsonResult {
    auth.require(Perm::ManageUsers)?;
    Ok(Json(json!(state.db.invites()?)))
}

#[derive(Deserialize)]
pub struct InviteReq {
    #[serde(default = "default_role")]
    role: String,
    ttl_hours: Option<u32>,
}

/// `POST /api/v1/invites`: the link is returned once.
pub async fn create_invite(caller: Caller, Json(req): Json<InviteReq>) -> JsonResult {
    caller.auth.require(Perm::ManageUsers)?;
    check_role(&caller.state, &req.role)?;
    let code = token();
    let hash = sha256_hex(code.as_bytes());
    let expires_at = now() + i64::from(req.ttl_hours.unwrap_or(72).clamp(1, 24 * 30)) * 3600;
    caller.state.db.create_invite(&hash, &req.role, caller.auth.user.id, expires_at)?;
    caller.audit("invite.create", &format!("invite:{}", &hash[..12]), &format!("role {}", req.role));
    let url =
        format!("{}/#/register?invite={code}", caller.state.config.https_origin(caller.state.config.admin_host()));
    Ok(Json(json!({ "id": hash, "url": url, "expires_at": expires_at })))
}

/// `DELETE /api/v1/invites/{id}`.
pub async fn delete_invite(caller: Caller, Path(id): Path<String>) -> JsonResult {
    caller.auth.require(Perm::ManageUsers)?;
    if !caller.state.db.delete_invite(&id)? {
        return Err(ApiError::NotFound);
    }
    caller.audit("invite.delete", &format!("invite:{}", id.chars().take(12).collect::<String>()), "");
    Ok(Json(json!({ "ok": true })))
}

/// `GET /api/v1/settings`.
pub async fn settings(State(state): ServerState, auth: Auth) -> ApiResult<Json<Settings>> {
    auth.require(Perm::ManageSettings)?;
    Ok(Json(state.db.settings()?))
}

fn save_settings(caller: &Caller, mut new: Settings) -> ApiResult<Json<Settings>> {
    caller.auth.require(Perm::ManageSettings)?;
    if !(1..=24 * 90).contains(&new.session_ttl_hours) {
        return Err(ApiError::bad("session lifetime must be between 1 hour and 90 days"));
    }
    if !(5..=24 * 60).contains(&new.token_ttl_minutes) {
        return Err(ApiError::bad("token lifetime must be between 5 minutes and 24 hours"));
    }
    if new.require_2fa && !caller.auth.user.totp_enabled {
        return Err(ApiError::Conflict(
            "turn on two-factor authentication for your own account before requiring it".into(),
        ));
    }
    let trimmed_domain = new.dns_domain.trim();
    new.dns_domain = if trimmed_domain.is_empty() {
        String::new()
    } else {
        normalize_internal_domain(trimmed_domain).ok_or_else(|| {
            ApiError::bad("internal DNS domain must have at least two valid DNS labels (e.g. warren.internal)")
        })?
    };
    let old = caller.state.db.settings()?;
    caller.state.db.set_settings(&new)?;
    rebuild(&caller.state)?;
    let details = serde_json::to_string(&new).unwrap_or_default();
    caller.audit(
        "settings.update",
        "settings",
        &format!("{} → {details}", serde_json::to_string(&old).unwrap_or_default()),
    );
    Ok(Json(new))
}

/// `PUT /api/v1/settings`.
pub async fn update_settings(caller: Caller, Json(new): Json<Settings>) -> ApiResult<Json<Settings>> {
    save_settings(&caller, new)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchSettingsReq {
    registration: Option<Registration>,
    require_2fa: Option<bool>,
    session_ttl_hours: Option<u32>,
    token_ttl_minutes: Option<u32>,
    dns_domain: Option<String>,
}

/// `PATCH /api/v1/settings`.
pub async fn patch_settings(caller: Caller, Json(req): Json<PatchSettingsReq>) -> ApiResult<Json<Settings>> {
    caller.auth.require(Perm::ManageSettings)?;
    let mut merged = caller.state.db.settings()?;
    if let Some(registration) = req.registration {
        merged.registration = registration;
    }
    if let Some(require_2fa) = req.require_2fa {
        merged.require_2fa = require_2fa;
    }
    if let Some(session_ttl_hours) = req.session_ttl_hours {
        merged.session_ttl_hours = session_ttl_hours;
    }
    if let Some(token_ttl_minutes) = req.token_ttl_minutes {
        merged.token_ttl_minutes = token_ttl_minutes;
    }
    if let Some(dns_domain) = req.dns_domain {
        merged.dns_domain = dns_domain;
    }
    save_settings(&caller, merged)
}

/// `GET /api/v1/acl`.
pub async fn acl(State(state): ServerState, auth: Auth) -> JsonResult {
    auth.require(Perm::ManageSettings)?;
    Ok(Json(json!(state.db.acl_rules()?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclReq {
    src: Subject,
    dst: Subject,
    #[serde(default)]
    description: String,
}

/// `POST /api/v1/acl`: allows mutual access between `src` devices and `dst` devices.
pub async fn create_acl(caller: Caller, Json(req): Json<AclReq>) -> JsonResult {
    caller.auth.require(Perm::ManageSettings)?;
    let description: String = req.description.trim().chars().take(200).collect();
    let id = caller.state.db.create_acl_rule(req.src, req.dst, &description)?;
    rebuild(&caller.state)?;
    caller.audit("acl.create", &format!("acl:{id}"), &format!("{} ↔ {}", req.src, req.dst));
    Ok(Json(json!({ "id": id })))
}

/// `DELETE /api/v1/acl/{id}`.
pub async fn delete_acl(caller: Caller, Path(id): Path<i64>) -> JsonResult {
    caller.auth.require(Perm::ManageSettings)?;
    if !caller.state.db.delete_acl_rule(id)? {
        return Err(ApiError::NotFound);
    }
    rebuild(&caller.state)?;
    caller.audit("acl.delete", &format!("acl:{id}"), "");
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    before: Option<i64>,
    limit: Option<u32>,
}

/// `GET /api/v1/audit`: everyone's entries with `audit.all`, otherwise the caller's own.
pub async fn audit(State(state): ServerState, auth: Auth, Query(q): Query<AuditQuery>) -> JsonResult {
    let actor = (!auth.can(Perm::AllAudit)).then_some(auth.user.id);
    let entries = state.db.audit_page(actor, q.before, q.limit.unwrap_or(100).clamp(1, 500))?;
    Ok(Json(json!(entries)))
}
