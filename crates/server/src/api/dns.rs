//! Split DNS forwarding rules managed by administrators.

use super::{ApiError, ApiResult, Auth, Caller, JsonResult, ServerState, format_enabled_details, rebuild};
use crate::auth::Perm;
use crate::config::server_ip;
use crate::db::DbError;
use crate::state::DnsRuleView;
use axum::Json;
use axum::extract::{Path, State};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddrV4;
use warren_proto::dns::{format_nameserver, parse_nameserver};

fn default_enabled() -> bool {
    true
}

fn map_dns_db_err(err: DbError) -> ApiError {
    match err {
        DbError::Conflict => ApiError::Conflict("A split DNS rule for that domain already exists.".into()),
        other => other.into(),
    }
}

fn parse_nameservers_req(raw: &[String]) -> ApiResult<Vec<SocketAddrV4>> {
    raw.iter()
        .map(|entry| {
            parse_nameserver(entry).ok_or_else(|| {
                ApiError::bad(format!("invalid IPv4 nameserver {entry:?}; use IPv4 or IPv4:port (non-reserved)"))
            })
        })
        .collect()
}

fn format_ns(addrs: &[SocketAddrV4]) -> String {
    addrs.iter().map(|&a| format_nameserver(a)).collect::<Vec<_>>().join(", ")
}

/// `GET /api/v1/dns/rules`.
pub async fn list(State(state): ServerState, auth: Auth) -> JsonResult {
    auth.require(Perm::ManageSettings)?;
    let snap = state.snapshot();
    let views: Vec<DnsRuleView> =
        state.db.dns_rules()?.into_iter().map(|rule| state.dns_rule_view(&snap, rule)).collect();
    Ok(Json(json!(views)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDnsRuleReq {
    domain: String,
    nameservers: Vec<String>,
    #[serde(default)]
    label: String,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

/// `POST /api/v1/dns/rules`.
pub async fn create(caller: Caller, Json(req): Json<CreateDnsRuleReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    caller.auth.require(Perm::ManageSettings)?;
    let nameservers = parse_nameservers_req(&req.nameservers)?;
    let rule = caller
        .state
        .db
        .create_dns_rule(&req.domain, &nameservers, &req.label, req.enabled, server_ip(caller.state.network))
        .map_err(map_dns_db_err)?;
    rebuild(&caller.state)?;
    let details = format_enabled_details(
        &format!("{} → {}", rule.domain, format_ns(&rule.nameservers)),
        &rule.label,
        rule.enabled,
    );
    caller.audit("dns.rule.create", &format!("dns_rule:{} {}", rule.id, rule.domain), &details);
    Ok((StatusCode::CREATED, Json(json!(caller.state.dns_rule_view(&caller.state.snapshot(), rule)))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateDnsRuleReq {
    domain: Option<String>,
    nameservers: Option<Vec<String>>,
    label: Option<String>,
    enabled: Option<bool>,
}

/// `PATCH /api/v1/dns/rules/{id}`.
pub async fn update(caller: Caller, Path(id): Path<i64>, Json(req): Json<UpdateDnsRuleReq>) -> JsonResult {
    caller.auth.require(Perm::ManageSettings)?;
    let existing = caller.state.db.dns_rule(id)?.ok_or(ApiError::NotFound)?;
    let nameservers = req.nameservers.as_deref().map(parse_nameservers_req).transpose()?;
    let rule = caller
        .state
        .db
        .update_dns_rule(
            id,
            req.domain.as_deref(),
            nameservers.as_deref(),
            req.label.as_deref(),
            req.enabled,
            server_ip(caller.state.network),
        )
        .map_err(map_dns_db_err)?
        .ok_or(ApiError::NotFound)?;
    rebuild(&caller.state)?;
    let mut what = Vec::new();
    if rule.domain != existing.domain {
        what.push(format!("domain {} → {}", existing.domain, rule.domain));
    }
    if rule.nameservers != existing.nameservers {
        what.push(format!("nameservers {}", format_ns(&rule.nameservers)));
    }
    if rule.label != existing.label {
        what.push(format!("label {:?}", rule.label));
    }
    if rule.enabled != existing.enabled {
        what.push(if rule.enabled { "enabled".into() } else { "disabled".into() });
    }
    if !what.is_empty() {
        caller.audit("dns.rule.update", &format!("dns_rule:{id} {}", rule.domain), &what.join(", "));
    }
    Ok(Json(json!(caller.state.dns_rule_view(&caller.state.snapshot(), rule))))
}

/// `DELETE /api/v1/dns/rules/{id}`.
pub async fn remove(caller: Caller, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    caller.auth.require(Perm::ManageSettings)?;
    let existing = caller.state.db.dns_rule(id)?.ok_or(ApiError::NotFound)?;
    if !caller.state.db.delete_dns_rule(id)? {
        return Err(ApiError::NotFound);
    }
    rebuild(&caller.state)?;
    caller.audit("dns.rule.delete", &format!("dns_rule:{id} {}", existing.domain), "");
    Ok(StatusCode::NO_CONTENT)
}
