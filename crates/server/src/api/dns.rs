//! Split DNS forwarding rules managed by administrators.

use super::{ApiError, ApiResult, Auth, Caller, JsonResult, ServerState, rebuild};
use crate::auth::Perm;
use crate::db::DbError;
use crate::state::DnsRuleView;
use axum::Json;
use axum::extract::{Path, State};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use warren_proto::dns::{MAX_DNS_NAMESERVERS, format_nameserver, normalize_dns_domain, parse_nameserver};
use warren_proto::sanitize_route_label;

fn default_enabled() -> bool {
    true
}

fn map_dns_db_err(err: DbError) -> ApiError {
    match err {
        DbError::Conflict => ApiError::Conflict("A split DNS rule for that domain already exists.".into()),
        DbError::DnsRuleMatchesInternalDomain => ApiError::Conflict(
            "Split DNS rule domain cannot match or be a subdomain of the internal DNS domain.".into(),
        ),
        other => other.into(),
    }
}

fn parse_nameservers_req(raw: &[String], server_ip: Ipv4Addr) -> ApiResult<Vec<SocketAddrV4>> {
    if raw.is_empty() || raw.len() > MAX_DNS_NAMESERVERS {
        return Err(ApiError::bad("specify between 1 and 4 IPv4 nameservers"));
    }
    let mut parsed = Vec::with_capacity(raw.len());
    let mut seen = BTreeSet::new();
    for entry in raw {
        let addr = parse_nameserver(entry).ok_or_else(|| {
            ApiError::bad(format!("invalid IPv4 nameserver {entry:?}; use IPv4 or IPv4:port (non-reserved)"))
        })?;
        if *addr.ip() == server_ip {
            return Err(ApiError::bad("nameserver cannot be the Warren server address"));
        }
        if !seen.insert(addr) {
            return Err(ApiError::bad(format!("duplicate nameserver {}", format_nameserver(addr))));
        }
        parsed.push(addr);
    }
    Ok(parsed)
}

/// `GET /api/v1/dns/rules`.
pub async fn list(State(state): ServerState, auth: Auth) -> JsonResult {
    auth.require(Perm::ManageSettings)?;
    let snap = state.snapshot();
    let views: Vec<DnsRuleView> =
        state.db.list_dns_rules()?.into_iter().map(|rule| state.dns_rule_view(&snap, rule)).collect();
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
    let domain = normalize_dns_domain(&req.domain).ok_or_else(|| ApiError::bad("invalid DNS domain suffix"))?;
    let server_ip = caller.state.network.server_ip();
    let nameservers = parse_nameservers_req(&req.nameservers, server_ip)?;
    let label = sanitize_route_label(&req.label).map_err(ApiError::bad)?;
    let rule = caller
        .state
        .db
        .create_dns_rule(&domain, &nameservers, &label, req.enabled, server_ip)
        .map_err(map_dns_db_err)?;
    rebuild(&caller.state)?;
    let ns_list = rule.nameservers.iter().map(|&a| format_nameserver(a)).collect::<Vec<_>>().join(", ");
    let mut details = format!("{} → {ns_list}", rule.domain);
    if !rule.label.is_empty() {
        details.push_str(" (");
        details.push_str(&rule.label);
        details.push(')');
    }
    if !rule.enabled {
        details.push_str(" [disabled]");
    }
    caller.audit("dns.rule.create", &format!("dns_rule:{} {}", rule.id, rule.domain), &details);
    let view = caller.state.dns_rule_view(&caller.state.snapshot(), rule);
    Ok((StatusCode::CREATED, Json(json!(view))))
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
    let domain = req
        .domain
        .as_deref()
        .map(|raw| normalize_dns_domain(raw).ok_or_else(|| ApiError::bad("invalid DNS domain suffix")))
        .transpose()?;
    let server_ip = caller.state.network.server_ip();
    let nameservers = req.nameservers.as_deref().map(|list| parse_nameservers_req(list, server_ip)).transpose()?;
    let label = req.label.as_deref().map(|raw| sanitize_route_label(raw).map_err(ApiError::bad)).transpose()?;
    let rule = caller
        .state
        .db
        .update_dns_rule(id, domain.as_deref(), nameservers.as_deref(), label.as_deref(), req.enabled, server_ip)
        .map_err(map_dns_db_err)?
        .ok_or(ApiError::NotFound)?;
    rebuild(&caller.state)?;
    let mut what = Vec::new();
    if rule.domain != existing.domain {
        what.push(format!("domain {} → {}", existing.domain, rule.domain));
    }
    if rule.nameservers != existing.nameservers {
        let ns_list = rule.nameservers.iter().map(|&a| format_nameserver(a)).collect::<Vec<_>>().join(", ");
        what.push(format!("nameservers {ns_list}"));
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
    let view = caller.state.dns_rule_view(&caller.state.snapshot(), rule);
    Ok(Json(json!(view)))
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
