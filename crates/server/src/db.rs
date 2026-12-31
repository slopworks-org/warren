//! Embedded SQLite storage.
//!
//! One connection behind a mutex: every statement here takes microseconds at
//! the scale Warren targets, so serializing them is simpler than a pool and
//! keeps memory flat. Roles carry a list of permission names, so new roles are
//! new rows, not a schema change.

use crate::acl::Subject;
use crate::util::now;
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use thiserror::Error;
use warren_proto::dns::{
    MAX_DNS_NAMESERVERS, domain_matches_or_is_subdomain, format_nameserver, is_valid_nameserver_ip,
    normalize_dns_domain, normalize_dns_label, normalize_internal_domain, parse_nameserver, slugify_dns_label,
};
use warren_proto::{Ipv4Cidr, UpdateChannel, sanitize_route_label};

/// Default name for the automatic group created for each user.
pub const DEFAULT_GROUP_NAME: &str = "Default";

/// Default internal DNS domain for device hostnames.
pub const DEFAULT_DNS_DOMAIN: &str = "warren.internal";

/// A storage failure.
#[derive(Debug, Error)]
pub enum DbError {
    /// SQLite reported an error.
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A uniqueness constraint was violated (the name is taken).
    #[error("already exists")]
    Conflict,
    /// A subnet route overlaps an active route on an enabled device.
    #[error("subnet overlaps active route {cidr} on {device_name}")]
    RouteOverlap {
        /// Existing active subnet CIDR that conflicts.
        cidr: String,
        /// Device owning the conflicting active route.
        device_id: i64,
        /// User owning the conflicting device.
        device_user_id: i64,
        /// Name of the conflicting device.
        device_name: String,
    },
    /// A pre-existing subnet route overlaps the Warren overlay network.
    #[error("subnet overlaps the Warren overlay network")]
    OverlayConflict,
    /// A device DNS hostname is already assigned to another device.
    #[error("dns name is already in use")]
    DnsNameConflict,
    /// The internal DNS domain conflicts with an existing split DNS rule.
    #[error("internal DNS domain conflicts with an existing split DNS rule")]
    DnsDomainConflict,
    /// A split DNS rule domain matches or is a subdomain of the configured internal DNS domain.
    #[error("split DNS rule domain cannot match or be a subdomain of the internal DNS domain")]
    DnsRuleMatchesInternalDomain,
    /// A referenced object does not exist or belongs to another user.
    #[error("{0}")]
    Invalid(&'static str),
    /// A stored value could not be decoded.
    #[error("corrupt value in column {0}")]
    Corrupt(&'static str),
}

/// Outcome of requesting an update for an opted-in device.
pub(crate) enum UpdateRequest {
    Queued,
    AlreadyQueued,
    DeviceChanged,
}

/// Result of a storage operation.
pub type DbResult<T> = Result<T, DbError>;

fn conflict(e: rusqlite::Error) -> DbError {
    match &e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => DbError::Conflict,
        _ => DbError::Sqlite(e),
    }
}

const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS roles (id TEXT PRIMARY KEY, name TEXT NOT NULL, permissions TEXT NOT NULL);
INSERT OR IGNORE INTO roles (id, name, permissions) VALUES ('admin', 'Administrator', '[\"*\"]');
INSERT OR IGNORE INTO roles (id, name, permissions) VALUES ('user', 'User', '[]');
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
    role_id TEXT NOT NULL REFERENCES roles(id), disabled INTEGER NOT NULL DEFAULT 0,
    totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, csrf TEXT NOT NULL,
    mfa_passed INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL, ip TEXT NOT NULL, user_agent TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, last_used_at INTEGER);
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL, public_key TEXT NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, hostname TEXT NOT NULL DEFAULT '',
    os TEXT NOT NULL DEFAULT '', agent_version TEXT NOT NULL DEFAULT '', last_seen_at INTEGER,
    gateway_enabled INTEGER NOT NULL DEFAULT 0, dns_name TEXT NOT NULL DEFAULT '',
    exit_node_enabled INTEGER NOT NULL DEFAULT 0, exit_node_approved INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS dns_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL UNIQUE, nameservers TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS device_routes (
    id INTEGER PRIMARY KEY AUTOINCREMENT, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    cidr TEXT NOT NULL, label TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL, UNIQUE(device_id, cidr));
CREATE INDEX IF NOT EXISTS device_routes_device ON device_routes(device_id);
CREATE TABLE IF NOT EXISTS device_updates (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    allowed INTEGER NOT NULL, target TEXT, generation TEXT, channel TEXT NOT NULL DEFAULT 'release');
CREATE TABLE IF NOT EXISTS device_groups (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL, is_default INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
    UNIQUE(user_id, name COLLATE NOCASE));
CREATE INDEX IF NOT EXISTS device_groups_user ON device_groups(user_id);
CREATE UNIQUE INDEX IF NOT EXISTS device_groups_user_default ON device_groups(user_id) WHERE is_default = 1;
CREATE TABLE IF NOT EXISTS device_group_members (
    group_id INTEGER NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, PRIMARY KEY (group_id, device_id));
CREATE INDEX IF NOT EXISTS device_group_members_device ON device_group_members(device_id);
CREATE TABLE IF NOT EXISTS reg_tokens (
    id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, secret BLOB NOT NULL,
    name TEXT NOT NULL DEFAULT '', group_ids TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    used_at INTEGER);
CREATE TABLE IF NOT EXISTS reg_receipts (
    token_id TEXT PRIMARY KEY REFERENCES reg_tokens(id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, request_hash TEXT NOT NULL, reply TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS acl_rules (
    id INTEGER PRIMARY KEY, src TEXT NOT NULL, dst TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor_id INTEGER, actor TEXT NOT NULL,
    ip TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, details TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_actor ON audit(actor_id);
CREATE TABLE IF NOT EXISTS invites (
    id TEXT PRIMARY KEY, role_id TEXT NOT NULL REFERENCES roles(id), created_by INTEGER,
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_by INTEGER, used_at INTEGER);
CREATE TABLE IF NOT EXISTS identity_sequences (
    kind TEXT PRIMARY KEY, last_id INTEGER NOT NULL CHECK(typeof(last_id) = 'integer'));
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
";

/// Handle to the database.
pub struct Db {
    conn: Mutex<Connection>,
}

/// A role and the permissions it grants (`*` grants all).
#[derive(Clone, Debug, Serialize)]
pub struct Role {
    /// Stable identifier, e.g. `admin`.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Permission names.
    pub permissions: Vec<String>,
}

/// A user account.
#[derive(Clone, Debug, Serialize)]
pub struct User {
    /// Row id.
    pub id: i64,
    /// Login name, unique case-insensitively.
    pub username: String,
    /// Role id.
    pub role: String,
    /// Blocked users cannot sign in and lose their sessions.
    pub disabled: bool,
    /// Whether TOTP is required at sign-in.
    pub totp_enabled: bool,
    /// Creation time.
    pub created_at: i64,
    /// Argon2 PHC string.
    #[serde(skip)]
    pub password_hash: String,
    /// Base32 TOTP secret, also set while enrolment is pending.
    #[serde(skip)]
    pub totp_secret: Option<String>,
}

/// A browser session.
#[derive(Clone, Debug, Serialize)]
pub struct Session {
    /// SHA-256 of the cookie value.
    pub id: String,
    /// Owner.
    pub user_id: i64,
    /// Anti-CSRF token the UI echoes in a header.
    #[serde(skip)]
    pub csrf: String,
    /// False between password and TOTP steps.
    pub mfa_passed: bool,
    /// Creation time.
    pub created_at: i64,
    /// Absolute expiry.
    pub expires_at: i64,
    /// Last request seen.
    pub last_seen_at: i64,
    /// Client address at sign-in.
    pub ip: String,
    /// Client user agent at sign-in.
    pub user_agent: String,
}

/// A personal API token (the secret is shown once and stored hashed).
#[derive(Clone, Debug, Serialize)]
pub struct ApiToken {
    /// Row id.
    pub id: i64,
    /// Owner.
    pub user_id: i64,
    /// Label.
    pub name: String,
    /// Creation time.
    pub created_at: i64,
    /// Last use.
    pub last_used_at: Option<i64>,
}

/// How a device is managed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    /// Runs the Warren agent.
    Agent,
    /// Legacy plain WireGuard config device (disabled at startup).
    Manual,
}

/// A device (node) of the network.
#[derive(Clone, Debug, Serialize)]
#[expect(clippy::struct_excessive_bools, reason = "device row mirrors independent database boolean flags")]
pub struct Device {
    /// Row id.
    pub id: i64,
    /// Owner.
    pub user_id: i64,
    /// Display name.
    pub name: String,
    /// Base64 WireGuard public key.
    pub public_key: String,
    /// Tunnel address.
    pub address: Ipv4Addr,
    /// Agent or legacy manual config.
    pub kind: DeviceKind,
    /// Disabled devices are removed from the hub but kept.
    pub enabled: bool,
    /// Creation time.
    pub created_at: i64,
    /// Reported by the agent.
    pub hostname: String,
    /// Reported by the agent, e.g. `linux-aarch64`.
    pub os: String,
    /// Reported by the agent.
    pub agent_version: String,
    /// Update channel reported by this device.
    #[serde(with = "crate::config::channel_serde")]
    pub update_channel: UpdateChannel,
    /// Reported local update policy. Absent for agents without this feature.
    pub remote_updates: Option<bool>,
    /// Requested release, until the agent reports it or disables updates.
    pub update_target: Option<String>,
    #[serde(skip)]
    pub(crate) update_generation: Option<String>,
    /// Last WireGuard handshake or control-channel contact.
    pub last_seen_at: Option<i64>,
    /// Whether this device has opted in locally to forward configured subnets.
    pub gateway_enabled: bool,
    /// Unique RFC-1123 DNS hostname label for internal device naming.
    pub dns_name: String,
    /// Whether this device has opted in locally to advertise itself as an exit node.
    pub exit_node_enabled: bool,
    /// Whether an administrator or owner has approved this device to act as an exit node.
    pub exit_node_approved: bool,
}

/// Whether a device reporting `os` is eligible to act as a subnet gateway.
///
/// Only Linux and OpenWrt devices are supported. An empty `os` is treated as
/// eligible so routes can be staged before a newly registered device polls for
/// the first time.
#[must_use]
pub fn is_gateway_eligible_os(os: &str) -> bool {
    let lower = os.trim().to_ascii_lowercase();
    lower.is_empty()
        || ["linux", "openwrt"]
            .iter()
            .any(|p| lower == *p || lower.strip_prefix(p).is_some_and(|r| r.starts_with(['-', '/'])))
}

/// Whether `device` is an agent running on a gateway-eligible OS.
#[must_use]
pub fn is_gateway_eligible_device(device: &Device) -> bool {
    device.kind == DeviceKind::Agent && is_gateway_eligible_os(&device.os)
}

/// An external IPv4 subnet configured on a gateway device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeviceRoute {
    /// Row id.
    pub id: i64,
    /// Gateway device id.
    pub device_id: i64,
    /// Canonical IPv4 CIDR prefix, e.g. `192.168.10.0/24`.
    pub cidr: String,
    /// Optional human-readable label.
    pub label: String,
    /// Whether the route is administratively enabled.
    pub enabled: bool,
    /// Creation time.
    pub created_at: i64,
}

fn serialize_nameservers<S: serde::Serializer>(addrs: &[SocketAddrV4], s: S) -> Result<S::Ok, S::Error> {
    addrs.iter().map(|&a| format_nameserver(a)).collect::<Vec<_>>().serialize(s)
}

/// A split DNS forwarding rule stored in the database.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DnsRuleRecord {
    /// Row id.
    pub id: i64,
    /// Normalized domain suffix (lowercase ASCII, no leading or trailing dot).
    pub domain: String,
    /// 1..=4 upstream IPv4 resolvers.
    #[serde(serialize_with = "serialize_nameservers")]
    pub nameservers: Vec<SocketAddrV4>,
    /// Optional human-readable label.
    pub label: String,
    /// Whether the rule is administratively enabled.
    pub enabled: bool,
    /// Creation time.
    pub created_at: i64,
}

/// A named group of one user's devices. Devices sharing a group can reach each other.
#[derive(Clone, Debug, Serialize)]
pub struct DeviceGroup {
    /// Row id.
    pub id: i64,
    /// Owner.
    pub user_id: i64,
    /// Display name, unique per user case-insensitively.
    pub name: String,
    /// Whether newly created devices join this group automatically.
    pub is_default: bool,
    /// Creation time.
    pub created_at: i64,
}

/// A one-time registration token.
#[derive(Clone, Debug)]
pub struct RegTokenRow {
    /// Hex id (public half of the token).
    pub id: String,
    /// User the device will belong to.
    pub user_id: i64,
    /// MAC key.
    pub secret: Vec<u8>,
    /// Suggested device name.
    pub name: String,
    /// Explicit initial groups; `None` assigns the owner's default group.
    pub group_ids: Option<Vec<i64>>,
    /// Expiry.
    pub expires_at: i64,
    /// Set once used.
    pub used_at: Option<i64>,
}

/// Callback used to sign and persist an idempotent registration receipt inside the registration transaction.
pub struct ReceiptSigner<'a> {
    /// SHA-256 hex digest of the canonical registration request.
    pub request_hash: &'a str,
    /// Produces the signed registration response for the newly created device.
    pub sign: &'a dyn Fn(&Device) -> String,
}

/// A symmetric administrator ACL rule.
#[derive(Clone, Debug, Serialize)]
pub struct AclRuleRow {
    /// Row id.
    pub id: i64,
    /// First subject.
    pub src: Subject,
    /// Second subject.
    pub dst: Subject,
    /// Free-form note.
    pub description: String,
    /// Creation time.
    pub created_at: i64,
}

/// An audit log entry.
#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    /// Row id, increasing.
    pub id: i64,
    /// Time.
    pub ts: i64,
    /// Acting user, if any.
    pub actor_id: Option<i64>,
    /// Acting user's name or `system`/`agent`.
    pub actor: String,
    /// Client address.
    pub ip: String,
    /// Action name, e.g. `device.create`.
    pub action: String,
    /// Object acted upon.
    pub target: String,
    /// Extra detail.
    pub details: String,
}

/// An invitation to self-register.
#[derive(Clone, Debug, Serialize)]
pub struct Invite {
    /// SHA-256 of the invite code.
    pub id: String,
    /// Role the new user gets.
    pub role: String,
    /// Creator.
    pub created_by: Option<i64>,
    /// Creation time.
    pub created_at: i64,
    /// Expiry.
    pub expires_at: i64,
    /// Set once used.
    pub used_by: Option<i64>,
}

/// Whether people can create their own accounts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Registration {
    /// Only administrators create accounts.
    #[default]
    Closed,
    /// Anyone with an invite link.
    Invite,
}

/// Settings editable in the admin UI.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Settings {
    /// Self-registration policy.
    pub registration: Registration,
    /// Make TOTP mandatory for every account.
    pub require_2fa: bool,
    /// Session lifetime.
    pub session_ttl_hours: u32,
    /// Default lifetime of device registration tokens.
    pub token_ttl_minutes: u32,
    /// Internal DNS domain for device hostnames; empty disables internal naming.
    pub dns_domain: String,
    /// Optional upstream IPv4 DNS resolvers pushed to clients when using an exit node.
    /// Empty means clients fall back to [`warren_proto::DEFAULT_EXIT_DNS`].
    pub exit_dns: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            registration: Registration::Closed,
            require_2fa: false,
            session_ttl_hours: 168,
            token_ttl_minutes: 60,
            dns_domain: DEFAULT_DNS_DOMAIN.to_string(),
            exit_dns: Vec::new(),
        }
    }
}

fn role_permissions(json: &str) -> DbResult<Vec<String>> {
    serde_json::from_str(json).map_err(|_| DbError::Corrupt("roles.permissions"))
}

fn user_row(r: &Row<'_>) -> rusqlite::Result<User> {
    let (id, username, password_hash, role, disabled, totp_secret, totp_enabled, created_at) = r.try_into()?;
    Ok(User { id, username, role, disabled, totp_enabled, created_at, password_hash, totp_secret })
}

const USER_COLS: &str = "id, username, password_hash, role_id, disabled, totp_secret, totp_enabled, created_at";

fn session_row(r: &Row<'_>) -> rusqlite::Result<Session> {
    let (id, user_id, csrf, mfa_passed, created_at, expires_at, last_seen_at, ip, user_agent) = r.try_into()?;
    Ok(Session { id, user_id, csrf, mfa_passed, created_at, expires_at, last_seen_at, ip, user_agent })
}

const SESSION_COLS: &str = "id, user_id, csrf, mfa_passed, created_at, expires_at, last_seen_at, ip, user_agent";

const DEVICE_SELECT: &str = "SELECT d.id, d.user_id, d.name, d.public_key, d.address, d.kind, d.enabled, d.created_at, \
     d.hostname, d.os, d.agent_version, d.last_seen_at, d.gateway_enabled, d.dns_name, \
     d.exit_node_enabled, d.exit_node_approved, \
     u.allowed, u.target, u.generation, u.channel \
     FROM devices d LEFT JOIN device_updates u ON u.device_id = d.id";

fn device_row(r: &Row<'_>) -> DbResult<Device> {
    let address: String = r.get(4)?;
    let kind = match r.get::<_, String>(5)?.as_str() {
        "agent" => DeviceKind::Agent,
        "manual" => DeviceKind::Manual,
        _ => return Err(DbError::Corrupt("devices.kind")),
    };
    Ok(Device {
        id: r.get(0)?,
        user_id: r.get(1)?,
        name: r.get(2)?,
        public_key: r.get(3)?,
        address: address.parse().map_err(|_| DbError::Corrupt("devices.address"))?,
        kind,
        enabled: r.get(6)?,
        created_at: r.get(7)?,
        hostname: r.get(8)?,
        os: r.get(9)?,
        agent_version: r.get(10)?,
        last_seen_at: r.get(11)?,
        gateway_enabled: r.get(12)?,
        dns_name: r.get(13)?,
        exit_node_enabled: r.get(14)?,
        exit_node_approved: r.get(15)?,
        remote_updates: r.get(16)?,
        update_target: r.get(17)?,
        update_generation: r.get(18)?,
        update_channel: r.get::<_, Option<String>>(19)?.as_deref().and_then(UpdateChannel::parse).unwrap_or_default(),
    })
}

fn read_device(conn: &Connection, id: i64) -> DbResult<Option<Device>> {
    conn.prepare(&format!("{DEVICE_SELECT} WHERE d.id = ?1"))?.query_and_then([id], device_row)?.next().transpose()
}

const ROUTE_COLS: &str = "id, device_id, cidr, label, enabled, created_at";

fn route_row(r: &Row<'_>) -> rusqlite::Result<DeviceRoute> {
    let (id, device_id, cidr, label, enabled, created_at) = r.try_into()?;
    Ok(DeviceRoute { id, device_id, cidr, label, enabled, created_at })
}

const DNS_RULE_COLS: &str = "id, domain, nameservers, label, enabled, created_at";

fn dns_rule_row(r: &Row<'_>) -> DbResult<DnsRuleRecord> {
    let ns_raw: String = r.get(2)?;
    Ok(DnsRuleRecord {
        id: r.get(0)?,
        domain: r.get(1)?,
        nameservers: Db::parse_stored_nameservers(&ns_raw)?,
        label: r.get(3)?,
        enabled: r.get(4)?,
        created_at: r.get(5)?,
    })
}

fn read_dns_rule(conn: &Connection, id: i64) -> DbResult<Option<DnsRuleRecord>> {
    conn.prepare(&format!("SELECT {DNS_RULE_COLS} FROM dns_rules WHERE id = ?1"))?
        .query_and_then([id], dns_rule_row)?
        .next()
        .transpose()
}

const GROUP_COLS: &str = "id, user_id, name, is_default, created_at";

fn group_row(r: &Row<'_>) -> rusqlite::Result<DeviceGroup> {
    let (id, user_id, name, is_default, created_at) = r.try_into()?;
    Ok(DeviceGroup { id, user_id, name, is_default, created_at })
}

fn parse_group_ids(raw: Option<String>) -> DbResult<Option<Vec<i64>>> {
    raw.map(|s| serde_json::from_str(&s).map_err(|_| DbError::Corrupt("reg_tokens.group_ids"))).transpose()
}

// A deletion can leave durable references in audit history, rules and pending enrollment.
// Reserving the id in the insertion transaction also protects in-memory indexes from reuse.
fn next_identity(tx: &Connection, kind: &str) -> DbResult<i64> {
    Ok(tx.query_row(
        "UPDATE identity_sequences SET last_id = last_id + 1 WHERE kind = ?1 RETURNING last_id",
        [kind],
        |r| r.get(0),
    )?)
}

fn initialize_identities(tx: &Connection) -> DbResult<()> {
    // Include the remaining references when opening a database from before sequences existed.
    for (kind, table, historical) in [
        (
            "user",
            "users",
            "SELECT MAX(actor_id) FROM audit UNION ALL SELECT MAX(created_by) FROM invites UNION ALL SELECT MAX(used_by) FROM invites",
        ),
        ("device", "devices", "SELECT 0"),
        (
            "group",
            "device_groups",
            "SELECT MAX(j.value) FROM reg_tokens t, json_each(t.group_ids) j WHERE j.type = 'integer'",
        ),
    ] {
        let sql = format!(
            "INSERT INTO identity_sequences (kind, last_id) SELECT ?1, MAX(id) FROM (
            SELECT 0 AS id UNION ALL SELECT MAX(id) FROM {table} UNION ALL {historical}
            UNION ALL SELECT MAX(CAST(substr(src, length(?1) + 2) AS INTEGER)) FROM acl_rules WHERE src LIKE ?1 || ':%'
            UNION ALL SELECT MAX(CAST(substr(dst, length(?1) + 2) AS INTEGER)) FROM acl_rules WHERE dst LIKE ?1 || ':%'
        ) WHERE true ON CONFLICT(kind) DO UPDATE SET last_id = MAX(last_id, excluded.last_id)"
        );
        tx.execute(&sql, [kind])?;
    }
    Ok(())
}

fn migrate_legacy_acl_rules(tx: &Connection) -> DbResult<()> {
    let has_ports: bool = tx
        .query_row("SELECT 1 FROM pragma_table_info('acl_rules') WHERE name = 'ports'", [], |_| Ok(()))
        .optional()?
        .is_some();
    if !has_ports {
        return Ok(());
    }
    // Fail closed: drop port-scoped and non-reciprocal one-way rules instead of widening them.
    let dropped = tx.execute(
        "DELETE FROM acl_rules WHERE ports != '' OR (src != dst AND NOT EXISTS (
             SELECT 1 FROM acl_rules r2 WHERE r2.src = acl_rules.dst AND r2.dst = acl_rules.src AND r2.ports = ''
         ))",
        [],
    )?;
    if dropped > 0 {
        tracing::warn!(dropped, "dropped legacy port-scoped or one-way ACL rules during migration");
    }
    tx.execute_batch(
        "CREATE TABLE acl_rules_new (id INTEGER PRIMARY KEY, src TEXT NOT NULL, dst TEXT NOT NULL,
             description TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
         INSERT INTO acl_rules_new (id, src, dst, description, created_at)
         SELECT id, src, dst, description, created_at FROM acl_rules WHERE id IN (
             SELECT MIN(id) FROM acl_rules GROUP BY min(src, dst), max(src, dst)
         );
         DROP TABLE acl_rules; ALTER TABLE acl_rules_new RENAME TO acl_rules;",
    )?;
    Ok(())
}

fn insert_user(tx: &Connection, username: &str, password_hash: &str, role: &str, t: i64) -> DbResult<i64> {
    tx.execute(
        "INSERT INTO users (username, password_hash, role_id, created_at, id) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![username, password_hash, role, t, next_identity(tx, "user")?],
    )
    .map_err(conflict)?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO device_groups (user_id, name, is_default, created_at, id) VALUES (?1, ?2, 1, ?3, ?4)",
        params![id, DEFAULT_GROUP_NAME, t, next_identity(tx, "group")?],
    )?;
    Ok(id)
}

fn allocate_unique_dns_name_from_set(name: &str, used: &mut HashSet<String>) -> String {
    let base = slugify_dns_label(name);
    if used.insert(base.clone()) {
        return base;
    }
    let mut suffix_num: u64 = 2;
    loop {
        let suffix = format!("-{suffix_num}");
        let max_base = 63usize.saturating_sub(suffix.len());
        let prefix = base[..base.len().min(max_base)].trim_end_matches('-');
        let prefix = if prefix.is_empty() { "device" } else { prefix };
        let candidate = format!("{prefix}{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix_num += 1;
    }
}

fn allocate_unique_dns_name(tx: &Connection, name: &str) -> DbResult<String> {
    let existing = collect(tx, "SELECT dns_name FROM devices WHERE dns_name != ''", [], |r| {
        r.get::<_, String>(0).map_err(DbError::from)
    })?;
    let mut used: HashSet<String> = existing.into_iter().map(|s| s.to_ascii_lowercase()).collect();
    Ok(allocate_unique_dns_name_from_set(name, &mut used))
}

fn insert_device(
    tx: &Connection,
    user: i64,
    name: &str,
    public_key: &str,
    address: Ipv4Addr,
    at: i64,
) -> DbResult<i64> {
    let dns_name = allocate_unique_dns_name(tx, name)?;
    tx.execute(
        "INSERT INTO devices (user_id, name, public_key, address, kind, created_at, id, dns_name) VALUES (?1, ?2, ?3, ?4, 'agent', ?5, ?6, ?7)",
        params![user, name, public_key, address.to_string(), at, next_identity(tx, "device")?, dns_name],
    )
    .map_err(conflict)?;
    Ok(tx.last_insert_rowid())
}

fn check_user_groups(tx: &Connection, user_id: i64, group_ids: &[i64]) -> DbResult<()> {
    check_owners(tx, user_id, group_ids, "device_groups", "no such group")
}

fn check_user_devices(tx: &Connection, user_id: i64, device_ids: &[i64]) -> DbResult<()> {
    check_owners(tx, user_id, device_ids, "devices", "no such device")
}

fn check_owners(tx: &Connection, user: i64, ids: &[i64], table: &str, missing: &'static str) -> DbResult<()> {
    let query = format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE id = ?1 AND user_id = ?2)");
    for &id in ids {
        let exists: bool = tx.query_row(&query, [id, user], |r| r.get(0))?;
        if !exists {
            return Err(DbError::Invalid(missing));
        }
    }
    Ok(())
}

fn check_active_route_overlap(
    tx: &Connection,
    candidate: Ipv4Cidr,
    exclude_route_id: Option<i64>,
    exclude_device_id: Option<i64>,
) -> DbResult<()> {
    let rows = collect(
        tx,
        "SELECT r.id, r.cidr, d.id, d.user_id, d.name FROM device_routes r
         JOIN devices d ON d.id = r.device_id WHERE r.enabled = 1 AND d.enabled = 1 ORDER BY r.id",
        [],
        |r| Ok::<(i64, String, i64, i64, String), DbError>(r.try_into()?),
    )?;
    for (route_id, cidr, device_id, device_user_id, device_name) in rows {
        if exclude_route_id == Some(route_id) || exclude_device_id == Some(device_id) {
            continue;
        }
        let existing = Ipv4Cidr::parse_subnet(&cidr).map_err(|_| DbError::Corrupt("device_routes.cidr"))?;
        if candidate.overlaps(existing) {
            return Err(DbError::RouteOverlap { cidr, device_id, device_user_id, device_name });
        }
    }
    Ok(())
}

fn add_group_members(tx: &Connection, group: i64, devices: &[i64]) -> DbResult<()> {
    for &device in devices {
        tx.execute(
            "INSERT OR IGNORE INTO device_group_members (group_id, device_id) VALUES (?1, ?2)",
            [group, device],
        )?;
    }
    Ok(())
}

fn attach_device_groups(tx: &Connection, user_id: i64, device_id: i64, group_ids: Option<&[i64]>) -> DbResult<()> {
    match group_ids {
        None => {
            tx.execute(
                "INSERT OR IGNORE INTO device_group_members (group_id, device_id)
                 SELECT id, ?2 FROM device_groups WHERE user_id = ?1 AND is_default = 1",
                params![user_id, device_id],
            )?;
        }
        Some(ids) => {
            for &gid in ids {
                tx.execute(
                    "INSERT OR IGNORE INTO device_group_members (group_id, device_id)
                     SELECT id, ?2 FROM device_groups WHERE user_id = ?1 AND id = ?3",
                    params![user_id, device_id, gid],
                )?;
            }
        }
    }
    Ok(())
}

/// Runs a query whose row conversion may also report corrupt application data.
fn collect<T>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    map: impl FnMut(&Row<'_>) -> DbResult<T>,
) -> DbResult<Vec<T>> {
    conn.prepare(sql)?.query_and_then(params, map)?.collect()
}

// Single reads and a complete snapshot use the same queries. Declaring a source here
// also includes it in the transaction, so the two read paths cannot drift apart.
macro_rules! snapshot_queries {
    ($(#[doc = $doc:literal] $name:ident : $ty:ty = $read:ident;)*) => {
        pub(crate) struct SnapshotRows { $(pub(crate) $name: $ty,)* }

        impl Db {
            $(#[doc = $doc]
            ///
            /// # Errors
            /// On database failure or corrupt stored data.
            pub fn $name(&self) -> DbResult<$ty> {
                Self::$read(&self.c())
            })*

            pub(crate) fn snapshot_rows(&self) -> DbResult<SnapshotRows> {
                self.transaction(|tx| Ok(SnapshotRows { $($name: Self::$read(tx)?,)* }))
            }
        }
    };
}

snapshot_queries! {
    /// All users ordered by name.
    users: Vec<User> = read_users;
    /// All roles.
    roles: Vec<Role> = read_roles;
    /// All devices.
    devices: Vec<Device> = read_devices;
    /// All configured subnet routes across devices.
    all_device_routes: Vec<DeviceRoute> = read_all_device_routes;
    /// All device groups.
    device_groups: Vec<DeviceGroup> = read_device_groups;
    /// All (group, device) memberships ordered by ID.
    device_group_members: Vec<(i64, i64)> = read_device_group_members;
    /// All administrative ACL rules.
    acl_rules: Vec<AclRuleRow> = read_acl_rules;
    /// All configured split DNS rules ordered by domain.
    dns_rules: Vec<DnsRuleRecord> = read_dns_rules;
    /// Current settings, including defaults for unset values.
    settings: Settings = read_settings;
    /// Server update channel override, when configured.
    server_update_channel: Option<UpdateChannel> = read_server_update_channel;
}

impl Db {
    /// Opens (creating if needed) the database and applies the schema.
    ///
    /// # Errors
    /// When the file cannot be opened or the schema cannot be applied.
    pub fn open(path: &Path) -> DbResult<Db> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    /// An in-memory database, for tests.
    ///
    /// # Errors
    /// When the schema cannot be applied.
    pub fn memory() -> DbResult<Db> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> DbResult<Db> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        // Keep the page cache small: this runs on 512 MB VPSes.
        conn.pragma_update(None, "cache_size", -2000)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let had_device_groups: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'device_groups')",
            [],
            |row| row.get(0),
        )?;
        tx.execute_batch(SCHEMA)?;
        for (table, column, definition) in [
            ("device_updates", "generation", "TEXT"),
            ("device_updates", "channel", "TEXT NOT NULL DEFAULT 'release'"),
            ("reg_tokens", "group_ids", "TEXT"),
            ("devices", "gateway_enabled", "INTEGER NOT NULL DEFAULT 0"),
            ("devices", "dns_name", "TEXT NOT NULL DEFAULT ''"),
            ("devices", "exit_node_enabled", "INTEGER NOT NULL DEFAULT 0"),
            ("devices", "exit_node_approved", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
                [table, column],
                |r| r.get(0),
            )?;
            if !exists {
                tx.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"), [])?;
            }
        }
        let device_names = collect(&tx, "SELECT id, name, dns_name FROM devices ORDER BY id ASC", [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        let mut used_dns_names: HashSet<String> = device_names
            .iter()
            .filter(|(_, _, dns)| !dns.is_empty())
            .map(|(_, _, dns)| dns.to_ascii_lowercase())
            .collect();
        for (id, name, dns_name) in device_names {
            if dns_name.is_empty() {
                let allocated = allocate_unique_dns_name_from_set(&name, &mut used_dns_names);
                tx.execute("UPDATE devices SET dns_name = ?1 WHERE id = ?2", params![allocated, id])?;
            }
        }
        tx.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_dns_name ON devices(dns_name) WHERE dns_name != '';",
        )?;
        if !had_device_groups {
            let t = now();
            tx.execute(
                "INSERT INTO device_groups (user_id, name, is_default, created_at)
                 SELECT id, ?1, 1, ?2 FROM users",
                params![DEFAULT_GROUP_NAME, t],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO device_group_members (group_id, device_id)
                 SELECT g.id, d.id FROM devices d
                 JOIN device_groups g ON g.user_id = d.user_id AND g.is_default = 1",
                [],
            )?;
        }
        tx.execute_batch(
            "DROP TABLE IF EXISTS device_e2ee;
             DROP TABLE IF EXISTS resource_grants;
             DROP TABLE IF EXISTS resources;
             UPDATE devices SET enabled = 0 WHERE kind = 'manual';",
        )?;
        migrate_legacy_acl_rules(&tx)?;
        let roles = collect(&tx, "SELECT id, permissions FROM roles", [], |r| {
            Ok((r.get::<_, String>(0)?, role_permissions(&r.get::<_, String>(1)?)?))
        })?;
        for (id, mut perms) in roles {
            let len = perms.len();
            perms.retain(|p| p != "resources.all");
            if perms.len() != len {
                let permissions = serde_json::to_string(&perms).map_err(|_| DbError::Corrupt("roles.permissions"))?;
                tx.execute("UPDATE roles SET permissions = ?1 WHERE id = ?2", params![permissions, id])?;
            }
        }
        initialize_identities(&tx)?;
        tx.commit()?;
        Ok(Db { conn: Mutex::new(conn) })
    }

    fn c(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock cannot leave SQLite inconsistent
        // (statements are atomic), so a poisoned lock is safe to reuse.
        self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn with_tx<T>(&self, behavior: TransactionBehavior, body: impl FnOnce(&Connection) -> DbResult<T>) -> DbResult<T> {
        let mut conn = self.c();
        let tx = conn.transaction_with_behavior(behavior)?;
        let result = body(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    fn transaction<T>(&self, body: impl FnOnce(&Connection) -> DbResult<T>) -> DbResult<T> {
        self.with_tx(TransactionBehavior::Deferred, body)
    }

    fn immediate_transaction<T>(&self, body: impl FnOnce(&Connection) -> DbResult<T>) -> DbResult<T> {
        self.with_tx(TransactionBehavior::Immediate, body)
    }

    // ---- roles and users ----

    fn read_roles(c: &Connection) -> DbResult<Vec<Role>> {
        collect(c, "SELECT id, name, permissions FROM roles ORDER BY id", [], |r| {
            let json: String = r.get(2)?;
            Ok(Role { id: r.get(0)?, name: r.get(1)?, permissions: role_permissions(&json)? })
        })
    }

    /// Number of user accounts.
    ///
    /// # Errors
    /// On database failure.
    pub fn user_count(&self) -> DbResult<i64> {
        Ok(self.c().query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?)
    }

    /// Creates a user and their editable default device group.
    ///
    /// # Errors
    /// [`DbError::Conflict`] if the name is taken.
    pub fn create_user(&self, username: &str, password_hash: &str, role: &str) -> DbResult<User> {
        self.transaction(|tx| {
            let t = now();
            let id = insert_user(tx, username, password_hash, role, t)?;
            let user = tx.query_row(&format!("SELECT {USER_COLS} FROM users WHERE id = ?1"), [id], user_row)?;
            Ok(user)
        })
    }

    /// Looks a user up by id.
    ///
    /// # Errors
    /// On database failure.
    pub fn user(&self, id: i64) -> DbResult<Option<User>> {
        Ok(self.c().query_row(&format!("SELECT {USER_COLS} FROM users WHERE id = ?1"), [id], user_row).optional()?)
    }

    /// Looks a user up by name, case-insensitively.
    ///
    /// # Errors
    /// On database failure.
    pub fn user_by_name(&self, name: &str) -> DbResult<Option<User>> {
        Ok(self
            .c()
            .query_row(&format!("SELECT {USER_COLS} FROM users WHERE username = ?1"), [name], user_row)
            .optional()?)
    }

    fn read_users(c: &Connection) -> DbResult<Vec<User>> {
        collect(c, &format!("SELECT {USER_COLS} FROM users ORDER BY username"), [], |r| Ok(user_row(r)?))
    }

    /// Changes role and/or blocked state.
    ///
    /// # Errors
    /// On database failure, e.g. an unknown role.
    pub fn update_user(&self, id: i64, role: Option<&str>, disabled: Option<bool>) -> DbResult<()> {
        self.transaction(|tx| {
            if let Some(role) = role {
                tx.execute("UPDATE users SET role_id = ?1 WHERE id = ?2", params![role, id])?;
            }
            if let Some(d) = disabled {
                tx.execute("UPDATE users SET disabled = ?1 WHERE id = ?2", params![d, id])?;
                if d {
                    tx.execute("DELETE FROM sessions WHERE user_id = ?1", [id])?;
                    tx.execute("DELETE FROM api_tokens WHERE user_id = ?1", [id])?;
                }
            }
            Ok(())
        })
    }

    /// Replaces a password hash and signs the user out everywhere.
    ///
    /// # Errors
    /// On database failure.
    pub fn set_password(&self, id: i64, hash: &str) -> DbResult<()> {
        self.transaction(|tx| {
            tx.execute("UPDATE users SET password_hash = ?1 WHERE id = ?2", params![hash, id])?;
            tx.execute("DELETE FROM sessions WHERE user_id = ?1", [id])?;
            Ok(())
        })
    }

    /// Stores a TOTP secret and whether it is active.
    ///
    /// # Errors
    /// On database failure.
    pub fn set_totp(&self, id: i64, secret: Option<&str>, enabled: bool) -> DbResult<()> {
        self.c().execute(
            "UPDATE users SET totp_secret = ?1, totp_enabled = ?2 WHERE id = ?3",
            params![secret, enabled, id],
        )?;
        Ok(())
    }

    /// Deletes a user with their devices, sessions and tokens.
    ///
    /// # Errors
    /// On database failure.
    pub fn delete_user(&self, id: i64) -> DbResult<bool> {
        Ok(self.c().execute("DELETE FROM users WHERE id = ?1", [id])? > 0)
    }

    // ---- sessions and API tokens ----

    /// Records a new session.
    ///
    /// # Errors
    /// On database failure.
    pub fn create_session(&self, s: &Session) -> DbResult<()> {
        self.c().execute(
            &format!("INSERT INTO sessions ({SESSION_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"),
            params![
                s.id,
                s.user_id,
                s.csrf,
                s.mfa_passed,
                s.created_at,
                s.expires_at,
                s.last_seen_at,
                s.ip,
                s.user_agent
            ],
        )?;
        Ok(())
    }

    /// A live (unexpired) session by id.
    ///
    /// # Errors
    /// On database failure.
    pub fn session(&self, id: &str) -> DbResult<Option<Session>> {
        Ok(self
            .c()
            .query_row(
                &format!("SELECT {SESSION_COLS} FROM sessions WHERE id = ?1 AND expires_at > ?2"),
                params![id, now()],
                session_row,
            )
            .optional()?)
    }

    /// Marks the TOTP step done.
    ///
    /// # Errors
    /// On database failure.
    pub fn pass_mfa(&self, id: &str) -> DbResult<()> {
        self.c().execute("UPDATE sessions SET mfa_passed = 1 WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Updates the last-seen time.
    ///
    /// # Errors
    /// On database failure.
    pub fn touch_session(&self, id: &str) -> DbResult<()> {
        self.c().execute("UPDATE sessions SET last_seen_at = ?1 WHERE id = ?2", params![now(), id])?;
        Ok(())
    }

    /// A user's live sessions, newest first.
    ///
    /// # Errors
    /// On database failure.
    pub fn sessions_of(&self, user: i64) -> DbResult<Vec<Session>> {
        collect(
            &self.c(),
            &format!(
                "SELECT {SESSION_COLS} FROM sessions WHERE user_id = ?1 AND expires_at > ?2 ORDER BY created_at DESC"
            ),
            params![user, now()],
            |r| Ok(session_row(r)?),
        )
    }

    /// Deletes one of a user's sessions.
    ///
    /// # Errors
    /// On database failure.
    pub fn delete_session(&self, user: i64, id: &str) -> DbResult<bool> {
        Ok(self.c().execute("DELETE FROM sessions WHERE id = ?1 AND user_id = ?2", params![id, user])? > 0)
    }

    /// Deletes all of a user's sessions.
    ///
    /// # Errors
    /// On database failure.
    pub fn delete_sessions_of(&self, user: i64) -> DbResult<()> {
        self.c().execute("DELETE FROM sessions WHERE user_id = ?1", [user])?;
        Ok(())
    }

    /// Creates an API token from its hash.
    ///
    /// # Errors
    /// On database failure.
    pub fn create_api_token(&self, user: i64, name: &str, hash: &str) -> DbResult<ApiToken> {
        let c = self.c();
        let created_at = now();
        c.execute(
            "INSERT INTO api_tokens (user_id, name, token_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![user, name, hash, created_at],
        )?;
        Ok(ApiToken { id: c.last_insert_rowid(), user_id: user, name: name.into(), created_at, last_used_at: None })
    }

    /// Finds the owner of an API token by its hash and records the use.
    ///
    /// # Errors
    /// On database failure.
    pub fn use_api_token(&self, hash: &str) -> DbResult<Option<i64>> {
        let c = self.c();
        let user =
            c.query_row("SELECT user_id FROM api_tokens WHERE token_hash = ?1", [hash], |r| r.get(0)).optional()?;
        if user.is_some() {
            c.execute("UPDATE api_tokens SET last_used_at = ?1 WHERE token_hash = ?2", params![now(), hash])?;
        }
        Ok(user)
    }

    /// A user's API tokens.
    ///
    /// # Errors
    /// On database failure.
    pub fn api_tokens_of(&self, user: i64) -> DbResult<Vec<ApiToken>> {
        collect(
            &self.c(),
            "SELECT id, user_id, name, created_at, last_used_at FROM api_tokens WHERE user_id = ?1 ORDER BY id",
            [user],
            |r| {
                let (id, user_id, name, created_at, last_used_at) = r.try_into()?;
                Ok(ApiToken { id, user_id, name, created_at, last_used_at })
            },
        )
    }

    /// Deletes one of a user's API tokens.
    ///
    /// # Errors
    /// On database failure.
    pub fn delete_api_token(&self, user: i64, id: i64) -> DbResult<bool> {
        Ok(self.c().execute("DELETE FROM api_tokens WHERE id = ?1 AND user_id = ?2", params![id, user])? > 0)
    }

    // ---- devices ----

    fn read_devices(c: &Connection) -> DbResult<Vec<Device>> {
        collect(c, &format!("{DEVICE_SELECT} ORDER BY d.id"), [], device_row)
    }

    /// A device by id.
    ///
    /// # Errors
    /// On database failure.
    pub fn device(&self, id: i64) -> DbResult<Option<Device>> {
        read_device(&self.c(), id)
    }

    /// Creates an agent device and adds it to the owner's default group if one exists.
    ///
    /// # Errors
    /// [`DbError::Conflict`] if the key or address is taken.
    pub fn create_device(&self, user: i64, name: &str, public_key: &str, address: Ipv4Addr) -> DbResult<i64> {
        self.immediate_transaction(|tx| {
            let id = insert_device(tx, user, name, public_key, address, now())?;
            attach_device_groups(tx, user, id, None)?;
            Ok(id)
        })
    }

    /// Atomically updates any combination of a device's name, DNS label, enabled state,
    /// exit-node approval, and group memberships.
    ///
    /// # Errors
    /// [`DbError::Invalid`] on invalid DNS label, unknown group, enabling a legacy manual device,
    /// or approving an ineligible device as an exit node;
    /// [`DbError::DnsNameConflict`] if another device already uses `dns_name`;
    /// [`DbError::RouteOverlap`] or [`DbError::OverlayConflict`] if enabling conflicts with active routes or `overlay`.
    #[expect(clippy::too_many_arguments, reason = "atomic device update across independent optional fields")]
    pub fn edit_device(
        &self,
        id: i64,
        name: Option<&str>,
        dns_name: Option<&str>,
        enabled: Option<bool>,
        exit_node_approved: Option<bool>,
        groups: Option<(i64, &[i64])>,
        overlay: Option<Ipv4Cidr>,
    ) -> DbResult<()> {
        let normalized_dns_name = dns_name
            .map(|raw| {
                normalize_dns_label(raw).ok_or(DbError::Invalid(
                    "DNS name must be 1–63 lowercase letters, digits, or hyphens, starting and ending with a letter or digit",
                ))
            })
            .transpose()?;
        self.immediate_transaction(|tx| {
            if let Some((owner, ids)) = groups {
                check_user_devices(tx, owner, &[id])?;
                check_user_groups(tx, owner, ids)?;
                tx.execute("DELETE FROM device_group_members WHERE device_id = ?1", [id])?;
                attach_device_groups(tx, owner, id, Some(ids))?;
            }
            if let Some(n) = name {
                tx.execute("UPDATE devices SET name = ?1 WHERE id = ?2", params![n, id])?;
            }
            if let Some(ref dns) = normalized_dns_name {
                let taken: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM devices WHERE dns_name = ?1 AND id != ?2)",
                    params![dns, id],
                    |r| r.get(0),
                )?;
                if taken {
                    return Err(DbError::DnsNameConflict);
                }
                tx.execute("UPDATE devices SET dns_name = ?1 WHERE id = ?2", params![dns, id]).map_err(|e| {
                    match conflict(e) {
                        DbError::Conflict => DbError::DnsNameConflict,
                        other => other,
                    }
                })?;
            }
            if let Some(approved) = exit_node_approved {
                if approved {
                    let row: Option<(String, String)> = tx
                        .query_row("SELECT kind, os FROM devices WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
                        .optional()?;
                    if let Some((kind, os)) = row
                        && (kind != "agent" || !is_gateway_eligible_os(&os))
                    {
                        return Err(DbError::Invalid("Only Linux and OpenWrt devices can act as exit nodes."));
                    }
                }
                tx.execute("UPDATE devices SET exit_node_approved = ?1 WHERE id = ?2", params![approved, id])?;
            }
            if let Some(e) = enabled {
                if e {
                    let row: Option<(String, i64, String, bool)> = tx
                        .query_row("SELECT kind, user_id, name, enabled FROM devices WHERE id = ?1", [id], |r| {
                            r.try_into()
                        })
                        .optional()?;
                    if let Some((kind, user_id, dev_name, was_enabled)) = row {
                        if kind == "manual" {
                            return Err(DbError::Invalid("legacy manual devices cannot be enabled"));
                        }
                        if !was_enabled {
                            let routes = collect(
                                tx,
                                "SELECT id, cidr FROM device_routes WHERE device_id = ?1 AND enabled = 1 ORDER BY id",
                                [id],
                                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                            )?;
                            let mut seen: Vec<(Ipv4Cidr, String)> = Vec::with_capacity(routes.len());
                            for (route_id, cidr_str) in routes {
                                let parsed = Ipv4Cidr::parse_subnet(&cidr_str)
                                    .map_err(|_| DbError::Corrupt("device_routes.cidr"))?;
                                if overlay.is_some_and(|ov| parsed.overlaps(ov)) {
                                    return Err(DbError::OverlayConflict);
                                }
                                if let Some((_, prev_cidr)) = seen.iter().find(|(c, _)| parsed.overlaps(*c)) {
                                    return Err(DbError::RouteOverlap {
                                        cidr: prev_cidr.clone(),
                                        device_id: id,
                                        device_user_id: user_id,
                                        device_name: dev_name.clone(),
                                    });
                                }
                                check_active_route_overlap(tx, parsed, Some(route_id), Some(id))?;
                                seen.push((parsed, cidr_str));
                            }
                        }
                    }
                }
                tx.execute("UPDATE devices SET enabled = ?1 WHERE id = ?2", params![e, id])?;
            }
            Ok(())
        })
    }

    /// Records what the agent reports about itself.
    ///
    /// Returns `true` when the device's `gateway_enabled`, `exit_node_enabled`,
    /// or gateway OS eligibility changed.
    ///
    /// # Errors
    /// On database failure.
    #[expect(clippy::too_many_arguments, reason = "records all agent poll metadata atomically in one transaction")]
    pub fn device_report(
        &self,
        id: i64,
        hostname: &str,
        os: &str,
        version: &str,
        remote_updates: Option<(bool, Option<&str>)>,
        update_channel: Option<UpdateChannel>,
        gateway_enabled: bool,
        exit_node_enabled: bool,
    ) -> DbResult<bool> {
        self.transaction(|tx| {
            let previous: Option<(String, bool, bool)> = tx
                .query_row("SELECT os, gateway_enabled, exit_node_enabled FROM devices WHERE id = ?1", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .optional()?;
            let Some((previous_os, previous_gateway, previous_exit_node)) = previous else {
                return Ok(false);
            };
            let eligible = is_gateway_eligible_os(os);
            let gateway_enabled = gateway_enabled && eligible;
            let exit_node_enabled = exit_node_enabled && eligible;
            tx.execute(
                "UPDATE devices SET hostname = ?1, os = ?2, agent_version = ?3, last_seen_at = ?4, \
                 gateway_enabled = ?5, exit_node_enabled = ?6 WHERE id = ?7",
                params![hostname, os, version, now(), gateway_enabled, exit_node_enabled, id],
            )?;
            if let Some((allowed, generation)) = remote_updates {
                let channel = update_channel.unwrap_or_default();
                // A queued target belongs to this channel and consent generation.
                // SQLite IS treats two missing generations as equal for legacy agents.
                tx.execute(
                    "INSERT INTO device_updates (device_id, allowed, generation, channel) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(device_id) DO UPDATE SET allowed = ?2, generation = ?3, channel = ?4,
                 target = CASE WHEN ?2 AND generation IS ?3 AND channel = ?4 THEN target ELSE NULL END",
                    params![id, allowed, generation, channel.as_str()],
                )?;
                if let Some(target) = Self::read_update_target(tx, id, generation)?
                    && !warren_proto::is_update_available(channel, &target, version)
                {
                    tx.execute("UPDATE device_updates SET target = NULL WHERE device_id = ?1", [id])?;
                }
            } else {
                tx.execute("DELETE FROM device_updates WHERE device_id = ?1", [id])?;
            }
            Ok(previous_gateway != gateway_enabled
                || previous_exit_node != exit_node_enabled
                || is_gateway_eligible_os(&previous_os) != eligible)
        })
    }

    /// Updates only the device's local gateway opt-in state.
    ///
    /// Returns `true` when the stored value changed.
    ///
    /// # Errors
    /// On database failure.
    pub fn set_device_gateway_enabled(&self, id: i64, gateway_enabled: bool) -> DbResult<bool> {
        self.transaction(|tx| {
            let previous: Option<(String, bool)> = tx
                .query_row("SELECT os, gateway_enabled FROM devices WHERE id = ?1", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let Some((os, previous)) = previous else {
                return Ok(false);
            };
            let gateway_enabled = gateway_enabled && is_gateway_eligible_os(&os);
            if previous == gateway_enabled {
                return Ok(false);
            }
            tx.execute("UPDATE devices SET gateway_enabled = ?1 WHERE id = ?2", params![gateway_enabled, id])?;
            Ok(true)
        })
    }

    /// Updates only the device's local exit-node opt-in state.
    ///
    /// Returns `true` when the stored value changed.
    ///
    /// # Errors
    /// On database failure.
    pub fn set_device_exit_node_enabled(&self, id: i64, exit_node_enabled: bool) -> DbResult<bool> {
        self.transaction(|tx| {
            let previous: Option<(String, bool)> = tx
                .query_row("SELECT os, exit_node_enabled FROM devices WHERE id = ?1", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let Some((os, previous)) = previous else {
                return Ok(false);
            };
            let exit_node_enabled = exit_node_enabled && is_gateway_eligible_os(&os);
            if previous == exit_node_enabled {
                return Ok(false);
            }
            tx.execute("UPDATE devices SET exit_node_enabled = ?1 WHERE id = ?2", params![exit_node_enabled, id])?;
            Ok(true)
        })
    }

    // ---- device subnet routes ----

    fn read_all_device_routes(c: &Connection) -> DbResult<Vec<DeviceRoute>> {
        collect(c, &format!("SELECT {ROUTE_COLS} FROM device_routes ORDER BY device_id, id"), [], |r| Ok(route_row(r)?))
    }

    /// All configured subnet routes for one device, sorted canonically by CIDR then id.
    ///
    /// # Errors
    /// On database failure.
    pub fn device_routes(&self, device_id: i64) -> DbResult<Vec<DeviceRoute>> {
        let mut routes = collect(
            &self.c(),
            &format!("SELECT {ROUTE_COLS} FROM device_routes WHERE device_id = ?1 ORDER BY id"),
            [device_id],
            |r| Ok(route_row(r)?),
        )?;
        routes.sort_by_key(|r| (r.cidr.parse::<Ipv4Cidr>().ok(), r.id));
        Ok(routes)
    }

    /// One configured subnet route by device id and route id.
    ///
    /// # Errors
    /// On database failure.
    pub fn device_route(&self, device_id: i64, route_id: i64) -> DbResult<Option<DeviceRoute>> {
        Ok(self
            .c()
            .query_row(
                &format!("SELECT {ROUTE_COLS} FROM device_routes WHERE id = ?1 AND device_id = ?2"),
                params![route_id, device_id],
                route_row,
            )
            .optional()?)
    }

    /// Creates a subnet route on `device_id` inside an `IMMEDIATE` transaction.
    ///
    /// # Errors
    /// [`DbError::Invalid`] on malformed CIDR, reserved/overlay overlap, bad label, or missing device;
    /// [`DbError::Conflict`] on duplicate `(device_id, cidr)`;
    /// [`DbError::RouteOverlap`] if enabled on an enabled device and overlapping an active route.
    pub fn create_device_route(
        &self,
        device_id: i64,
        cidr: &str,
        label: &str,
        enabled: bool,
        overlay: Ipv4Cidr,
    ) -> DbResult<DeviceRoute> {
        let parsed = Ipv4Cidr::parse_subnet(cidr).map_err(DbError::Invalid)?;
        if parsed.overlaps(overlay) {
            return Err(DbError::Invalid("subnet overlaps the Warren overlay network"));
        }
        let clean_label = sanitize_route_label(label).map_err(DbError::Invalid)?;
        let canonical = parsed.to_string();
        self.immediate_transaction(|tx| {
            let device_enabled: Option<bool> =
                tx.query_row("SELECT enabled FROM devices WHERE id = ?1", [device_id], |r| r.get(0)).optional()?;
            let Some(device_enabled) = device_enabled else {
                return Err(DbError::Invalid("no such device"));
            };
            let duplicate: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_routes WHERE device_id = ?1 AND cidr = ?2)",
                params![device_id, &canonical],
                |r| r.get(0),
            )?;
            if duplicate {
                return Err(DbError::Conflict);
            }
            if enabled && device_enabled {
                check_active_route_overlap(tx, parsed, None, None)?;
            }
            let created_at = now();
            tx.execute(
                "INSERT INTO device_routes (device_id, cidr, label, enabled, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![device_id, &canonical, &clean_label, enabled, created_at],
            )
            .map_err(conflict)?;
            let id = tx.last_insert_rowid();
            Ok(DeviceRoute { id, device_id, cidr: canonical, label: clean_label, enabled, created_at })
        })
    }

    /// Updates a subnet route's label and/or enabled state inside an `IMMEDIATE` transaction.
    ///
    /// # Errors
    /// [`DbError::Invalid`] on bad label;
    /// [`DbError::OverlayConflict`] or [`DbError::RouteOverlap`] when enabling conflicts.
    pub fn update_device_route(
        &self,
        device_id: i64,
        route_id: i64,
        label: Option<&str>,
        enabled: Option<bool>,
        overlay: Ipv4Cidr,
    ) -> DbResult<Option<DeviceRoute>> {
        let clean_label = label.map(sanitize_route_label).transpose().map_err(DbError::Invalid)?;
        self.immediate_transaction(|tx| {
            let existing: Option<(DeviceRoute, bool)> = tx
                .query_row(
                    "SELECT r.id, r.device_id, r.cidr, r.label, r.enabled, r.created_at, d.enabled
                     FROM device_routes r JOIN devices d ON d.id = r.device_id
                     WHERE r.id = ?1 AND r.device_id = ?2",
                    params![route_id, device_id],
                    |r| Ok((route_row(r)?, r.get(6)?)),
                )
                .optional()?;
            let Some((mut route, device_enabled)) = existing else {
                return Ok(None);
            };
            if let Some(new_enabled) = enabled {
                if new_enabled && !route.enabled {
                    let parsed =
                        Ipv4Cidr::parse_subnet(&route.cidr).map_err(|_| DbError::Corrupt("device_routes.cidr"))?;
                    if parsed.overlaps(overlay) {
                        return Err(DbError::OverlayConflict);
                    }
                    if device_enabled {
                        check_active_route_overlap(tx, parsed, Some(route_id), None)?;
                    }
                }
                route.enabled = new_enabled;
            }
            if let Some(new_label) = clean_label {
                route.label = new_label;
            }
            tx.execute(
                "UPDATE device_routes SET label = ?1, enabled = ?2 WHERE id = ?3 AND device_id = ?4",
                params![&route.label, route.enabled, route_id, device_id],
            )?;
            Ok(Some(route))
        })
    }

    /// Deletes a subnet route inside an `IMMEDIATE` transaction.
    ///
    /// # Errors
    /// On database failure.
    pub fn delete_device_route(&self, device_id: i64, route_id: i64) -> DbResult<bool> {
        self.immediate_transaction(|tx| {
            Ok(tx
                .execute("DELETE FROM device_routes WHERE id = ?1 AND device_id = ?2", params![route_id, device_id])?
                > 0)
        })
    }

    fn read_update_target(conn: &Connection, id: i64, generation: Option<&str>) -> DbResult<Option<String>> {
        Ok(conn
            .query_row(
                "SELECT target FROM device_updates
                 WHERE device_id = ?1 AND allowed AND generation IS ?2 AND target IS NOT NULL",
                params![id, generation],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The release requested for an opted-in device.
    ///
    /// # Errors
    /// On database failure.
    pub fn agent_update_target(&self, id: i64, generation: Option<&str>) -> DbResult<Option<String>> {
        Self::read_update_target(&self.c(), id, generation)
    }

    /// Queues a release if the device still reports the version and consent seen by the caller.
    ///
    /// # Errors
    /// On database failure.
    pub(crate) fn request_agent_update(&self, device: &Device, target: &str) -> DbResult<UpdateRequest> {
        let id = device.id;
        self.immediate_transaction(|tx| {
            let queued = tx
                .query_row(
                    "SELECT u.target FROM device_updates u JOIN devices d ON d.id = u.device_id
                     WHERE d.id = ?1 AND d.enabled AND d.kind = 'agent' AND d.agent_version = ?2 AND u.allowed
                     AND u.generation IS ?3 AND u.channel = ?4",
                    params![id, device.agent_version, device.update_generation, device.update_channel.as_str()],
                    |row| row.get::<_, Option<String>>(0),
                )
                .optional()?;
            Ok(match queued {
                Some(existing) if existing.as_deref() == Some(target) => UpdateRequest::AlreadyQueued,
                Some(_) => {
                    tx.execute("UPDATE device_updates SET target = ?2 WHERE device_id = ?1", params![id, target])?;
                    UpdateRequest::Queued
                }
                None => UpdateRequest::DeviceChanged,
            })
        })
    }

    /// Records a sighting (handshake).
    ///
    /// # Errors
    /// On database failure.
    pub fn device_seen(&self, id: i64, at: i64) -> DbResult<()> {
        self.c().execute(
            "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2 AND (last_seen_at IS NULL OR last_seen_at < ?1)",
            params![at, id],
        )?;
        Ok(())
    }

    /// Deletes a device.
    ///
    /// # Errors
    /// On database failure.
    pub fn delete_device(&self, id: i64) -> DbResult<bool> {
        Ok(self.c().execute("DELETE FROM devices WHERE id = ?1", [id])? > 0)
    }

    // ---- device groups ----

    /// Validates that every group id exists and belongs to `user_id`.
    ///
    /// # Errors
    /// [`DbError::Invalid`] if any group is missing or owned by another user.
    pub fn validate_user_groups(&self, user_id: i64, group_ids: &[i64]) -> DbResult<()> {
        check_user_groups(&self.c(), user_id, group_ids)
    }

    fn read_device_groups(c: &Connection) -> DbResult<Vec<DeviceGroup>> {
        collect(c, &format!("SELECT {GROUP_COLS} FROM device_groups ORDER BY id"), [], |r| Ok(group_row(r)?))
    }

    /// A device group by id.
    ///
    /// # Errors
    /// On database failure.
    pub fn device_group(&self, id: i64) -> DbResult<Option<DeviceGroup>> {
        Ok(self
            .c()
            .query_row(&format!("SELECT {GROUP_COLS} FROM device_groups WHERE id = ?1"), [id], group_row)
            .optional()?)
    }

    fn read_device_group_members(c: &Connection) -> DbResult<Vec<(i64, i64)>> {
        collect(c, "SELECT group_id, device_id FROM device_group_members ORDER BY group_id, device_id", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
    }

    /// Creates a device group for `user_id` with optional initial members.
    ///
    /// # Errors
    /// [`DbError::Conflict`] if the user already has a group with that name,
    /// or [`DbError::Invalid`] if any device does not belong to `user_id`.
    pub fn create_device_group(
        &self,
        user_id: i64,
        name: &str,
        is_default: bool,
        device_ids: &[i64],
    ) -> DbResult<DeviceGroup> {
        self.transaction(|tx| {
            check_user_devices(tx, user_id, device_ids)?;
            if is_default {
                tx.execute("UPDATE device_groups SET is_default = 0 WHERE user_id = ?1 AND is_default = 1", [user_id])?;
            }
            tx.execute(
                "INSERT INTO device_groups (user_id, name, is_default, created_at, id) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![user_id, name, is_default, now(), next_identity(tx, "group")?],
            )
            .map_err(conflict)?;
            let id = tx.last_insert_rowid();
            add_group_members(tx, id, device_ids)?;
            let group =
                tx.query_row(&format!("SELECT {GROUP_COLS} FROM device_groups WHERE id = ?1"), [id], group_row)?;
            Ok(group)
        })
    }

    /// Updates a device group's name, default flag, and/or member list.
    ///
    /// # Errors
    /// [`DbError::Conflict`] on duplicate name, or [`DbError::Invalid`] if any
    /// device does not belong to the group's owner.
    pub fn update_device_group(
        &self,
        id: i64,
        name: Option<&str>,
        is_default: Option<bool>,
        device_ids: Option<&[i64]>,
    ) -> DbResult<Option<DeviceGroup>> {
        self.transaction(|tx| {
            let Some(existing) = tx
                .query_row(&format!("SELECT {GROUP_COLS} FROM device_groups WHERE id = ?1"), [id], group_row)
                .optional()?
            else {
                return Ok(None);
            };
            if let Some(ids) = device_ids {
                check_user_devices(tx, existing.user_id, ids)?;
            }
            if let Some(n) = name {
                tx.execute("UPDATE device_groups SET name = ?1 WHERE id = ?2", params![n, id]).map_err(conflict)?;
            }
            if let Some(def) = is_default {
                if def {
                    tx.execute(
                        "UPDATE device_groups SET is_default = 0 WHERE user_id = ?1 AND is_default = 1 AND id != ?2",
                        params![existing.user_id, id],
                    )?;
                }
                tx.execute("UPDATE device_groups SET is_default = ?1 WHERE id = ?2", params![def, id])?;
            }
            if let Some(ids) = device_ids {
                tx.execute("DELETE FROM device_group_members WHERE group_id = ?1", [id])?;
                add_group_members(tx, id, ids)?;
            }
            Ok(Some(tx.query_row(&format!("SELECT {GROUP_COLS} FROM device_groups WHERE id = ?1"), [id], group_row)?))
        })
    }

    /// Deletes a device group.
    ///
    /// # Errors
    /// On database failure.
    pub fn delete_device_group(&self, id: i64) -> DbResult<bool> {
        Ok(self.c().execute("DELETE FROM device_groups WHERE id = ?1", [id])? > 0)
    }

    // ---- registration tokens ----

    /// Stores a registration token.
    ///
    /// # Errors
    /// On database failure.
    pub fn create_reg_token(&self, t: &RegTokenRow) -> DbResult<()> {
        let group_ids = t
            .group_ids
            .as_ref()
            .map(|ids| serde_json::to_string(ids).map_err(|_| DbError::Corrupt("reg_tokens.group_ids")))
            .transpose()?;
        self.c().execute(
            "INSERT INTO reg_tokens (id, user_id, secret, name, group_ids, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![t.id, t.user_id, t.secret, t.name, group_ids, now(), t.expires_at],
        )?;
        Ok(())
    }

    /// A registration token by id, used or not.
    ///
    /// # Errors
    /// On database failure.
    pub fn reg_token(&self, id: &str) -> DbResult<Option<RegTokenRow>> {
        let row = self
            .c()
            .query_row(
                "SELECT id, user_id, secret, name, group_ids, expires_at, used_at FROM reg_tokens WHERE id = ?1",
                [id],
                |r| r.try_into(),
            )
            .optional()?;
        row.map(|(id, user_id, secret, name, group_ids, expires_at, used_at)| {
            Ok(RegTokenRow { id, user_id, secret, name, group_ids: parse_group_ids(group_ids)?, expires_at, used_at })
        })
        .transpose()
    }

    /// Consumes a token and creates its device atomically, optionally recording a
    /// signed idempotent receipt. Returns `None` if the token was already used or expired.
    ///
    /// # Errors
    /// [`DbError::Conflict`] if the key or address is taken.
    pub fn register_device(
        &self,
        token_id: &str,
        name: &str,
        public_key: &str,
        address: Ipv4Addr,
        receipt: Option<ReceiptSigner<'_>>,
    ) -> DbResult<Option<i64>> {
        self.immediate_transaction(|tx| {
            let time = now();
            let token: Option<(i64, Option<String>)> = tx
                .query_row(
                    "UPDATE reg_tokens SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL AND expires_at > ?1
                     AND (NOT ?3 OR EXISTS (SELECT 1 FROM users WHERE id = user_id AND NOT disabled))
                     RETURNING user_id, group_ids",
                    params![time, token_id, receipt.is_some()],
                    |r| r.try_into(),
                )
                .optional()?;
            let Some((user, group_ids)) = token else { return Ok(None) };
            let group_ids = parse_group_ids(group_ids)?;
            let id = insert_device(tx, user, name, public_key, address, time)?;
            attach_device_groups(tx, user, id, group_ids.as_deref())?;
            if let Some(receipt) = receipt {
                let device = read_device(tx, id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
                tx.execute(
                    "INSERT INTO reg_receipts (token_id, device_id, request_hash, reply) VALUES (?1, ?2, ?3, ?4)",
                    params![token_id, id, receipt.request_hash, (receipt.sign)(&device)],
                )?;
                tx.execute("UPDATE reg_tokens SET secret = X'' WHERE id = ?1", [token_id])?;
            }
            Ok(Some(id))
        })
    }

    pub(crate) fn registration_receipt(&self, token_id: &str, request_hash: &str) -> DbResult<Option<(i64, String)>> {
        let stored: Option<(i64, String, String)> = self
            .c()
            .query_row(
                "SELECT d.id, r.request_hash, r.reply FROM reg_receipts r
             JOIN reg_tokens t ON t.id = r.token_id
             JOIN devices d ON d.id = r.device_id
             JOIN users u ON u.id = d.user_id
             WHERE t.id = ?1 AND t.expires_at > ?2 AND d.enabled AND NOT u.disabled",
                params![token_id, now()],
                |r| r.try_into(),
            )
            .optional()?;
        Ok(stored.and_then(|(id, stored_hash, reply)| {
            warren_proto::codec::ct_eq(stored_hash.as_bytes(), request_hash.as_bytes()).then_some((id, reply))
        }))
    }

    /// Deletes expired and used tokens.
    ///
    /// # Errors
    /// On database failure.
    pub fn prune(&self) -> DbResult<()> {
        let c = self.c();
        let t = now();
        c.execute(
            "DELETE FROM reg_receipts WHERE token_id IN (SELECT id FROM reg_tokens WHERE expires_at <= ?1)",
            [t],
        )?;
        c.execute("DELETE FROM reg_tokens WHERE expires_at < ?1 - 86400", [t])?;
        c.execute("DELETE FROM sessions WHERE expires_at < ?1", [t])?;
        c.execute("DELETE FROM invites WHERE expires_at < ?1 - 86400", [t])?;
        Ok(())
    }

    // ---- ACL rules ----

    fn read_acl_rules(c: &Connection) -> DbResult<Vec<AclRuleRow>> {
        collect(c, "SELECT id, src, dst, description, created_at FROM acl_rules ORDER BY id", [], |r| {
            let src: String = r.get(1)?;
            let dst: String = r.get(2)?;
            Ok(AclRuleRow {
                id: r.get(0)?,
                src: src.parse().map_err(|_| DbError::Corrupt("acl_rules.src"))?,
                dst: dst.parse().map_err(|_| DbError::Corrupt("acl_rules.dst"))?,
                description: r.get(3)?,
                created_at: r.get(4)?,
            })
        })
    }

    /// Adds a symmetric ACL rule.
    ///
    /// # Errors
    /// On database failure.
    pub fn create_acl_rule(&self, src: Subject, dst: Subject, description: &str) -> DbResult<i64> {
        let c = self.c();
        c.execute(
            "INSERT INTO acl_rules (src, dst, description, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![src.to_string(), dst.to_string(), description, now()],
        )?;
        Ok(c.last_insert_rowid())
    }

    /// Deletes an ACL rule.
    ///
    /// # Errors
    /// On database failure.
    pub fn delete_acl_rule(&self, id: i64) -> DbResult<bool> {
        Ok(self.c().execute("DELETE FROM acl_rules WHERE id = ?1", [id])? > 0)
    }

    // ---- audit ----

    /// Appends an audit entry.
    ///
    /// # Errors
    /// On database failure.
    pub fn audit(&self, e: &AuditEntry) -> DbResult<()> {
        self.c().execute(
            "INSERT INTO audit (ts, actor_id, actor, ip, action, target, details) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![e.ts, e.actor_id, e.actor, e.ip, e.action, e.target, e.details],
        )?;
        Ok(())
    }

    /// Audit entries older than `before` (newest first), optionally only one actor's.
    ///
    /// # Errors
    /// On database failure.
    pub fn audit_page(&self, actor: Option<i64>, before: Option<i64>, limit: u32) -> DbResult<Vec<AuditEntry>> {
        collect(
            &self.c(),
            "SELECT id, ts, actor_id, actor, ip, action, target, details FROM audit \
             WHERE (?1 IS NULL OR actor_id = ?1) AND (?2 IS NULL OR id < ?2) ORDER BY id DESC LIMIT ?3",
            params![actor, before, limit],
            |r| {
                let (id, ts, actor_id, actor, ip, action, target, details) = r.try_into()?;
                Ok(AuditEntry { id, ts, actor_id, actor, ip, action, target, details })
            },
        )
    }

    // ---- invites ----

    /// Stores an invite by the hash of its code.
    ///
    /// # Errors
    /// On database failure.
    pub fn create_invite(&self, hash: &str, role: &str, by: i64, expires_at: i64) -> DbResult<()> {
        self.c().execute(
            "INSERT INTO invites (id, role_id, created_by, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![hash, role, by, now(), expires_at],
        )?;
        Ok(())
    }

    /// All invites, newest first.
    ///
    /// # Errors
    /// On database failure.
    pub fn invites(&self) -> DbResult<Vec<Invite>> {
        collect(
            &self.c(),
            "SELECT id, role_id, created_by, created_at, expires_at, used_by FROM invites ORDER BY created_at DESC",
            [],
            |r| {
                let (id, role, created_by, created_at, expires_at, used_by) = r.try_into()?;
                Ok(Invite { id, role, created_by, created_at, expires_at, used_by })
            },
        )
    }

    /// Deletes an invite.
    ///
    /// # Errors
    /// On database failure.
    pub fn delete_invite(&self, hash: &str) -> DbResult<bool> {
        Ok(self.c().execute("DELETE FROM invites WHERE id = ?1", [hash])? > 0)
    }

    /// Consumes an invite and creates the user atomically. `None` if the
    /// invite is unknown, used or expired.
    ///
    /// # Errors
    /// [`DbError::Conflict`] if the user name is taken.
    pub fn register_with_invite(&self, hash: &str, username: &str, password_hash: &str) -> DbResult<Option<User>> {
        self.transaction(|tx| {
            let role: Option<String> = tx
                .query_row(
                    "SELECT role_id FROM invites WHERE id = ?1 AND used_at IS NULL AND expires_at > ?2",
                    params![hash, now()],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(role) = role else { return Ok(None) };
            let t = now();
            let id = insert_user(tx, username, password_hash, &role, t)?;
            tx.execute("UPDATE invites SET used_by = ?1, used_at = ?2 WHERE id = ?3", params![id, t, hash])?;
            Ok(Some(tx.query_row(&format!("SELECT {USER_COLS} FROM users WHERE id = ?1"), [id], user_row)?))
        })
    }

    // ---- split DNS rules ----

    fn parse_stored_nameservers(raw: &str) -> DbResult<Vec<SocketAddrV4>> {
        let addrs: Vec<SocketAddrV4> = raw
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|part| parse_nameserver(part).ok_or(DbError::Corrupt("dns_rules.nameservers")))
            .collect::<DbResult<_>>()?;
        if addrs.is_empty() || addrs.len() > MAX_DNS_NAMESERVERS {
            return Err(DbError::Corrupt("dns_rules.nameservers"));
        }
        Ok(addrs)
    }

    fn encode_nameservers(nameservers: &[SocketAddrV4]) -> String {
        nameservers.iter().map(|&addr| format_nameserver(addr)).collect::<Vec<_>>().join(",")
    }

    fn validate_nameservers(nameservers: &[SocketAddrV4], server_ip: Ipv4Addr) -> DbResult<()> {
        if nameservers.is_empty() || nameservers.len() > MAX_DNS_NAMESERVERS {
            return Err(DbError::Invalid("specify between 1 and 4 IPv4 nameservers"));
        }
        let mut seen = BTreeSet::new();
        for &addr in nameservers {
            if addr.port() == 0 || !is_valid_nameserver_ip(*addr.ip()) {
                return Err(DbError::Invalid("nameserver must be a valid non-reserved IPv4 address and port"));
            }
            if *addr.ip() == server_ip {
                return Err(DbError::Invalid("nameserver cannot be the Warren server address"));
            }
            if !seen.insert(addr) {
                return Err(DbError::Invalid("duplicate nameserver in rule"));
            }
        }
        Ok(())
    }

    fn read_dns_rules(c: &Connection) -> DbResult<Vec<DnsRuleRecord>> {
        collect(c, &format!("SELECT {DNS_RULE_COLS} FROM dns_rules ORDER BY domain ASC, id ASC"), [], dns_rule_row)
    }

    /// One split DNS rule by id.
    ///
    /// # Errors
    /// On database failure or corrupt stored data.
    pub fn dns_rule(&self, id: i64) -> DbResult<Option<DnsRuleRecord>> {
        read_dns_rule(&self.c(), id)
    }

    fn check_dns_rule_domain(tx: &Connection, domain: &str) -> DbResult<()> {
        let internal = Self::read_settings(tx)?.dns_domain;
        if !internal.is_empty() && domain_matches_or_is_subdomain(domain, &internal) {
            return Err(DbError::DnsRuleMatchesInternalDomain);
        }
        Ok(())
    }

    /// Creates a split DNS rule inside an `IMMEDIATE` transaction.
    ///
    /// # Errors
    /// [`DbError::Invalid`] on malformed domain, nameservers, or label;
    /// [`DbError::DnsRuleMatchesInternalDomain`] if `domain` matches the internal DNS domain;
    /// [`DbError::Conflict`] if a rule for `domain` already exists.
    pub fn create_dns_rule(
        &self,
        domain: &str,
        nameservers: &[SocketAddrV4],
        label: &str,
        enabled: bool,
        server_ip: Ipv4Addr,
    ) -> DbResult<DnsRuleRecord> {
        let domain = normalize_dns_domain(domain).ok_or(DbError::Invalid("invalid DNS domain suffix"))?;
        Self::validate_nameservers(nameservers, server_ip)?;
        let clean_label = sanitize_route_label(label).map_err(DbError::Invalid)?;
        let encoded_ns = Self::encode_nameservers(nameservers);
        self.immediate_transaction(|tx| {
            Self::check_dns_rule_domain(tx, &domain)?;
            let created_at = now();
            tx.execute(
                "INSERT INTO dns_rules (domain, nameservers, label, enabled, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![&domain, &encoded_ns, &clean_label, enabled, created_at],
            )
            .map_err(conflict)?;
            let id = tx.last_insert_rowid();
            Ok(DnsRuleRecord { id, domain, nameservers: nameservers.to_vec(), label: clean_label, enabled, created_at })
        })
    }

    /// Updates a split DNS rule inside an `IMMEDIATE` transaction.
    ///
    /// # Errors
    /// [`DbError::Invalid`] on malformed domain, nameservers, or label;
    /// [`DbError::DnsRuleMatchesInternalDomain`] if the new domain matches the internal DNS domain;
    /// [`DbError::Conflict`] if another rule already uses the new domain.
    pub fn update_dns_rule(
        &self,
        id: i64,
        domain: Option<&str>,
        nameservers: Option<&[SocketAddrV4]>,
        label: Option<&str>,
        enabled: Option<bool>,
        server_ip: Ipv4Addr,
    ) -> DbResult<Option<DnsRuleRecord>> {
        let new_domain = domain
            .map(|raw| normalize_dns_domain(raw).ok_or(DbError::Invalid("invalid DNS domain suffix")))
            .transpose()?;
        if let Some(ns) = nameservers {
            Self::validate_nameservers(ns, server_ip)?;
        }
        let clean_label = label.map(sanitize_route_label).transpose().map_err(DbError::Invalid)?;
        self.immediate_transaction(|tx| {
            let Some(mut rule) = read_dns_rule(tx, id)? else { return Ok(None) };
            if let Some(d) = new_domain {
                Self::check_dns_rule_domain(tx, &d)?;
                rule.domain = d;
            }
            if let Some(ns) = nameservers {
                rule.nameservers = ns.to_vec();
            }
            if let Some(l) = clean_label {
                rule.label = l;
            }
            if let Some(e) = enabled {
                rule.enabled = e;
            }
            tx.execute(
                "UPDATE dns_rules SET domain = ?1, nameservers = ?2, label = ?3, enabled = ?4 WHERE id = ?5",
                params![&rule.domain, Self::encode_nameservers(&rule.nameservers), &rule.label, rule.enabled, id],
            )
            .map_err(conflict)?;
            Ok(Some(rule))
        })
    }

    /// Deletes a split DNS rule inside an `IMMEDIATE` transaction.
    ///
    /// # Errors
    /// On database failure.
    pub fn delete_dns_rule(&self, id: i64) -> DbResult<bool> {
        self.immediate_transaction(|tx| Ok(tx.execute("DELETE FROM dns_rules WHERE id = ?1", [id])? > 0))
    }

    // ---- settings ----

    fn read_settings(c: &Connection) -> DbResult<Settings> {
        let v: Option<String> =
            c.query_row("SELECT value FROM settings WHERE key = 'settings'", [], |r| r.get(0)).optional()?;
        let mut settings = match v {
            Some(v) => serde_json::from_str(&v).map_err(|_| DbError::Corrupt("settings"))?,
            None => Settings::default(),
        };
        let dns_domain: Option<String> =
            c.query_row("SELECT value FROM settings WHERE key = 'dns_domain'", [], |r| r.get(0)).optional()?;
        if let Some(domain) = dns_domain {
            settings.dns_domain = domain;
        }
        Ok(settings)
    }

    /// Replaces the settings and returns the normalized stored value.
    ///
    /// # Errors
    /// [`DbError::Invalid`] if `dns_domain` is non-empty and invalid or `exit_dns` contains invalid/too many IPs,
    /// [`DbError::DnsDomainConflict`] if `dns_domain` conflicts with a split DNS rule,
    /// or on database failure.
    pub fn set_settings(&self, s: &Settings) -> DbResult<Settings> {
        let mut normalized = s.clone();
        let trimmed = normalized.dns_domain.trim();
        normalized.dns_domain = if trimmed.is_empty() {
            String::new()
        } else {
            normalize_internal_domain(trimmed).ok_or(DbError::Invalid(
                "internal DNS domain must have at least two valid DNS labels (e.g. warren.internal)",
            ))?
        };
        let mut seen_exit_dns = BTreeSet::new();
        let mut clean_exit_dns = Vec::new();
        for raw in &normalized.exit_dns {
            let ip: Ipv4Addr = raw
                .trim()
                .parse()
                .map_err(|_| DbError::Invalid("exit DNS servers must be valid non-reserved IPv4 addresses"))?;
            if !is_valid_nameserver_ip(ip) {
                return Err(DbError::Invalid("exit DNS servers must be valid non-reserved IPv4 addresses"));
            }
            if seen_exit_dns.insert(ip) {
                if clean_exit_dns.len() >= MAX_DNS_NAMESERVERS {
                    return Err(DbError::Invalid("specify at most 4 IPv4 exit DNS servers"));
                }
                clean_exit_dns.push(ip.to_string());
            }
        }
        normalized.exit_dns = clean_exit_dns;
        let json = serde_json::to_string(&normalized).map_err(|_| DbError::Corrupt("settings"))?;
        self.immediate_transaction(|tx| {
            if !normalized.dns_domain.is_empty() {
                let conflict_exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM dns_rules WHERE domain = ?1 OR domain LIKE '%.' || ?1)",
                    [&normalized.dns_domain],
                    |r| r.get(0),
                )?;
                if conflict_exists {
                    return Err(DbError::DnsDomainConflict);
                }
            }
            for (k, v) in [("settings", &json), ("dns_domain", &normalized.dns_domain)] {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2",
                    params![k, v],
                )?;
            }
            Ok(normalized)
        })
    }

    fn read_server_update_channel(c: &Connection) -> DbResult<Option<UpdateChannel>> {
        let v: Option<String> = c
            .query_row("SELECT value FROM settings WHERE key = 'server_update_channel'", [], |r| r.get(0))
            .optional()?;
        match v {
            Some(s) => UpdateChannel::parse(&s).map(Some).ok_or(DbError::Corrupt("settings")),
            None => Ok(None),
        }
    }

    /// Persists the server update channel chosen via the API/UI.
    ///
    /// # Errors
    /// On database failure.
    pub fn set_server_update_channel(&self, channel: UpdateChannel) -> DbResult<()> {
        self.c().execute(
            "INSERT INTO settings (key, value) VALUES ('server_update_channel', ?1)
             ON CONFLICT(key) DO UPDATE SET value = ?1",
            [channel.as_str()],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db_with_user() -> (Db, User) {
        let db = Db::memory().unwrap();
        let u = db.create_user("alice", "h", "user").unwrap();
        (db, u)
    }

    fn ip(h: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 77, 0, h)
    }

    fn reopen(db: Db) -> Db {
        Db::init(db.conn.into_inner().unwrap()).unwrap()
    }

    fn table_exists(db: &Db, name: &str) -> bool {
        db.c()
            .query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)", [name], |r| {
                r.get(0)
            })
            .unwrap()
    }

    fn tok(id: &str, user_id: i64, expires_at: i64) -> RegTokenRow {
        RegTokenRow {
            id: id.into(),
            user_id,
            secret: vec![1; 18],
            name: String::new(),
            group_ids: None,
            expires_at,
            used_at: None,
        }
    }

    #[test]
    fn failed_account_changes_restore_all_fields() {
        let (db, user) = db_with_user();
        {
            let conn = db.c();
            conn.execute("INSERT INTO sessions VALUES ('s', ?1, '', 1, 0, 0, 0, '', '')", [user.id]).unwrap();
            conn.execute_batch(
                "CREATE TRIGGER stop_cleanup BEFORE DELETE ON sessions
                 BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END;",
            )
            .unwrap();
        }
        assert!(db.update_user(user.id, Some("admin"), Some(true)).is_err());
        let stored = db.user(user.id).unwrap().unwrap();
        assert_eq!((stored.role, stored.disabled), (user.role, user.disabled));
        assert!(db.set_password(user.id, "new").is_err());
        assert_eq!(db.user(user.id).unwrap().unwrap().password_hash, user.password_hash);
    }

    #[test]
    fn retired_entities_keep_their_ids_across_reopen() {
        let (db, user) = db_with_user();
        let group = db.device_groups().unwrap()[0].id;
        let device = db.create_device(user.id, "old", "old-key", Ipv4Addr::LOCALHOST).unwrap();
        db.delete_user(user.id).unwrap();
        let db = reopen(db);
        let replacement = db.create_user("new", "h", "user").unwrap();
        let new_device = db.create_device(replacement.id, "new", "new-key", Ipv4Addr::LOCALHOST).unwrap();
        assert_ne!(replacement.id, user.id);
        assert_ne!(db.device_groups().unwrap()[0].id, group);
        assert_ne!(new_device, device);
    }

    #[test]
    fn migrating_existing_update_requests_preserves_release_consent() {
        let (db, user) = db_with_user();
        let id = db.create_device(user.id, "router", "key", ip(2)).unwrap();
        db.device_report(id, "router", "linux", "0.3.0", Some((true, Some("epoch:1"))), None, false, false).unwrap();
        db.request_agent_update(&db.device(id).unwrap().unwrap(), "0.4.0").unwrap();
        db.c().execute("ALTER TABLE device_updates DROP COLUMN channel", []).unwrap();
        let db = reopen(reopen(db));
        let d = db.device(id).unwrap().unwrap();
        assert_eq!(
            (d.update_channel, d.update_generation.as_deref(), d.update_target.as_deref()),
            (UpdateChannel::Release, Some("epoch:1"), Some("0.4.0"))
        );
    }

    #[test]
    fn users_are_unique_case_insensitively() {
        let (db, u) = db_with_user();
        assert!(matches!(db.create_user("ALICE", "h", "user"), Err(DbError::Conflict)));
        assert_eq!(db.user_by_name("Alice").unwrap().unwrap().id, u.id);
        assert_eq!(db.roles().unwrap().len(), 2);
    }

    #[test]
    fn registration_tokens_are_single_use() {
        let (db, u) = db_with_user();
        db.create_reg_token(&tok("abc", u.id, now() + 60)).unwrap();
        let id = db.register_device("abc", "box", "key1", ip(2), None).unwrap();
        assert!(id.is_some());
        assert_eq!(db.register_device("abc", "box", "key2", ip(3), None).unwrap(), None);
        let d = db.device(id.unwrap()).unwrap().unwrap();
        assert_eq!((d.address, d.kind, d.user_id), (ip(2), DeviceKind::Agent, u.id));
    }

    #[test]
    fn expired_tokens_are_rejected() {
        let (db, u) = db_with_user();
        db.create_reg_token(&tok("old", u.id, now() - 1)).unwrap();
        assert_eq!(db.register_device("old", "x", "k", ip(2), None).unwrap(), None);
    }

    #[test]
    fn receipt_requires_an_active_owner_and_unexpired_token() {
        let (db, user) = db_with_user();
        db.create_reg_token(&tok("receipt", user.id, now() + 60)).unwrap();
        let signer = ReceiptSigner { request_hash: "hash", sign: &|_| "signed reply".into() };
        let id = db.register_device("receipt", "phone", "key", ip(2), Some(signer)).unwrap().unwrap();
        assert_eq!(db.registration_receipt("receipt", "hash").unwrap(), Some((id, "signed reply".into())));
        db.update_user(user.id, None, Some(true)).unwrap();
        assert_eq!(db.registration_receipt("receipt", "hash").unwrap(), None);
        db.update_user(user.id, None, Some(false)).unwrap();
        db.c().execute("UPDATE reg_tokens SET expires_at = ?1 WHERE id = 'receipt'", [now()]).unwrap();
        assert_eq!(db.registration_receipt("receipt", "hash").unwrap(), None);
    }

    #[test]
    fn deleting_a_user_cascades() {
        let (db, u) = db_with_user();
        db.create_device(u.id, "box", "k", ip(2)).unwrap();
        assert_eq!(db.devices().unwrap().len(), 1);
        assert!(db.delete_user(u.id).unwrap());
        assert!(db.devices().unwrap().is_empty());
    }

    #[test]
    fn migrating_legacy_db_drops_resources_and_stale_role_perms() {
        let (db, u) = db_with_user();
        let device_id = db.create_device(u.id, "box", "k", ip(2)).unwrap();
        let acl_id = db.create_acl_rule(Subject::Any, Subject::User(u.id), "allow http").unwrap();
        {
            let conn = db.c();
            conn.execute_batch(
                "CREATE TABLE resources (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                     host TEXT NOT NULL UNIQUE, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                     target_port INTEGER NOT NULL, target_scheme TEXT NOT NULL, access TEXT NOT NULL,
                     basic_user TEXT NOT NULL DEFAULT '', secret_hash TEXT NOT NULL DEFAULT '',
                     enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
                 CREATE TABLE resource_grants (resource_id INTEGER NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
                     subject TEXT NOT NULL, PRIMARY KEY (resource_id, subject));
                 INSERT INTO roles (id, name, permissions) VALUES ('operator', 'Operator', '[\"devices.all\",\"resources.all\"]');",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resources (id, user_id, host, device_id, target_port, target_scheme, access, created_at, updated_at)
                 VALUES (1, ?1, 'app.example.com', ?2, 80, 'http', 'users', 1, 1)",
                params![u.id, device_id],
            )
            .unwrap();
            conn.execute("INSERT INTO resource_grants (resource_id, subject) VALUES (1, 'all')", []).unwrap();
        }
        let db = reopen(reopen(db));
        for table in ["resources", "resource_grants"] {
            assert!(!table_exists(&db, table), "{table} should be dropped");
        }
        assert_eq!(db.user(u.id).unwrap().unwrap().username, "alice");
        assert_eq!(db.device(device_id).unwrap().unwrap().name, "box");
        let acls = db.acl_rules().unwrap();
        assert_eq!((acls.len(), acls[0].id), (1, acl_id));
        let operator = db.roles().unwrap().into_iter().find(|r| r.id == "operator").unwrap();
        assert_eq!(operator.permissions, vec!["devices.all"]);
    }

    #[test]
    fn migrating_legacy_acl_rules_fails_closed_and_deduplicates() {
        let (db, u) = db_with_user();
        db.c()
            .execute_batch(
                "DROP TABLE acl_rules;
                 CREATE TABLE acl_rules (id INTEGER PRIMARY KEY, src TEXT NOT NULL, dst TEXT NOT NULL,
                     ports TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
                 INSERT INTO acl_rules (id, src, dst, ports, description, created_at) VALUES
                     (1, 'user:1', 'user:2', 'tcp:80', '', 1), (2, 'user:2', 'user:1', 'tcp:80', '', 1),
                     (3, 'user:1', 'device:5', '', '', 1), (4, 'user:1', 'device:6', '', '', 1),
                     (5, 'device:6', 'user:1', 'tcp:443', '', 1), (6, 'user:2', 'device:7', '', 'a', 1),
                     (7, 'device:7', 'user:2', '', 'b', 1), (8, 'any', 'any', '', 'self', 1);",
            )
            .unwrap();
        let db = reopen(db);
        let has_ports: Option<i32> = db
            .c()
            .query_row("SELECT 1 FROM pragma_table_info('acl_rules') WHERE name = 'ports'", [], |r| r.get(0))
            .optional()
            .unwrap();
        assert!(has_ports.is_none(), "ports column should be dropped");
        let acls = db.acl_rules().unwrap();
        assert_eq!(acls.len(), 2);
        assert_eq!((acls[0].id, &acls[0].src, &acls[0].dst), (6, &Subject::User(2), &Subject::Device(7)));
        assert_eq!((acls[1].id, &acls[1].src, &acls[1].dst), (8, &Subject::Any, &Subject::Any));

        let new_id = db.create_acl_rule(Subject::User(u.id), Subject::Any, "symmetric").unwrap();
        let db = reopen(db);
        let acls = db.acl_rules().unwrap();
        assert_eq!((acls.len(), acls[2].id), (3, new_id));
    }

    #[test]
    fn migrating_legacy_manual_devices_and_e2ee_table() {
        let (db, u) = db_with_user();
        let agent_id = db.create_device(u.id, "agent", "k-agent", ip(2)).unwrap();
        let manual_id = {
            let conn = db.c();
            conn.execute_batch(
                "CREATE TABLE device_e2ee (device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE);",
            )
            .unwrap();
            conn.execute("INSERT INTO device_e2ee (device_id) VALUES (?1)", [agent_id]).unwrap();
            conn.execute(
                "INSERT INTO devices (user_id, name, public_key, address, kind, enabled, created_at)
                 VALUES (?1, 'legacy-manual', 'k-manual', '10.77.0.3', 'manual', 1, 1)",
                [u.id],
            )
            .unwrap();
            conn.last_insert_rowid()
        };
        let db = reopen(reopen(db));
        assert!(!table_exists(&db, "device_e2ee"), "device_e2ee should be dropped");
        let agent = db.device(agent_id).unwrap().unwrap();
        assert_eq!((agent.enabled, agent.kind), (true, DeviceKind::Agent));
        let manual = db.device(manual_id).unwrap().unwrap();
        assert_eq!((manual.enabled, manual.kind), (false, DeviceKind::Manual));
        assert!(matches!(
            db.edit_device(manual_id, None, None, Some(true), None, None, None),
            Err(DbError::Invalid(_))
        ));
    }

    #[test]
    fn settings_roundtrip() {
        let db = Db::memory().unwrap();
        assert_eq!((db.settings().unwrap(), db.server_update_channel().unwrap()), (Settings::default(), None));
        let s = Settings { require_2fa: true, registration: Registration::Invite, ..Settings::default() };
        db.set_settings(&s).unwrap();
        assert_eq!(db.settings().unwrap(), s);
        db.set_server_update_channel(UpdateChannel::Main).unwrap();
        assert_eq!(db.server_update_channel().unwrap(), Some(UpdateChannel::Main));
        db.set_settings(&Settings::default()).unwrap();
        assert_eq!(db.server_update_channel().unwrap(), Some(UpdateChannel::Main));
        db.set_server_update_channel(UpdateChannel::Release).unwrap();
        assert_eq!(db.server_update_channel().unwrap(), Some(UpdateChannel::Release));
    }

    #[test]
    fn invites_create_users_once() {
        let db = Db::memory().unwrap();
        db.create_invite("h", "user", 0, now() + 60).unwrap();
        let u = db.register_with_invite("h", "bob", "x").unwrap().unwrap();
        assert_eq!(u.role, "user");
        assert!(db.register_with_invite("h", "carol", "x").unwrap().is_none());
        let groups = db.device_groups().unwrap();
        assert_eq!(
            (groups.len(), groups[0].user_id, groups[0].name.as_str(), groups[0].is_default),
            (1, u.id, DEFAULT_GROUP_NAME, true)
        );
    }

    #[test]
    fn device_groups_default_membership_and_legacy_migration() {
        let (db, u) = db_with_user();
        let def = db.device_groups().unwrap().into_iter().find(|g| g.user_id == u.id).unwrap();
        assert!(def.is_default && def.name == DEFAULT_GROUP_NAME);

        let a = db.create_device(u.id, "A", "k1", ip(2)).unwrap();
        let b = db.create_device(u.id, "B", "k2", ip(3)).unwrap();
        db.edit_device(b, None, None, None, None, Some((u.id, &[])), None).unwrap();
        let m = db.device_group_members().unwrap();
        assert!(m.contains(&(def.id, a)) && !m.contains(&(def.id, b)));
        assert!(matches!(
            db.edit_device(b, None, None, None, None, Some((u.id, &[999])), None),
            Err(DbError::Invalid(_))
        ));

        db.c().execute("DELETE FROM device_groups WHERE id = ?1", [def.id]).unwrap();
        let db = reopen(db);
        assert!(!db.device_groups().unwrap().iter().any(|g| g.user_id == u.id && g.is_default));

        db.c().execute_batch("DROP TABLE device_group_members; DROP TABLE device_groups;").unwrap();
        let db = reopen(db);
        let migrated_def = db.device_groups().unwrap().into_iter().find(|g| g.user_id == u.id && g.is_default).unwrap();
        let members = db.device_group_members().unwrap();
        assert!(members.contains(&(migrated_def.id, a)) && members.contains(&(migrated_def.id, b)));
    }

    #[test]
    fn migrating_gateway_enabled_column_is_idempotent() {
        let (db, u) = db_with_user();
        let dev = db.create_device(u.id, "gw", "k-gw", ip(2)).unwrap();
        db.c().execute("ALTER TABLE devices DROP COLUMN gateway_enabled", []).unwrap();
        let db = reopen(reopen(db));
        assert!(!db.device(dev).unwrap().unwrap().gateway_enabled);
        assert!(db.device_report(dev, "gw", "linux-x86_64", "0.4.0", None, None, true, false).unwrap());
        assert!(!db.device_report(dev, "gw", "linux-x86_64", "0.4.0", None, None, true, false).unwrap());
        assert!(db.device(dev).unwrap().unwrap().gateway_enabled);
        assert!(db.device_report(dev, "gw", "linux-x86_64", "0.4.0", None, None, false, false).unwrap());
        assert!(!db.device(dev).unwrap().unwrap().gateway_enabled);
    }

    #[test]
    fn device_routes_crud_validation_overlap_and_cascade() {
        let (db, u) = db_with_user();
        let overlay = Ipv4Cidr::parse_cidr("10.77.0.0/16").unwrap();
        let gw1 = db.create_device(u.id, "gw1", "k1", ip(2)).unwrap();
        let gw2 = db.create_device(u.id, "gw2", "k2", ip(3)).unwrap();

        for bad in ["0.0.0.0/0", "10.0.0.0/7", "192.168.1.1/24", "127.0.0.0/8", "10.77.5.0/24", "10.0.0.0/8"] {
            assert!(matches!(db.create_device_route(gw1, bad, "", true, overlay), Err(DbError::Invalid(_))), "{bad}");
        }
        assert!(matches!(
            db.create_device_route(gw1, "192.168.10.0/24", "bad\nlabel", true, overlay),
            Err(DbError::Invalid(_))
        ));

        let r_hi = db.create_device_route(gw1, "192.168.20.0/24", "  Lab  ", true, overlay).unwrap();
        let r_lo = db.create_device_route(gw1, "192.168.10.0/24", "Office", true, overlay).unwrap();
        assert_eq!(r_hi.label, "Lab");
        assert_eq!(
            db.device_routes(gw1).unwrap().iter().map(|r| r.cidr.as_str()).collect::<Vec<_>>(),
            ["192.168.10.0/24", "192.168.20.0/24"]
        );
        assert!(matches!(
            db.create_device_route(gw1, "192.168.10.0/24", "Dup", false, overlay),
            Err(DbError::Conflict)
        ));
        assert!(matches!(
            db.create_device_route(gw2, "192.168.10.128/25", "Sub", true, overlay),
            Err(DbError::RouteOverlap { device_id, .. }) if device_id == gw1
        ));

        let staged = db.create_device_route(gw2, "192.168.10.0/24", "Failover", false, overlay).unwrap();
        assert!(matches!(
            db.update_device_route(gw2, staged.id, None, Some(true), overlay),
            Err(DbError::RouteOverlap { device_id, .. }) if device_id == gw1
        ));
        db.update_device_route(gw1, r_lo.id, Some("Old Office"), Some(false), overlay).unwrap();
        assert!(db.update_device_route(gw2, staged.id, None, Some(true), overlay).unwrap().unwrap().enabled);

        db.edit_device(gw2, None, None, Some(false), None, None, Some(overlay)).unwrap();
        db.update_device_route(gw1, r_lo.id, None, Some(true), overlay).unwrap();
        assert!(matches!(
            db.edit_device(gw2, None, None, Some(true), None, None, Some(overlay)),
            Err(DbError::RouteOverlap { device_id, .. }) if device_id == gw1
        ));

        let new_overlay = Ipv4Cidr::parse_cidr("192.168.10.0/24").unwrap();
        db.edit_device(gw1, None, None, Some(false), None, None, Some(overlay)).unwrap();
        assert!(matches!(
            db.edit_device(gw1, None, None, Some(true), None, None, Some(new_overlay)),
            Err(DbError::OverlayConflict)
        ));

        assert!(db.delete_device_route(gw1, r_hi.id).unwrap() && !db.delete_device_route(gw1, r_hi.id).unwrap());
        assert!(db.delete_device(gw1).unwrap());
        assert_eq!(db.device_routes(gw1).unwrap(), []);
    }

    #[test]
    fn gateway_eligible_os_allowlist() {
        for ok in [
            "",
            "   ",
            "linux",
            "Linux",
            "linux-x86_64",
            "linux-aarch64",
            "linux/amd64",
            "openwrt",
            "OpenWrt",
            "openwrt-mips",
            "openwrt/aarch64",
        ] {
            assert!(is_gateway_eligible_os(ok), "expected eligible: {ok:?}");
        }
        for bad in [
            "macos",
            "macos-aarch64",
            "macOS-x86_64",
            "android",
            "android-arm64-v8a",
            "windows",
            "windows-x86_64",
            "freebsd",
            "ios",
            "linuxish",
            "openwrt2",
        ] {
            assert!(!is_gateway_eligible_os(bad), "expected ineligible: {bad:?}");
        }
    }

    #[test]
    fn migrating_devices_dns_name_backfill_is_idempotent_and_deduplicates() {
        let (db, u) = db_with_user();
        let d1 = db.create_device(u.id, "Laptop", "k1", ip(2)).unwrap();
        let d2 = db.create_device(u.id, "Laptop", "k2", ip(3)).unwrap();
        let d3 = db.create_device(u.id, "!!!", "k3", ip(4)).unwrap();
        let names = |db: &Db| [d1, d2, d3].map(|id| db.device(id).unwrap().unwrap().dns_name);
        assert_eq!(names(&db), ["laptop", "laptop-2", "device"]);
        db.c().execute_batch("DROP INDEX idx_devices_dns_name; ALTER TABLE devices DROP COLUMN dns_name;").unwrap();
        let db = reopen(reopen(db));
        assert_eq!(names(&db), ["laptop", "laptop-2", "device"]);

        assert!(matches!(
            db.edit_device(d2, None, Some("laptop"), None, None, None, None),
            Err(DbError::DnsNameConflict)
        ));
        assert!(matches!(db.edit_device(d2, None, Some("-bad"), None, None, None, None), Err(DbError::Invalid(_))));
        db.edit_device(d2, None, Some("Work-Laptop"), None, None, None, None).unwrap();
        assert_eq!(db.device(d2).unwrap().unwrap().dns_name, "work-laptop");
    }

    #[test]
    fn dns_rules_crud_and_settings_dns_domain_conflicts() {
        let db = Db::memory().unwrap();
        let server_ip = ip(1);
        assert_eq!(db.settings().unwrap().dns_domain, DEFAULT_DNS_DOMAIN);
        db.c()
            .execute(
                "INSERT INTO settings (key, value) VALUES ('settings', '{\"registration\":\"closed\",\"require_2fa\":false,\"session_ttl_hours\":168,\"token_ttl_minutes\":60}')",
                [],
            )
            .unwrap();
        assert_eq!(db.settings().unwrap().dns_domain, DEFAULT_DNS_DOMAIN);

        db.set_settings(&Settings { dns_domain: String::new(), ..Settings::default() }).unwrap();
        assert_eq!(db.settings().unwrap().dns_domain, "");
        db.set_settings(&Settings { dns_domain: "Mesh.Example.COM.".into(), ..Settings::default() }).unwrap();
        assert_eq!(db.settings().unwrap().dns_domain, "mesh.example.com");

        let ns1 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 53), 53);
        let ns2 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 54), 5353);
        assert!(matches!(
            db.create_dns_rule("mesh.example.com", &[ns1], "", true, server_ip),
            Err(DbError::DnsRuleMatchesInternalDomain)
        ));
        assert!(matches!(
            db.create_dns_rule("corp.example.com", &[SocketAddrV4::new(server_ip, 53)], "", true, server_ip),
            Err(DbError::Invalid(_))
        ));
        assert!(matches!(db.create_dns_rule("corp.example.com", &[], "", true, server_ip), Err(DbError::Invalid(_))));

        let r2 = db.create_dns_rule("Zeta.Example.", &[ns1], "  Zeta  ", true, server_ip).unwrap();
        let r1 = db.create_dns_rule("alpha.local", &[ns1, ns2], "Alpha", false, server_ip).unwrap();
        assert_eq!((r2.domain.as_str(), r2.label.as_str()), ("zeta.example", "Zeta"));
        assert_eq!(
            db.dns_rules().unwrap().iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(),
            ["alpha.local", "zeta.example"]
        );
        assert!(matches!(db.create_dns_rule("ALPHA.LOCAL", &[ns1], "", true, server_ip), Err(DbError::Conflict)));
        assert!(matches!(
            db.set_settings(&Settings { dns_domain: "zeta.example".into(), ..Settings::default() }),
            Err(DbError::DnsDomainConflict)
        ));

        let updated = db
            .update_dns_rule(r1.id, Some("beta.local"), Some(&[ns2]), Some("Beta"), Some(true), server_ip)
            .unwrap()
            .unwrap();
        assert_eq!(
            (updated.domain.as_str(), updated.label.as_str(), updated.enabled, &updated.nameservers),
            ("beta.local", "Beta", true, &vec![ns2])
        );
        assert!(db.delete_dns_rule(r1.id).unwrap() && !db.delete_dns_rule(r1.id).unwrap());
    }

    #[test]
    fn migrating_exit_node_columns_and_settings_exit_dns() {
        let (db, u) = db_with_user();
        let dev = db.create_device(u.id, "exit-gw", "k-exit", ip(2)).unwrap();
        db.c()
            .execute_batch("ALTER TABLE devices DROP COLUMN exit_node_enabled; ALTER TABLE devices DROP COLUMN exit_node_approved;")
            .unwrap();
        let db = reopen(reopen(db));
        let d = db.device(dev).unwrap().unwrap();
        assert_eq!((d.exit_node_enabled, d.exit_node_approved), (false, false));

        // Local opt-in & admin approval work independently of gateway_enabled.
        assert!(db.device_report(dev, "exit-gw", "linux-x86_64", "0.5.0", None, None, false, true).unwrap());
        assert!(!db.device_report(dev, "exit-gw", "linux-x86_64", "0.5.0", None, None, false, true).unwrap());
        db.edit_device(dev, None, None, None, Some(true), None, None).unwrap();
        let d = db.device(dev).unwrap().unwrap();
        assert_eq!((d.gateway_enabled, d.exit_node_enabled, d.exit_node_approved), (false, true, true));

        assert!(db.set_device_exit_node_enabled(dev, false).unwrap());
        assert!(!db.set_device_exit_node_enabled(dev, false).unwrap());
        assert!(!db.device(dev).unwrap().unwrap().exit_node_enabled);

        // Ineligible OS cannot approve exit node or opt in locally.
        let mac = db.create_device(u.id, "macbook", "k-mac", ip(3)).unwrap();
        db.device_report(mac, "macbook", "macos-aarch64", "0.5.0", None, None, false, true).unwrap();
        assert!(!db.device(mac).unwrap().unwrap().exit_node_enabled);
        assert!(matches!(db.edit_device(mac, None, None, None, Some(true), None, None), Err(DbError::Invalid(_))));
        assert!(!db.set_device_exit_node_enabled(mac, true).unwrap());

        // Settings exit_dns validation, deduplication, and max 4 enforcement.
        assert_eq!(db.settings().unwrap().exit_dns, Vec::<String>::new());
        let saved = db
            .set_settings(&Settings {
                exit_dns: vec![" 1.1.1.1 ".into(), "9.9.9.9".into(), "1.1.1.1".into()],
                ..Settings::default()
            })
            .unwrap();
        assert_eq!(saved.exit_dns, vec!["1.1.1.1", "9.9.9.9"]);
        assert_eq!(db.settings().unwrap().exit_dns, vec!["1.1.1.1", "9.9.9.9"]);

        for bad in [
            vec!["127.0.0.1".into()],
            vec!["0.0.0.0".into()],
            vec!["169.254.1.1".into()],
            vec!["224.0.0.1".into()],
            vec!["240.0.0.1".into()],
            vec!["1.1.1.1:53".into()],
            vec!["not-an-ip".into()],
            vec!["1.1.1.1".into(), "1.0.0.1".into(), "8.8.8.8".into(), "8.8.4.4".into(), "9.9.9.9".into()],
        ] {
            assert!(
                matches!(
                    db.set_settings(&Settings { exit_dns: bad.clone(), ..Settings::default() }),
                    Err(DbError::Invalid(_))
                ),
                "{bad:?}"
            );
        }
    }
}
