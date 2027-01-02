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

/// Remote-update consent reported by an agent on its control poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateConsent<'a> {
    /// Agent did not report remote-update capability (for example, Android).
    Unreported,
    /// Agent supports remote updates, but local opt-in is currently disabled.
    Disabled,
    /// Agent opted in to remote updates under a validated consent generation token.
    Enabled(&'a str),
}

/// Result of a storage operation.
pub type DbResult<T> = Result<T, DbError>;

fn conflict(e: rusqlite::Error) -> DbError {
    match &e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => DbError::Conflict,
        _ => DbError::Sqlite(e),
    }
}

const SCHEMA_VERSION: i32 = 1;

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
    name TEXT NOT NULL, public_key TEXT NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, hostname TEXT NOT NULL DEFAULT '',
    os TEXT NOT NULL DEFAULT '', agent_version TEXT NOT NULL DEFAULT '', last_seen_at INTEGER,
    gateway_enabled INTEGER NOT NULL DEFAULT 0, dns_name TEXT NOT NULL DEFAULT '',
    exit_node_enabled INTEGER NOT NULL DEFAULT 0, exit_node_approved INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_dns_name ON devices(dns_name) WHERE dns_name != '';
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

/// Whether `device` is running on a gateway-eligible OS.
#[must_use]
pub fn is_gateway_eligible_device(device: &Device) -> bool {
    is_gateway_eligible_os(&device.os)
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
#[derive(Clone, Copy)]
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

const DEVICE_SELECT: &str = "SELECT d.id, d.user_id, d.name, d.public_key, d.address, d.enabled, d.created_at, \
     d.hostname, d.os, d.agent_version, d.last_seen_at, d.gateway_enabled, d.dns_name, \
     d.exit_node_enabled, d.exit_node_approved, \
     u.allowed, u.target, u.generation, u.channel \
     FROM devices d LEFT JOIN device_updates u ON u.device_id = d.id";

fn device_row(r: &Row<'_>) -> DbResult<Device> {
    let address: String = r.get(4)?;
    Ok(Device {
        id: r.get(0)?,
        user_id: r.get(1)?,
        name: r.get(2)?,
        public_key: r.get(3)?,
        address: address.parse().map_err(|_| DbError::Corrupt("devices.address"))?,
        enabled: r.get(5)?,
        created_at: r.get(6)?,
        hostname: r.get(7)?,
        os: r.get(8)?,
        agent_version: r.get(9)?,
        last_seen_at: r.get(10)?,
        gateway_enabled: r.get(11)?,
        dns_name: r.get(12)?,
        exit_node_enabled: r.get(13)?,
        exit_node_approved: r.get(14)?,
        remote_updates: r.get(15)?,
        update_target: r.get(16)?,
        update_generation: r.get(17)?,
        update_channel: r.get::<_, Option<String>>(18)?.as_deref().and_then(UpdateChannel::parse).unwrap_or_default(),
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

fn seed_identities(tx: &Connection) -> DbResult<()> {
    for (kind, table) in [("user", "users"), ("device", "devices"), ("group", "device_groups")] {
        let sql = format!(
            "INSERT INTO identity_sequences (kind, last_id)
             SELECT ?1, COALESCE(MAX(id), 0) FROM {table} WHERE true
             ON CONFLICT(kind) DO UPDATE SET last_id = MAX(last_id, excluded.last_id)"
        );
        tx.execute(&sql, [kind])?;
    }
    Ok(())
}

fn migrate_v0_to_v1(tx: &Connection) -> DbResult<()> {
    tx.execute_batch(SCHEMA)?;
    // Preserve high-water marks before removing retired manual devices so their IDs are never reused.
    seed_identities(tx)?;
    let has_kind: bool =
        tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('devices') WHERE name = 'kind')", [], |r| {
            r.get(0)
        })?;
    if has_kind {
        tx.execute_batch(
            "DELETE FROM device_routes WHERE device_id IN (SELECT id FROM devices WHERE kind = 'manual');
             DELETE FROM device_updates WHERE device_id IN (SELECT id FROM devices WHERE kind = 'manual');
             DELETE FROM device_group_members WHERE device_id IN (SELECT id FROM devices WHERE kind = 'manual');
             DELETE FROM reg_receipts WHERE device_id IN (SELECT id FROM devices WHERE kind = 'manual');
             DELETE FROM devices WHERE kind = 'manual';
             CREATE TABLE devices_new (
                 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                 name TEXT NOT NULL, public_key TEXT NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE,
                 enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, hostname TEXT NOT NULL DEFAULT '',
                 os TEXT NOT NULL DEFAULT '', agent_version TEXT NOT NULL DEFAULT '', last_seen_at INTEGER,
                 gateway_enabled INTEGER NOT NULL DEFAULT 0, dns_name TEXT NOT NULL DEFAULT '',
                 exit_node_enabled INTEGER NOT NULL DEFAULT 0, exit_node_approved INTEGER NOT NULL DEFAULT 0);
             INSERT INTO devices_new (
                 id, user_id, name, public_key, address, enabled, created_at, hostname, os, agent_version,
                 last_seen_at, gateway_enabled, dns_name, exit_node_enabled, exit_node_approved)
             SELECT
                 id, user_id, name, public_key, address, enabled, created_at, hostname, os, agent_version,
                 last_seen_at, gateway_enabled, dns_name, exit_node_enabled, exit_node_approved
             FROM devices;
             DROP TABLE devices;
             ALTER TABLE devices_new RENAME TO devices;
             CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_dns_name ON devices(dns_name) WHERE dns_name != '';",
        )?;
    }
    tx.execute("UPDATE device_updates SET allowed = 0, target = NULL WHERE generation IS NULL", [])?;
    let separate_dns_domain: Option<String> =
        tx.query_row("SELECT value FROM settings WHERE key = 'dns_domain'", [], |r| r.get(0)).optional()?;
    if let Some(domain) = separate_dns_domain {
        let mut settings: Settings = tx
            .query_row("SELECT value FROM settings WHERE key = 'settings'", [], |r| r.get::<_, String>(0))
            .optional()?
            .map(|v| serde_json::from_str(&v).map_err(|_| DbError::Corrupt("settings")))
            .transpose()?
            .unwrap_or_default();
        settings.dns_domain = domain;
        let json = serde_json::to_string(&settings).map_err(|_| DbError::Corrupt("settings"))?;
        tx.execute(
            "INSERT INTO settings (key, value) VALUES ('settings', ?1)
             ON CONFLICT(key) DO UPDATE SET value = ?1",
            [&json],
        )?;
        tx.execute("DELETE FROM settings WHERE key = 'dns_domain'", [])?;
    }
    let fk_violation: Option<String> = tx.query_row("PRAGMA foreign_key_check", [], |r| r.get(0)).optional()?;
    if fk_violation.is_some() {
        return Err(DbError::Corrupt("foreign_key_check"));
    }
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
        "INSERT INTO devices (user_id, name, public_key, address, created_at, id, dns_name) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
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
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        // Keep the page cache small: this runs on 512 MB VPSes.
        conn.pragma_update(None, "cache_size", -2000)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let version: i32 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        match version {
            SCHEMA_VERSION => {}
            0 => {
                // Disable foreign keys outside the transaction so table rebuilds succeed;
                // migrate_v0_to_v1 validates referential integrity via PRAGMA foreign_key_check.
                conn.pragma_update(None, "foreign_keys", "OFF")?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let current: i32 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
                match current {
                    SCHEMA_VERSION => {}
                    0 => {
                        let has_tables: bool = tx.query_row(
                            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%')",
                            [],
                            |r| r.get(0),
                        )?;
                        if has_tables {
                            migrate_v0_to_v1(&tx)?;
                        } else {
                            tx.execute_batch(SCHEMA)?;
                            tx.execute_batch(
                                "INSERT INTO identity_sequences (kind, last_id) VALUES ('user', 0), ('device', 0), ('group', 0);",
                            )?;
                        }
                        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                    }
                    _ => return Err(DbError::Invalid("unsupported database schema version")),
                }
                tx.commit()?;
            }
            _ => return Err(DbError::Invalid("unsupported database schema version")),
        }
        conn.pragma_update(None, "foreign_keys", "ON")?;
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
    /// [`DbError::Invalid`] on invalid DNS label, unknown group, or approving an ineligible device as an exit node;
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
                    let os: Option<String> =
                        tx.query_row("SELECT os FROM devices WHERE id = ?1", [id], |r| r.get(0)).optional()?;
                    if let Some(os) = os
                        && !is_gateway_eligible_os(&os)
                    {
                        return Err(DbError::Invalid("Only Linux and OpenWrt devices can act as exit nodes."));
                    }
                }
                tx.execute("UPDATE devices SET exit_node_approved = ?1 WHERE id = ?2", params![approved, id])?;
            }
            if let Some(e) = enabled {
                if e {
                    let row: Option<(i64, String, bool)> = tx
                        .query_row("SELECT user_id, name, enabled FROM devices WHERE id = ?1", [id], |r| r.try_into())
                        .optional()?;
                    if let Some((user_id, dev_name, was_enabled)) = row
                        && !was_enabled
                    {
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
        remote_updates: UpdateConsent<'_>,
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
            match remote_updates {
                UpdateConsent::Unreported => {
                    tx.execute("DELETE FROM device_updates WHERE device_id = ?1", [id])?;
                }
                UpdateConsent::Disabled => {
                    let channel = update_channel.unwrap_or_default();
                    tx.execute(
                        "INSERT INTO device_updates (device_id, allowed, generation, channel) VALUES (?1, 0, NULL, ?2)
                         ON CONFLICT(device_id) DO UPDATE SET allowed = 0, generation = NULL, channel = ?2, target = NULL",
                        params![id, channel.as_str()],
                    )?;
                }
                UpdateConsent::Enabled(generation) => {
                    let channel = update_channel.unwrap_or_default();
                    tx.execute(
                        "INSERT INTO device_updates (device_id, allowed, generation, channel) VALUES (?1, 1, ?2, ?3)
                         ON CONFLICT(device_id) DO UPDATE SET allowed = 1, generation = ?2, channel = ?3,
                         target = CASE WHEN generation = ?2 AND channel = ?3 THEN target ELSE NULL END",
                        params![id, generation, channel.as_str()],
                    )?;
                    if let Some(target) = Self::read_update_target(tx, id, generation)?
                        && !warren_proto::is_update_available(channel, &target, version)
                    {
                        tx.execute("UPDATE device_updates SET target = NULL WHERE device_id = ?1", [id])?;
                    }
                }
            }
            Ok(previous_gateway != gateway_enabled
                || previous_exit_node != exit_node_enabled
                || is_gateway_eligible_os(&previous_os) != eligible)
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

    fn read_update_target(conn: &Connection, id: i64, generation: &str) -> DbResult<Option<String>> {
        Ok(conn
            .query_row(
                "SELECT target FROM device_updates
                 WHERE device_id = ?1 AND allowed AND generation = ?2 AND target IS NOT NULL",
                params![id, generation],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The release requested for an opted-in device.
    ///
    /// # Errors
    /// On database failure.
    pub fn agent_update_target(&self, id: i64, generation: &str) -> DbResult<Option<String>> {
        Self::read_update_target(&self.c(), id, generation)
    }

    /// Queues a release if the device still reports the version and consent seen by the caller.
    ///
    /// # Errors
    /// On database failure.
    pub(crate) fn request_agent_update(&self, device: &Device, target: &str) -> DbResult<UpdateRequest> {
        let Some(generation) = device.update_generation.as_deref() else {
            return Ok(UpdateRequest::DeviceChanged);
        };
        let id = device.id;
        self.immediate_transaction(|tx| {
            let queued = tx
                .query_row(
                    "SELECT u.target FROM device_updates u JOIN devices d ON d.id = u.device_id
                     WHERE d.id = ?1 AND d.enabled AND d.agent_version = ?2 AND u.allowed
                     AND u.generation = ?3 AND u.channel = ?4",
                    params![id, device.agent_version, generation, device.update_channel.as_str()],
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

    /// Consumes a token and creates its device atomically, recording a signed
    /// idempotent receipt. Returns `None` if the token was already used,
    /// expired, or its owner is disabled.
    ///
    /// # Errors
    /// [`DbError::Conflict`] if the key or address is taken.
    pub fn register_device(
        &self,
        token_id: &str,
        name: &str,
        public_key: &str,
        address: Ipv4Addr,
        receipt: ReceiptSigner<'_>,
    ) -> DbResult<Option<i64>> {
        self.immediate_transaction(|tx| {
            let time = now();
            let token: Option<(i64, Option<String>)> = tx
                .query_row(
                    "UPDATE reg_tokens SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL AND expires_at > ?1
                     AND EXISTS (SELECT 1 FROM users WHERE id = user_id AND NOT disabled)
                     RETURNING user_id, group_ids",
                    params![time, token_id],
                    |r| r.try_into(),
                )
                .optional()?;
            let Some((user, group_ids)) = token else { return Ok(None) };
            let group_ids = parse_group_ids(group_ids)?;
            let id = insert_device(tx, user, name, public_key, address, time)?;
            attach_device_groups(tx, user, id, group_ids.as_deref())?;
            let device = read_device(tx, id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            tx.execute(
                "INSERT INTO reg_receipts (token_id, device_id, request_hash, reply) VALUES (?1, ?2, ?3, ?4)",
                params![token_id, id, receipt.request_hash, (receipt.sign)(&device)],
            )?;
            tx.execute("UPDATE reg_tokens SET secret = X'' WHERE id = ?1", [token_id])?;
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
        match v {
            Some(v) => serde_json::from_str(&v).map_err(|_| DbError::Corrupt("settings")),
            None => Ok(Settings::default()),
        }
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
            tx.execute(
                "INSERT INTO settings (key, value) VALUES ('settings', ?1) ON CONFLICT(key) DO UPDATE SET value = ?1",
                [&json],
            )?;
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

    fn user_version(db: &Db) -> i32 {
        db.c().pragma_query_value(None, "user_version", |r| r.get(0)).unwrap()
    }

    fn has_column(db: &Db, table: &str, column: &str) -> bool {
        db.c()
            .query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)", [table, column], |r| {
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
    fn fresh_db_initializes_canonical_schema_at_user_version_1() {
        let db = Db::memory().unwrap();
        assert_eq!(user_version(&db), SCHEMA_VERSION);
        assert!(!has_column(&db, "devices", "kind"));
        let fk: i32 = db.c().pragma_query_value(None, "foreign_keys", |r| r.get(0)).unwrap();
        assert_eq!(fk, 1);
        let idx_exists: bool = db
            .c()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_devices_dns_name')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(idx_exists);
        let seqs: Vec<(String, i64)> =
            collect(&db.c(), "SELECT kind, last_id FROM identity_sequences ORDER BY kind", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(seqs, vec![("device".into(), 0), ("group".into(), 0), ("user".into(), 0)]);

        db.set_settings(&Settings { dns_domain: "mesh.example.com".into(), ..Settings::default() }).unwrap();
        let separate_row: Option<String> = db
            .c()
            .query_row("SELECT value FROM settings WHERE key = 'dns_domain'", [], |r| r.get(0))
            .optional()
            .unwrap();
        assert_eq!(separate_row, None);
        assert_eq!(db.settings().unwrap().dns_domain, "mesh.example.com");

        let db = reopen(db);
        assert_eq!(user_version(&db), SCHEMA_VERSION);
        assert_eq!(db.settings().unwrap().dns_domain, "mesh.example.com");

        let future = Connection::open_in_memory().unwrap();
        future.pragma_update(None, "user_version", SCHEMA_VERSION + 1).unwrap();
        assert!(matches!(Db::init(future), Err(DbError::Invalid(_))));
    }

    const PRE_VERSIONED_FIXTURE: &str = "\
        CREATE TABLE roles (id TEXT PRIMARY KEY, name TEXT NOT NULL, permissions TEXT NOT NULL);
        INSERT INTO roles VALUES ('admin', 'Administrator', '[\"*\"]'), ('user', 'User', '[]');
        CREATE TABLE users (
            id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
            role_id TEXT NOT NULL REFERENCES roles(id), disabled INTEGER NOT NULL DEFAULT 0,
            totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
        CREATE TABLE sessions (
            id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, csrf TEXT NOT NULL,
            mfa_passed INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL, ip TEXT NOT NULL, user_agent TEXT NOT NULL);
        CREATE TABLE api_tokens (
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, last_used_at INTEGER);
        CREATE TABLE devices (
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL, public_key TEXT NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, hostname TEXT NOT NULL DEFAULT '',
            os TEXT NOT NULL DEFAULT '', agent_version TEXT NOT NULL DEFAULT '', last_seen_at INTEGER,
            gateway_enabled INTEGER NOT NULL DEFAULT 0, dns_name TEXT NOT NULL DEFAULT '',
            exit_node_enabled INTEGER NOT NULL DEFAULT 0, exit_node_approved INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE dns_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL UNIQUE, nameservers TEXT NOT NULL,
            label TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL);
        CREATE TABLE device_routes (
            id INTEGER PRIMARY KEY AUTOINCREMENT, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
            cidr TEXT NOT NULL, label TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL, UNIQUE(device_id, cidr));
        CREATE TABLE device_updates (
            device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
            allowed INTEGER NOT NULL, target TEXT, generation TEXT, channel TEXT NOT NULL DEFAULT 'release');
        CREATE TABLE device_groups (
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL, is_default INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
            UNIQUE(user_id, name COLLATE NOCASE));
        CREATE TABLE device_group_members (
            group_id INTEGER NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
            device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, PRIMARY KEY (group_id, device_id));
        CREATE TABLE reg_tokens (
            id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, secret BLOB NOT NULL,
            name TEXT NOT NULL DEFAULT '', group_ids TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
            used_at INTEGER);
        CREATE TABLE reg_receipts (
            token_id TEXT PRIMARY KEY REFERENCES reg_tokens(id) ON DELETE CASCADE,
            device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, request_hash TEXT NOT NULL, reply TEXT NOT NULL);
        CREATE TABLE acl_rules (
            id INTEGER PRIMARY KEY, src TEXT NOT NULL, dst TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
        CREATE TABLE audit (
            id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor_id INTEGER, actor TEXT NOT NULL,
            ip TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, details TEXT NOT NULL);
        CREATE TABLE invites (
            id TEXT PRIMARY KEY, role_id TEXT NOT NULL REFERENCES roles(id), created_by INTEGER,
            created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_by INTEGER, used_at INTEGER);
        CREATE TABLE identity_sequences (
            kind TEXT PRIMARY KEY, last_id INTEGER NOT NULL CHECK(typeof(last_id) = 'integer'));
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

        INSERT INTO identity_sequences VALUES ('device', 40);
        INSERT INTO users VALUES (4, 'alice', 'hash-a', 'admin', 0, NULL, 0, 100);
        INSERT INTO device_groups VALUES (7, 4, 'Default', 1, 100);
        INSERT INTO devices VALUES
            (10, 4, 'router', 'k-agent', '10.77.0.2', 'agent', 1, 100, 'router', 'linux-x86_64', '0.5.0', 200, 1, 'router', 1, 1),
            (11, 4, 'laptop', 'k-laptop', '10.77.0.3', 'agent', 1, 101, 'laptop', 'macos-aarch64', '0.5.0', 201, 0, 'laptop', 0, 0),
            (15, 4, 'old-manual', 'k-manual', '10.77.0.4', 'manual', 0, 102, '', '', '', NULL, 0, 'old-manual', 0, 0);
        INSERT INTO device_group_members VALUES (7, 10), (7, 11), (7, 15);
        INSERT INTO device_routes (device_id, cidr, label, enabled, created_at) VALUES
            (10, '192.168.10.0/24', 'LAN', 1, 100),
            (15, '192.168.20.0/24', 'Legacy', 1, 102);
        INSERT INTO device_updates VALUES
            (10, 1, '0.6.0', '0123456789abcdef0123456789abcdef:1', 'release'),
            (11, 1, '0.6.0', NULL, 'release'),
            (15, 1, '0.6.0', NULL, 'release');
        INSERT INTO reg_tokens VALUES
            ('t-agent', 4, X'01', 'router', NULL, 100, 9999999999, 100),
            ('t-manual', 4, X'02', 'old-manual', NULL, 100, 9999999999, 100);
        INSERT INTO reg_receipts VALUES
            ('t-agent', 10, 'h-agent', 'ok'),
            ('t-manual', 15, 'h-manual', 'legacy');
        INSERT INTO acl_rules VALUES (1, 'device:10', 'device:11', 'keep', 100);
        INSERT INTO dns_rules (domain, nameservers, label, enabled, created_at)
            VALUES ('corp.local', '192.168.10.53', 'Corp', 1, 100);
        INSERT INTO api_tokens VALUES (1, 4, 'cli', 'tok-hash', 100, NULL);
        INSERT INTO audit VALUES (1, 100, 4, 'alice', '127.0.0.1', 'user.create', 'alice', '');
        INSERT INTO settings VALUES
            ('settings', '{\"registration\":\"invite\",\"require_2fa\":true,\"session_ttl_hours\":72,\"token_ttl_minutes\":30,\"dns_domain\":\"old.internal\",\"exit_dns\":[\"1.1.1.1\"]}'),
            ('dns_domain', 'corp.mesh'),
            ('server_update_channel', 'main');";

    #[test]
    fn migrating_pre_versioned_db_preserves_live_data_atomically() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(PRE_VERSIONED_FIXTURE).unwrap();

        let db = Db::init(conn).unwrap();
        assert_eq!(user_version(&db), SCHEMA_VERSION);
        assert!(!has_column(&db, "devices", "kind"));
        let fk: i32 = db.c().pragma_query_value(None, "foreign_keys", |r| r.get(0)).unwrap();
        let idx_exists: bool = db
            .c()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_devices_dns_name')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!((fk, idx_exists), (1, true));

        // Live agent devices and all related state survive intact; retired manual device is removed.
        let devices = db.devices().unwrap();
        assert_eq!(devices.iter().map(|d| d.id).collect::<Vec<_>>(), [10, 11]);
        let router = &devices[0];
        assert_eq!(
            (
                router.name.as_str(),
                router.dns_name.as_str(),
                router.gateway_enabled,
                router.exit_node_enabled,
                router.exit_node_approved,
                router.remote_updates,
                router.update_target.as_deref(),
                router.update_generation.as_deref(),
            ),
            (
                "router",
                "router",
                true,
                true,
                true,
                Some(true),
                Some("0.6.0"),
                Some("0123456789abcdef0123456789abcdef:1")
            )
        );
        assert_eq!((devices[1].remote_updates, devices[1].update_target.as_deref()), (Some(false), None));
        assert_eq!(db.device_group_members().unwrap(), [(7, 10), (7, 11)]);
        assert_eq!(db.all_device_routes().unwrap().len(), 1);
        assert_eq!(db.all_device_routes().unwrap()[0].device_id, 10);
        assert_eq!(db.registration_receipt("t-agent", "h-agent").unwrap(), Some((10, "ok".into())));
        assert_eq!(db.registration_receipt("t-manual", "h-manual").unwrap(), None);
        assert_eq!(
            (
                db.users().unwrap().len(),
                db.api_tokens_of(4).unwrap().len(),
                db.acl_rules().unwrap().len(),
                db.dns_rules().unwrap().len(),
                db.audit_page(None, None, 10).unwrap().len(),
                db.server_update_channel().unwrap(),
            ),
            (1, 1, 1, 1, 1, Some(UpdateChannel::Main))
        );

        // Separate dns_domain row folded into settings JSON and removed.
        let settings = db.settings().unwrap();
        assert_eq!(
            (settings.registration, settings.require_2fa, settings.dns_domain.as_str(), &settings.exit_dns),
            (Registration::Invite, true, "corp.mesh", &vec!["1.1.1.1".to_string()])
        );
        let separate: Option<String> = db
            .c()
            .query_row("SELECT value FROM settings WHERE key = 'dns_domain'", [], |r| r.get(0))
            .optional()
            .unwrap();
        assert_eq!(separate, None);

        // Identity sequences preserve existing high-water marks (device=40) and seed missing kinds.
        let new_user = db.create_user("bob", "h", "user").unwrap();
        assert_eq!(new_user.id, 5);
        let new_dev = db.create_device(new_user.id, "box", "k-new", ip(5)).unwrap();
        assert_eq!(new_dev, 41);
        assert!(db.device_groups().unwrap().iter().any(|g| g.user_id == new_user.id && g.id == 8));

        // Deleting a surviving device cascades cleanly through child tables referencing rebuilt `devices`.
        assert!(db.delete_device(10).unwrap());
        assert_eq!(db.all_device_routes().unwrap(), []);
        assert_eq!(db.registration_receipt("t-agent", "h-agent").unwrap(), None);
        assert!(!db.device_group_members().unwrap().contains(&(7, 10)));

        let db = reopen(db);
        assert_eq!((user_version(&db), db.devices().unwrap().len()), (SCHEMA_VERSION, 2));
    }

    #[test]
    fn migrating_v0_folds_dns_domain_without_settings_row() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO settings VALUES ('dns_domain', '');",
        )
        .unwrap();
        let db = Db::init(conn).unwrap();
        assert_eq!(user_version(&db), SCHEMA_VERSION);
        assert_eq!(db.settings().unwrap(), Settings { dns_domain: String::new(), ..Settings::default() });
        let separate: Option<String> = db
            .c()
            .query_row("SELECT value FROM settings WHERE key = 'dns_domain'", [], |r| r.get(0))
            .optional()
            .unwrap();
        assert_eq!(separate, None);
    }

    #[test]
    fn failed_v0_migration_rolls_back_atomically() {
        let dir = std::env::temp_dir().join(format!("warren-v0-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("warren.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE roles (id TEXT PRIMARY KEY, name TEXT NOT NULL, permissions TEXT NOT NULL);
                 INSERT INTO roles VALUES ('user', 'User', '[]');
                 CREATE TABLE users (
                     id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
                     role_id TEXT NOT NULL REFERENCES roles(id), disabled INTEGER NOT NULL DEFAULT 0,
                     totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                 CREATE TABLE devices (
                     id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                     name TEXT NOT NULL, public_key TEXT NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
                     enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, hostname TEXT NOT NULL DEFAULT '',
                     os TEXT NOT NULL DEFAULT '', agent_version TEXT NOT NULL DEFAULT '', last_seen_at INTEGER,
                     gateway_enabled INTEGER NOT NULL DEFAULT 0, dns_name TEXT NOT NULL DEFAULT '',
                     exit_node_enabled INTEGER NOT NULL DEFAULT 0, exit_node_approved INTEGER NOT NULL DEFAULT 0);
                 CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO users VALUES (1, 'alice', 'h', 'user', 0, NULL, 0, 1);
                 INSERT INTO devices VALUES (1, 1, 'box', 'k', '10.77.0.2', 'agent', 1, 1, '', '', '', NULL, 0, 'box', 0, 0);
                 INSERT INTO settings VALUES ('settings', 'not-json'), ('dns_domain', 'corp.mesh');",
            )
            .unwrap();
        }
        assert!(matches!(Db::open(&path), Err(DbError::Corrupt("settings"))));
        let conn = Connection::open(&path).unwrap();
        let ver: i32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        let has_kind: bool = conn
            .query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('devices') WHERE name = 'kind')", [], |r| {
                r.get(0)
            })
            .unwrap();
        let dev_count: i64 = conn.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0)).unwrap();
        assert_eq!((ver, has_kind, dev_count), (0, true, 1));
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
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
        let signer = |hash| ReceiptSigner { request_hash: hash, sign: &|_| "signed reply".into() };
        let id = db.register_device("abc", "box", "key1", ip(2), signer("h1")).unwrap();
        assert!(id.is_some());
        assert_eq!(db.register_device("abc", "box", "key2", ip(3), signer("h2")).unwrap(), None);
        let d = db.device(id.unwrap()).unwrap().unwrap();
        assert_eq!((d.address, d.user_id), (ip(2), u.id));
    }

    #[test]
    fn expired_tokens_are_rejected() {
        let (db, u) = db_with_user();
        db.create_reg_token(&tok("old", u.id, now() - 1)).unwrap();
        let signer = ReceiptSigner { request_hash: "h", sign: &|_| "signed reply".into() };
        assert_eq!(db.register_device("old", "x", "k", ip(2), signer).unwrap(), None);
    }

    #[test]
    fn receipt_requires_an_active_owner_and_unexpired_token() {
        let (db, user) = db_with_user();
        db.create_reg_token(&tok("receipt", user.id, now() + 60)).unwrap();
        let signer = ReceiptSigner { request_hash: "hash", sign: &|_| "signed reply".into() };
        let id = db.register_device("receipt", "phone", "key", ip(2), signer).unwrap().unwrap();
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
    fn device_groups_default_membership() {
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
    }

    #[test]
    fn device_report_tracks_gateway_enabled() {
        let (db, u) = db_with_user();
        let dev = db.create_device(u.id, "gw", "k-gw", ip(2)).unwrap();
        assert!(!db.device(dev).unwrap().unwrap().gateway_enabled);
        assert!(
            db.device_report(dev, "gw", "linux-x86_64", "0.4.0", UpdateConsent::Unreported, None, true, false).unwrap()
        );
        assert!(
            !db.device_report(dev, "gw", "linux-x86_64", "0.4.0", UpdateConsent::Unreported, None, true, false)
                .unwrap()
        );
        assert!(db.device(dev).unwrap().unwrap().gateway_enabled);
        assert!(
            db.device_report(dev, "gw", "linux-x86_64", "0.4.0", UpdateConsent::Unreported, None, false, false)
                .unwrap()
        );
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
    fn device_dns_name_allocation_and_validation() {
        let (db, u) = db_with_user();
        let d1 = db.create_device(u.id, "Laptop", "k1", ip(2)).unwrap();
        let d2 = db.create_device(u.id, "Laptop", "k2", ip(3)).unwrap();
        let d3 = db.create_device(u.id, "!!!", "k3", ip(4)).unwrap();
        let names = |db: &Db| [d1, d2, d3].map(|id| db.device(id).unwrap().unwrap().dns_name);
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
    fn exit_node_opt_in_and_settings_exit_dns() {
        let (db, u) = db_with_user();
        let dev = db.create_device(u.id, "exit-gw", "k-exit", ip(2)).unwrap();
        let d = db.device(dev).unwrap().unwrap();
        assert_eq!((d.exit_node_enabled, d.exit_node_approved), (false, false));

        // Local opt-in & admin approval work independently of gateway_enabled.
        assert!(
            db.device_report(dev, "exit-gw", "linux-x86_64", "0.5.0", UpdateConsent::Unreported, None, false, true)
                .unwrap()
        );
        assert!(
            !db.device_report(dev, "exit-gw", "linux-x86_64", "0.5.0", UpdateConsent::Unreported, None, false, true)
                .unwrap()
        );
        db.edit_device(dev, None, None, None, Some(true), None, None).unwrap();
        let d = db.device(dev).unwrap().unwrap();
        assert_eq!((d.gateway_enabled, d.exit_node_enabled, d.exit_node_approved), (false, true, true));

        assert!(
            db.device_report(dev, "exit-gw", "linux-x86_64", "0.5.0", UpdateConsent::Unreported, None, false, false)
                .unwrap()
        );
        assert!(
            !db.device_report(dev, "exit-gw", "linux-x86_64", "0.5.0", UpdateConsent::Unreported, None, false, false)
                .unwrap()
        );
        assert!(!db.device(dev).unwrap().unwrap().exit_node_enabled);

        // Ineligible OS cannot approve exit node or opt in locally.
        let mac = db.create_device(u.id, "macbook", "k-mac", ip(3)).unwrap();
        assert!(
            db.device_report(mac, "macbook", "macos-aarch64", "0.5.0", UpdateConsent::Unreported, None, false, true)
                .unwrap()
        );
        assert!(!db.device(mac).unwrap().unwrap().exit_node_enabled);
        assert!(matches!(db.edit_device(mac, None, None, None, Some(true), None, None), Err(DbError::Invalid(_))));
        assert!(
            !db.device_report(mac, "macbook", "macos-aarch64", "0.5.0", UpdateConsent::Unreported, None, false, true)
                .unwrap()
        );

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
