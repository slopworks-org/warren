//! Shared server state and the background tasks that keep it in sync.
//!
//! The database is the source of truth. After every change, [`AppState::rebuild`]
//! loads a fresh in-memory [`Snapshot`] that the API and the tunnel read
//! without touching SQLite, then wakes the tasks that push it to the
//! WireGuard backend and to long-polling agents.

use crate::acl::{Acl, Node, Rule};
use crate::auth::RateLimiter;
use crate::config::{Config, allocate_ip, server_ip};
use crate::db::{
    AuditEntry, Db, DbError, Device, DeviceGroup, DeviceKind, DeviceRoute, DnsRuleRecord, Settings, User,
    is_gateway_eligible_device, is_gateway_eligible_os,
};
use crate::lan::{self, LanReport, Seen};
use crate::relay::Relay;
use crate::tls::CertStore;
use crate::util::{fnv64, now};
use crate::wg::{Backend, PeerSpec, PeerStats};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{Notify, watch};
use warren_proto::dns::{domain_matches_or_is_subdomain, normalize_dns_label, normalize_internal_domain};
use warren_proto::{
    AgentConfig, DEFAULT_KEEPALIVE, DnsConfig, DnsHost, DnsRule, ExitNode, Ipv4Cidr, PeerConfig, PeerRoute,
    SubnetRoute, UpdateChannel, codec,
};

/// A device counts as online if it completed a handshake this recently.
/// Agents send a keepalive every 25 s, and WireGuard re-handshakes after 2 min,
/// so a connected device handshakes at least every ~145 s.
pub const ONLINE_WINDOW: i64 = 210;

/// What the API and the tunnel need, read without locking the database.
#[derive(Default)]
pub struct Snapshot {
    /// Users by id.
    pub users: HashMap<i64, User>,
    /// Role permissions by role id.
    pub roles: HashMap<String, Vec<String>>,
    /// Devices by id.
    pub devices: HashMap<i64, Device>,
    /// Configured subnet routes per device, sorted canonically by CIDR then id.
    pub device_routes: HashMap<i64, Vec<DeviceRoute>>,
    /// Device groups by id.
    pub groups: HashMap<i64, DeviceGroup>,
    /// Sorted group ids per device.
    pub device_groups: HashMap<i64, Vec<i64>>,
    /// Sorted device ids per group.
    pub group_devices: HashMap<i64, Vec<i64>>,
    /// Active device id by tunnel address.
    pub device_by_ip: HashMap<Ipv4Addr, i64>,
    /// Enabled devices, for the hub.
    pub peers: Vec<PeerSpec>,
    /// Compiled device-to-device ACL.
    pub acl: Acl,
    // Per-source route revisions are computed on demand for this snapshot.
    pub(crate) route_revisions: Mutex<HashMap<Ipv4Addr, String>>,
    /// Configured split DNS rules, sorted canonically by domain.
    pub dns_rules: Vec<DnsRuleRecord>,
    /// Admin-editable settings.
    pub settings: Settings,
    /// Server update channel override chosen via the admin UI/API.
    pub update_channel: Option<UpdateChannel>,
}

impl Snapshot {
    pub(crate) fn same_hub_policy(&self, other: &Self) -> bool {
        std::ptr::eq(self, other) || self.peers == other.peers
    }

    pub(crate) fn active_device(&self, id: i64) -> Option<&Device> {
        self.devices.get(&id).filter(|d| self.device_by_ip.get(&d.address) == Some(&id))
    }

    pub(crate) fn active_device_at(&self, ip: Ipv4Addr) -> Option<&Device> {
        self.active_device(*self.device_by_ip.get(&ip)?)
    }

    /// Permissions of a user's role.
    #[must_use]
    pub fn perms_of(&self, user: &User) -> &[String] {
        self.roles.get(&user.role).map_or(&[], Vec::as_slice)
    }
}

/// Rate limiters for abuse-prone endpoints.
pub struct Limits {
    /// Login attempts per client IP.
    pub login_ip: RateLimiter,
    /// Failed logins per user name.
    pub login_user: RateLimiter,
    /// Device registrations and setup attempts per client IP.
    pub register_ip: RateLimiter,
}

/// Why a tunnel address could not be assigned.
#[derive(Debug, Error)]
pub enum AllocError {
    /// Every address of the network is taken.
    #[error("the tunnel network has no free addresses left")]
    Exhausted,
    /// Storing the device failed.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// Everything request handlers and tasks share.
pub struct AppState {
    /// Parsed configuration.
    pub config: Config,
    /// Storage.
    pub db: Db,
    /// Tunnel network.
    pub network: Ipv4Cidr,
    /// Hub public key, base64.
    pub server_public_key: String,
    /// Key for HMAC-authenticated state such as route-directory revisions.
    pub cookie_key: [u8; 32],
    /// Certificates.
    pub certs: Arc<CertStore>,
    /// The WireGuard hub.
    pub backend: Backend,
    snapshot: RwLock<Arc<Snapshot>>,
    pub(crate) relay: Mutex<Relay>,
    rebuild_lock: Mutex<()>,
    generation: watch::Sender<u64>,
    stats: RwLock<HashMap<i64, PeerStats>>,
    /// HTTP-01 key authorizations by token.
    pub acme_challenges: RwLock<HashMap<String, String>>,
    /// One-time token for creating the first administrator.
    pub setup_token: Mutex<Option<String>>,
    /// Rate limiters.
    pub limits: Limits,
    /// Last TOTP step used per user, to refuse replays.
    pub totp_used: Mutex<HashMap<i64, u64>>,
    /// The latest release on GitHub, once checked.
    pub latest_release: RwLock<Option<crate::update::Release>>,
    /// The latest published main build, once checked.
    pub latest_main: RwLock<Option<crate::update::Release>>,
    /// Stops the server so that systemd restarts it into a staged update.
    pub restart: Notify,
    alloc: Mutex<()>,
    agent_reports: Mutex<HashMap<i64, (i64, String)>>,
    lan_reports: RwLock<HashMap<i64, LanReport>>,
    wan_capable: RwLock<HashSet<i64>>,
}

/// Capabilities advertised by an agent on its config long-poll.
#[derive(Clone, Copy, Default)]
#[expect(clippy::struct_excessive_bools, reason = "independent optional agent capability flags negotiated on poll")]
pub(crate) struct ClientCaps {
    pub(crate) subnets: bool,
    pub(crate) dns: bool,
    pub(crate) exit_nodes: bool,
    pub(crate) wan: bool,
}

fn is_active_gateway(device: &Device) -> bool {
    device.enabled && device.gateway_enabled && is_gateway_eligible_device(device)
}

fn is_active_exit_node(device: &Device) -> bool {
    device.enabled && device.exit_node_enabled && device.exit_node_approved && is_gateway_eligible_device(device)
}

fn sanitize_exit_name(raw: &str) -> String {
    let cleaned: String = raw.trim().chars().filter(|c| !c.is_control()).take(64).collect();
    cleaned.trim().to_string()
}

fn active_gateway_routes<'a>(
    snap: &'a Snapshot,
    device: &Device,
    overlay: Ipv4Cidr,
) -> impl Iterator<Item = (Ipv4Cidr, &'a DeviceRoute)> {
    let routes = is_active_gateway(device).then(|| snap.device_routes.get(&device.id)).flatten();
    routes.into_iter().flatten().filter(|r| r.enabled).filter_map(move |r| {
        let cidr = Ipv4Cidr::parse_subnet(&r.cidr).ok()?;
        (!cidr.overlaps(overlay)).then_some((cidr, r))
    })
}

/// A configured subnet route as returned by the admin API.
#[derive(Clone, Debug, Serialize)]
pub struct DeviceRouteView {
    /// Stored route fields.
    #[serde(flatten)]
    pub route: DeviceRoute,
    /// Whether the route is currently active on an eligible gateway agent.
    pub active: bool,
}

impl DeviceRouteView {
    /// Combines a stored route with its owning device to compute whether it is active.
    #[must_use]
    pub fn from_parts(device: &Device, route: DeviceRoute) -> Self {
        Self { active: is_active_gateway(device) && route.enabled, route }
    }
}

/// Gateway device routing one or more nameservers of a split DNS rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DnsRuleGateway {
    /// Gateway device id.
    pub device_id: i64,
    /// Gateway device display name.
    pub device_name: String,
    /// Subnet CIDR covering the nameserver IP.
    pub cidr: String,
    /// Whether the route is currently active on an eligible gateway.
    pub active: bool,
}

/// A split DNS rule with resolved gateway hints for the admin API/UI.
#[derive(Clone, Debug, Serialize)]
pub struct DnsRuleView {
    /// Stored split DNS rule fields.
    #[serde(flatten)]
    pub rule: DnsRuleRecord,
    /// Gateway routes covering any of this rule's nameserver IPs.
    pub gateways: Vec<DnsRuleGateway>,
}

/// Device fields plus live tunnel state, as the API shows them.
#[derive(Serialize)]
pub struct DeviceView {
    /// Stored fields.
    #[serde(flatten)]
    pub device: Device,
    /// Full internal DNS name (`<dns_name>.<dns_domain>`), when internal naming is enabled.
    pub dns_fqdn: Option<String>,
    /// Configured subnet routes on this device.
    pub routes: Vec<DeviceRouteView>,
    /// Number of active device pairs for which the hub requires end-to-end encryption.
    pub e2ee_peer_count: usize,
    /// Latest stable release for a device running the agent.
    pub agent_latest_version: Option<String>,
    /// Whether a newer release exists for the reported version.
    pub agent_outdated: bool,
    /// Owner's user name.
    pub owner: String,
    /// Device groups this device belongs to.
    pub group_ids: Vec<i64>,
    /// Handshake within [`ONLINE_WINDOW`].
    pub online: bool,
    /// Unix time of the last handshake.
    pub last_handshake: Option<i64>,
    /// Bytes from the device.
    pub rx_bytes: u64,
    /// Bytes to the device.
    pub tx_bytes: u64,
    /// Public address the device connects from.
    pub endpoint: Option<String>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn rlock<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
}

fn wlock<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(PoisonError::into_inner)
}

/// Drops trailing `dns_host` entries if needed so the encoded config fits within `max_bytes`
/// (leaving headroom for the HTTP response headers and the 63-bit decimal `version` field).
pub(crate) fn trim_dns_hosts_to_budget(cfg: &mut AgentConfig, max_bytes: usize) {
    let limit = max_bytes.saturating_sub(18 + 1024);
    if cfg.dns.hosts.is_empty() || cfg.to_kv().encode().len() <= limit {
        return;
    }
    let mut excess = cfg.to_kv().encode().len() - limit;
    while excess > 0
        && let Some(host) = cfg.dns.hosts.pop()
    {
        excess = excess.saturating_sub("dns_host=".len() + host.name.len() + 1 + host.address.to_string().len() + 1);
    }
    while !cfg.dns.hosts.is_empty() && cfg.to_kv().encode().len() > limit {
        cfg.dns.hosts.pop();
    }
}

impl AppState {
    /// Assembles the state; call [`AppState::rebuild`] before serving.
    #[must_use]
    pub fn new(
        config: Config,
        db: Db,
        server_key: &[u8; 32],
        cookie_key: [u8; 32],
        certs: Arc<CertStore>,
        backend: Backend,
    ) -> AppState {
        let public = x25519_dalek::x25519(*server_key, x25519_dalek::X25519_BASEPOINT_BYTES);
        let minute = Duration::from_secs(60);
        AppState {
            network: config.network(),
            config,
            db,
            server_public_key: codec::encode_key(&public),
            cookie_key,
            certs,
            backend,
            snapshot: RwLock::new(Arc::new(Snapshot::default())),
            relay: Mutex::default(),
            rebuild_lock: Mutex::new(()),
            generation: watch::Sender::new(0),
            stats: RwLock::new(HashMap::new()),
            acme_challenges: RwLock::new(HashMap::new()),
            setup_token: Mutex::new(None),
            limits: Limits {
                login_ip: RateLimiter::new(20, minute),
                login_user: RateLimiter::new(5, minute),
                register_ip: RateLimiter::new(10, minute),
            },
            totp_used: Mutex::new(HashMap::new()),
            latest_release: RwLock::new(None),
            latest_main: RwLock::new(None),
            restart: Notify::new(),
            alloc: Mutex::new(()),
            agent_reports: Mutex::new(HashMap::new()),
            lan_reports: RwLock::new(HashMap::new()),
            wan_capable: RwLock::new(HashSet::new()),
        }
    }

    /// The current snapshot.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&rlock(&self.snapshot))
    }

    /// Subscribes to snapshot changes.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// Reloads the snapshot from the database and notifies the tunnel and
    /// long-polling agents.
    ///
    /// # Errors
    /// On database failure.
    pub fn rebuild(&self) -> Result<(), DbError> {
        let _guard = lock(&self.rebuild_lock);
        let rows = self.db.snapshot_rows()?;
        let users: HashMap<i64, User> = rows.users.into_iter().map(|u| (u.id, u)).collect();
        let roles = rows.roles.into_iter().map(|r| (r.id, r.permissions)).collect();
        let devices: HashMap<i64, Device> = rows.devices.into_iter().map(|d| (d.id, d)).collect();
        let groups: HashMap<i64, DeviceGroup> = rows.device_groups.into_iter().map(|g| (g.id, g)).collect();
        let (mut device_groups, mut group_devices): (HashMap<i64, Vec<i64>>, HashMap<i64, Vec<i64>>) =
            Default::default();
        for (group_id, device_id) in rows.device_group_members {
            device_groups.entry(device_id).or_default().push(group_id);
            group_devices.entry(group_id).or_default().push(device_id);
        }

        let mut device_routes: HashMap<i64, Vec<DeviceRoute>> = HashMap::new();
        for route in rows.all_device_routes {
            device_routes.entry(route.device_id).or_default().push(route);
        }
        for routes in device_routes.values_mut() {
            routes.sort_by_key(|r| (r.cidr.parse::<Ipv4Cidr>().ok(), r.id));
        }

        let (mut peers, mut nodes, mut device_by_ip) = (Vec::new(), Vec::new(), HashMap::new());
        for d in devices
            .values()
            .filter(|d| d.enabled && d.kind == DeviceKind::Agent && users.get(&d.user_id).is_some_and(|u| !u.disabled))
        {
            let Some(key) = self.device_key(&d.public_key) else {
                tracing::warn!(device_id = d.id, address = %d.address, "excluding device with invalid stored public key");
                continue;
            };
            peers.push(PeerSpec { key, ip: d.address });
            nodes.push(Node {
                device: d.id,
                user: d.user_id,
                ip: d.address,
                groups: device_groups.get(&d.id).map_or_else(BTreeSet::new, |ids| ids.iter().copied().collect()),
            });
            device_by_ip.insert(d.address, d.id);
        }
        peers.sort_by_key(|p| p.ip);
        let acl_rules: Vec<Rule> = rows.acl_rules.into_iter().map(|r| Rule { src: r.src, dst: r.dst }).collect();
        let acl = Acl::compile(&nodes, &acl_rules);
        let mut dns_rules = rows.dns_rules;
        dns_rules.sort_by(|a, b| a.domain.cmp(&b.domain).then_with(|| a.id.cmp(&b.id)));
        let snap = Arc::new(Snapshot {
            device_by_ip,
            users,
            roles,
            devices,
            device_routes,
            groups,
            device_groups,
            group_devices,
            peers,
            acl,
            route_revisions: Mutex::default(),
            dns_rules,
            settings: rows.settings,
            update_channel: rows.server_update_channel,
        });
        let mut relay = lock(&self.relay);
        relay.retain(&snap);
        if relay.installed.as_ref().is_some_and(|installed| installed.same_hub_policy(&snap)) {
            relay.installed = Some(Arc::clone(&snap));
        }
        *wlock(&self.snapshot) = Arc::clone(&snap);
        drop(relay);
        wlock(&self.wan_capable).retain(|id| snap.active_device(*id).is_some());
        self.generation.send_modify(|g| *g += 1);
        Ok(())
    }

    /// Wakes long-polling agents to recompute their configs, for changes
    /// that live outside the snapshot.
    pub(crate) fn notify_agents(&self) {
        self.generation.send_modify(|g| *g += 1);
    }

    /// Picks a free tunnel address and stores a device with it, serialized
    /// so concurrent registrations never pick the same address.
    ///
    /// # Errors
    /// When the network is full or `store` fails.
    pub fn allocate<T>(&self, store: impl FnOnce(Ipv4Addr) -> Result<T, DbError>) -> Result<T, AllocError> {
        let _guard = lock(&self.alloc);
        let used: HashSet<Ipv4Addr> = self.db.devices()?.into_iter().map(|d| d.address).collect();
        let addr = allocate_ip(self.network, &used).ok_or(AllocError::Exhausted)?;
        Ok(store(addr)?)
    }

    pub(crate) fn device_key(&self, encoded: &str) -> Option<[u8; 32]> {
        let key = codec::decode_key(encoded)?;
        // WireGuard generates canonical field elements below 2^255 - 19.
        let mut prime = [0xff; 32];
        prime[0] = 0xed;
        prime[31] = 0x7f;
        (encoded != self.server_public_key
            && key.iter().rev().lt(prime.iter().rev())
            && x25519_dalek::x25519([0x42; 32], key) != [0; 32])
            .then_some(key)
    }

    /// Only publish pairings and relay credentials after the hub has installed the peer set.
    pub(crate) fn policy_installed(&self, snap: &Snapshot) -> bool {
        !self.backend.has_tunnel() || lock(&self.relay).installed.as_ref().is_some_and(|s| s.same_hub_policy(snap))
    }

    /// The desired tunnel state for one E2EE agent, as served over its control channel.
    pub(crate) fn encrypted_config(
        &self,
        snap: &Snapshot,
        d: &Device,
        secret: [u8; 32],
        caps: ClientCaps,
        relay_bindings: &HashMap<Ipv4Addr, SocketAddr>,
    ) -> AgentConfig {
        let mut cfg = self.enrollment_config(d);
        if caps.subnets {
            cfg.gateway_routes = active_gateway_routes(snap, d, self.network)
                .map(|(cidr, r)| SubnetRoute { cidr, label: r.label.clone() })
                .collect();
        }
        let mut direct = self.direct_lan_endpoints(snap, d);
        if self.config.wireguard.wan_peers && caps.wan {
            let wan_capable = rlock(&self.wan_capable);
            let addr_d = relay_bindings.get(&d.address).map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()));
            for other in snap.device_by_ip.values().filter(|&&id| id != d.id).filter_map(|id| snap.active_device(*id)) {
                if !snap.acl.e2ee.contains(&(d.address, other.address))
                    || direct.contains_key(&other.address)
                    || !wan_capable.contains(&other.id)
                {
                    continue;
                }
                let Some(&raw_o) = relay_bindings.get(&other.address) else { continue };
                let addr_o = SocketAddr::new(raw_o.ip().to_canonical(), raw_o.port());
                if !warren_proto::relay::is_routable_wan_ip(addr_o.ip()) || addr_o.port() == 0 {
                    continue;
                }
                if let Some(addr_d) = addr_d
                    && (addr_d.ip() == addr_o.ip() || addr_d.is_ipv4() != addr_o.is_ipv4())
                {
                    continue;
                }
                direct.insert(other.address, addr_o.to_string());
            }
        }
        let (mut peers, mut peer_routes, mut exit_nodes) = (Vec::new(), Vec::new(), Vec::new());
        for other in snap.device_by_ip.values().filter(|&&id| id != d.id).filter_map(|id| snap.devices.get(id)) {
            let ip = other.address;
            if snap.acl.e2ee.contains(&(d.address, ip)) {
                let mut allowed_ips = vec![format!("{ip}/32")];
                if caps.subnets {
                    for (cidr, r) in active_gateway_routes(snap, other, self.network) {
                        allowed_ips.push(cidr.to_string());
                        peer_routes.push(PeerRoute { gateway: ip, cidr, label: r.label.clone() });
                    }
                }
                peers.push(PeerConfig {
                    public_key: other.public_key.clone(),
                    endpoint: direct.get(&ip).cloned().unwrap_or_default(),
                    allowed_ips,
                    keepalive: 0,
                });
                if caps.exit_nodes && is_active_exit_node(other) {
                    exit_nodes.push(ExitNode { overlay_ip: ip, name: sanitize_exit_name(&other.name) });
                }
            }
        }
        peers.sort_by(|a, b| a.public_key.cmp(&b.public_key));
        peer_routes.sort();
        exit_nodes.sort_by_key(|e| e.overlay_ip);
        cfg.relay =
            Some(warren_proto::RelayConfig { port: self.config.relay_port(), secret, peers, routes: peer_routes });
        if caps.exit_nodes {
            cfg.exit_self = is_active_exit_node(d);
            cfg.exit_nodes = exit_nodes;
            if !cfg.exit_nodes.is_empty() && !snap.settings.exit_dns.is_empty() {
                let hub_ip = server_ip(self.network);
                let mut seen = BTreeSet::new();
                cfg.exit_dns = snap
                    .settings
                    .exit_dns
                    .iter()
                    .filter_map(|raw| raw.trim().parse::<Ipv4Addr>().ok())
                    .filter(|&ip| ip != hub_ip && warren_proto::dns::is_valid_nameserver_ip(ip) && seen.insert(ip))
                    .take(warren_proto::dns::MAX_DNS_NAMESERVERS)
                    .collect();
            }
        }
        if caps.dns {
            cfg.dns = self.build_dns_config(snap, d, caps.subnets);
            trim_dns_hosts_to_budget(&mut cfg, crate::agent_api::MAX_CONFIG_BYTES);
        }
        cfg.version = 0;
        cfg.version = fnv64(cfg.to_kv().encode().as_bytes()) >> 1;
        cfg
    }

    fn build_dns_config(&self, snap: &Snapshot, d: &Device, subnets_capable: bool) -> DnsConfig {
        let mut dns = DnsConfig::default();
        if let Some(domain) = normalize_internal_domain(&snap.settings.dns_domain) {
            dns.domain = Some(domain);
            if let Some(name) = normalize_dns_label(&d.dns_name) {
                dns.hosts.push(DnsHost { name, address: d.address });
            }
            for other in snap.device_by_ip.values().filter(|&&id| id != d.id).filter_map(|id| snap.devices.get(id)) {
                if snap.acl.e2ee.contains(&(d.address, other.address))
                    && let Some(name) = normalize_dns_label(&other.dns_name)
                {
                    dns.hosts.push(DnsHost { name, address: other.address });
                }
            }
            dns.hosts.sort();
        }

        let hub_ip = server_ip(self.network);
        let configured_routes: Vec<(Ipv4Cidr, i64, bool)> = snap
            .device_routes
            .values()
            .flatten()
            .filter_map(|r| {
                let cidr = Ipv4Cidr::parse_subnet(&r.cidr).ok()?;
                (!cidr.overlaps(self.network)).then_some((cidr, r.device_id, r.enabled))
            })
            .collect();

        for rule in snap.dns_rules.iter().filter(|r| r.enabled) {
            if dns.domain.as_deref().is_some_and(|dom| domain_matches_or_is_subdomain(&rule.domain, dom)) {
                continue;
            }
            let nameservers: Vec<_> = rule
                .nameservers
                .iter()
                .copied()
                .filter(|ns| {
                    let ip = *ns.ip();
                    if ip == hub_ip {
                        return false;
                    }
                    if self.network.contains_ip(ip) {
                        return ip == d.address
                            || (snap.active_device_at(ip).is_some() && snap.acl.e2ee.contains(&(d.address, ip)));
                    }
                    let matching: Vec<_> =
                        configured_routes.iter().filter(|(cidr, _, _)| cidr.contains_ip(ip)).collect();
                    matching.is_empty()
                        || matching.iter().any(|(_, gw_id, route_enabled)| {
                            *route_enabled
                                && snap.active_device(*gw_id).is_some_and(|gw| {
                                    is_active_gateway(gw)
                                        && (gw.id == d.id
                                            || (subnets_capable && snap.acl.e2ee.contains(&(d.address, gw.address))))
                                })
                        })
                })
                .collect();
            if !nameservers.is_empty() {
                dns.rules.push(DnsRule { domain: rule.domain.clone(), nameservers, label: rule.label.clone() });
            }
        }
        dns.rules.sort_by(|a, b| a.domain.cmp(&b.domain));
        dns
    }

    // The signed enrollment receipt only bootstraps the hub connection.
    pub(crate) fn enrollment_config(&self, d: &Device) -> AgentConfig {
        let mut cfg = AgentConfig {
            device_id: u64::try_from(d.id).unwrap_or_default(),
            name: d.name.clone(),
            address: format!("{}/{}", d.address, self.network.prefix()),
            control: format!("{}:{}", server_ip(self.network), self.config.wireguard.control_port),
            peers: vec![PeerConfig {
                public_key: self.server_public_key.clone(),
                endpoint: self.config.wg_endpoint(),
                allowed_ips: vec![self.network.to_string()],
                keepalive: DEFAULT_KEEPALIVE,
            }],
            ..AgentConfig::default()
        };
        cfg.version = fnv64(cfg.to_kv().encode().as_bytes()) >> 1;
        cfg
    }

    /// Direct LAN endpoints for encrypted peers behind the same NAT or on the same LAN.
    fn direct_lan_endpoints(&self, snap: &Snapshot, d: &Device) -> HashMap<Ipv4Addr, String> {
        if !self.config.wireguard.lan_peers {
            return HashMap::new();
        }
        let (reports, stats) = (rlock(&self.lan_reports), rlock(&self.stats));
        let seen = |id: i64| Some(Seen { report: reports.get(&id)?, public: stats.get(&id)?.endpoint?.ip() });
        let Some(me) = seen(d.id) else { return HashMap::new() };
        snap.device_by_ip
            .values()
            .filter(|&&id| id != d.id)
            .filter_map(|id| snap.active_device(*id))
            .filter(|o| snap.acl.e2ee.contains(&(d.address, o.address)))
            .filter_map(|o| lan::endpoint(&me, &seen(o.id)?).map(|addr| (o.address, addr.to_string())))
            .collect()
    }

    /// Stores whether an agent advertised direct WAN / Probe v2 capability; wakes agents on change.
    pub fn record_wan_capable(&self, device: i64, capable: bool) {
        let mut set = wlock(&self.wan_capable);
        let changed = if capable { set.insert(device) } else { set.remove(&device) };
        drop(set);
        if changed {
            self.notify_agents();
        }
    }

    /// Stores what an agent reports about its LAN; wakes the agents when it changed.
    pub fn record_lan(&self, device: i64, report: Option<LanReport>) {
        let mut reports = wlock(&self.lan_reports);
        let changed = match report {
            Some(r) => reports.insert(device, r.clone()).is_none_or(|old| old != r),
            None => reports.remove(&device).is_some(),
        };
        drop(reports);
        if changed {
            self.notify_agents();
        }
    }

    /// Updates cached tunnel statistics and wakes agents if any LAN-reporting
    /// peer's observed public endpoint changed.
    pub fn record_peer_stats(&self, by_device: HashMap<i64, PeerStats>) {
        let public = |m: &HashMap<i64, PeerStats>, id| m.get(&id).and_then(|s| s.endpoint).map(|e| e.ip());
        let moved = {
            let (reports, old) = (rlock(&self.lan_reports), rlock(&self.stats));
            reports.keys().any(|&id| public(&old, id) != public(&by_device, id))
        };
        *wlock(&self.stats) = by_device;
        if moved {
            self.notify_agents();
        }
    }

    /// Live tunnel state of a device.
    pub fn peer_stats(&self, device: i64) -> PeerStats {
        rlock(&self.stats).get(&device).copied().unwrap_or_default()
    }

    fn recent(s: PeerStats) -> bool {
        s.last_handshake.is_some_and(|t| now() - t <= ONLINE_WINDOW)
    }

    fn apply_gateway_change(&self, changed: bool) {
        if changed && let Err(e) = self.rebuild() {
            tracing::warn!(error = %e, "reloading state after gateway opt-in change");
        }
    }

    /// Records changed metadata. Version, consent, gateway, and exit-node opt-in changes take effect immediately.
    #[expect(clippy::too_many_arguments, reason = "records all agent poll metadata in one report")]
    pub fn record_agent_report(
        &self,
        device: i64,
        hostname: &str,
        os: &str,
        version: &str,
        remote_updates: Option<(bool, Option<&str>)>,
        update_channel: Option<UpdateChannel>,
        gateway_enabled: bool,
        exit_node_enabled: bool,
    ) {
        let update_fields = format!(
            "\n{version}\n{remote_updates:?}\n{update_channel:?}\n{gateway_enabled}\n{exit_node_enabled}\n{}",
            is_gateway_eligible_os(os)
        );
        let fingerprint = format!("{hostname}\n{os}{update_fields}");
        let t = now();
        let changed = {
            let mut reports = lock(&self.agent_reports);
            if reports
                .get(&device)
                .is_some_and(|(last, fp)| fp == &fingerprint || (t - last < 600 && fp.ends_with(&update_fields)))
            {
                return;
            }
            match self.db.device_report(
                device,
                hostname,
                os,
                version,
                remote_updates,
                update_channel,
                gateway_enabled,
                exit_node_enabled,
            ) {
                Ok(changed) => {
                    reports.insert(device, (t, fingerprint));
                    changed
                }
                Err(e) => {
                    tracing::warn!(error = %e, "recording agent details");
                    false
                }
            }
        };
        self.apply_gateway_change(changed);
    }

    /// Records a local gateway opt-in update when an agent polls without full metadata.
    pub fn record_gateway_enabled(&self, device: i64, gateway_enabled: bool) {
        let changed = {
            let mut reports = lock(&self.agent_reports);
            match self.db.set_device_gateway_enabled(device, gateway_enabled) {
                Ok(true) => {
                    reports.remove(&device);
                    true
                }
                Ok(false) => false,
                Err(e) => {
                    tracing::warn!(error = %e, "recording gateway opt-in state");
                    false
                }
            }
        };
        self.apply_gateway_change(changed);
    }

    /// Records a local exit-node opt-in update when an agent polls without full metadata.
    pub fn record_exit_node_enabled(&self, device: i64, exit_node_enabled: bool) {
        let changed = {
            let mut reports = lock(&self.agent_reports);
            match self.db.set_device_exit_node_enabled(device, exit_node_enabled) {
                Ok(true) => {
                    reports.remove(&device);
                    true
                }
                Ok(false) => false,
                Err(e) => {
                    tracing::warn!(error = %e, "recording exit-node opt-in state");
                    false
                }
            }
        };
        self.apply_gateway_change(changed);
    }

    /// The active update channel for this server (UI/API override or `server.toml` default).
    #[must_use]
    pub fn update_channel(&self) -> UpdateChannel {
        self.snapshot().update_channel.unwrap_or(self.config.update.channel)
    }

    pub(crate) fn channel_cache(&self, channel: UpdateChannel) -> &RwLock<Option<crate::update::Release>> {
        match channel {
            UpdateChannel::Release => &self.latest_release,
            UpdateChannel::Main => &self.latest_main,
        }
    }

    /// The most recently observed build on this channel.
    pub fn latest_for(&self, channel: UpdateChannel) -> Option<crate::update::Release> {
        rlock(self.channel_cache(channel)).clone()
    }

    /// Latest version for devices following this channel.
    pub fn latest_agent_version(&self, channel: UpdateChannel) -> Option<String> {
        self.latest_for(channel).map(|r| r.version)
    }

    /// API view of a split DNS rule with gateway route hints.
    #[must_use]
    pub fn dns_rule_view(&self, snap: &Snapshot, rule: DnsRuleRecord) -> DnsRuleView {
        let mut seen = BTreeSet::new();
        let mut gateways = Vec::new();
        for ns in &rule.nameservers {
            let ip = *ns.ip();
            for route in snap.device_routes.values().flatten() {
                let Ok(cidr) = Ipv4Cidr::parse_subnet(&route.cidr) else { continue };
                if cidr.overlaps(self.network) || !cidr.contains_ip(ip) {
                    continue;
                }
                let Some(device) = snap.devices.get(&route.device_id) else { continue };
                if seen.insert((device.id, route.cidr.clone())) {
                    gateways.push(DnsRuleGateway {
                        device_id: device.id,
                        device_name: device.name.clone(),
                        cidr: route.cidr.clone(),
                        active: is_active_gateway(device) && route.enabled,
                    });
                }
            }
        }
        gateways.sort_by(|a, b| {
            b.active.cmp(&a.active).then_with(|| a.device_name.cmp(&b.device_name)).then_with(|| a.cidr.cmp(&b.cidr))
        });
        DnsRuleView { rule, gateways }
    }

    /// API view of a device.
    pub fn device_view(&self, snap: &Snapshot, d: &Device) -> DeviceView {
        let s = self.peer_stats(d.id);
        let agent_latest_version = (d.kind == DeviceKind::Agent && warren_proto::valid_version(&d.agent_version))
            .then(|| self.latest_agent_version(d.update_channel))
            .flatten();
        let agent_outdated = agent_latest_version
            .as_ref()
            .is_some_and(|v| warren_proto::is_update_available(d.update_channel, v, &d.agent_version));
        DeviceView {
            dns_fqdn: (!snap.settings.dns_domain.is_empty() && !d.dns_name.is_empty())
                .then(|| format!("{}.{}", d.dns_name, snap.settings.dns_domain)),
            routes: snap
                .device_routes
                .get(&d.id)
                .map_or_default(|list| list.iter().map(|r| DeviceRouteView::from_parts(d, r.clone())).collect()),
            e2ee_peer_count: snap
                .acl
                .e2ee
                .range((d.address, Ipv4Addr::UNSPECIFIED)..=(d.address, Ipv4Addr::BROADCAST))
                .count(),
            owner: snap.users.get(&d.user_id).map_or_default(|u| u.username.clone()),
            group_ids: snap.device_groups.get(&d.id).cloned().unwrap_or_default(),
            online: d.enabled && Self::recent(s),
            last_handshake: s.last_handshake,
            rx_bytes: s.rx_bytes,
            tx_bytes: s.tx_bytes,
            endpoint: s.endpoint.map(|e| e.to_string()),
            device: d.clone(),
            agent_latest_version,
            agent_outdated,
        }
    }

    /// Records an audit event and mirrors it to the log.
    pub fn audit(&self, actor: Option<&User>, ip: &dyn std::fmt::Display, action: &str, target: &str, details: &str) {
        let entry = AuditEntry {
            id: 0,
            ts: now(),
            actor_id: actor.map(|u| u.id),
            actor: actor.map_or_else(|| "system".to_string(), |u| u.username.clone()),
            ip: ip.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            details: details.to_string(),
        };
        tracing::info!(target: "audit", actor = %entry.actor, ip = %entry.ip, action, object = target, details);
        if let Err(e) = self.db.audit(&entry) {
            tracing::error!(error = %e, "writing audit log");
        }
    }
}

/// Pushes snapshot changes to the WireGuard backend, in order, skipping
/// snapshots whose peers equal what was last applied.
pub async fn apply_task(state: Arc<AppState>) {
    let state = &*state;
    apply_snapshots(
        state.subscribe(),
        || state.snapshot(),
        &state.relay,
        |snap| async move { state.backend.apply(&snap.peers).await },
        || state.notify_agents(),
    )
    .await;
}

async fn apply_snapshots<F: Future<Output = Result<(), crate::wg::WgError>>>(
    mut rx: watch::Receiver<u64>,
    current: impl Fn() -> Arc<Snapshot>,
    relay: &Mutex<Relay>,
    mut apply: impl FnMut(Arc<Snapshot>) -> F,
    notify: impl Fn(),
) {
    loop {
        let snap = current();
        let unchanged = {
            let mut guard = lock(relay);
            if guard.installed.as_ref().is_some_and(|s| s.same_hub_policy(&snap)) {
                guard.installed = Some(Arc::clone(&snap));
                true
            } else {
                guard.installed = None;
                false
            }
        };
        if !unchanged {
            match apply(Arc::clone(&snap)).await {
                Ok(()) => {
                    lock(relay).installed = Some(snap);
                    notify();
                }
                Err(e) => {
                    tracing::error!(error = %e, "applying tunnel configuration");
                    if matches!(tokio::time::timeout(Duration::from_secs(1), rx.changed()).await, Ok(Err(_))) {
                        return;
                    }
                    continue;
                }
            }
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Polls tunnel statistics every few seconds and records sightings.
pub async fn stats_task(state: Arc<AppState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut persisted: HashMap<i64, i64> = HashMap::new();
    loop {
        tick.tick().await;
        let raw = match state.backend.stats() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "reading tunnel statistics");
                continue;
            }
        };
        let snap = state.snapshot();
        let mut by_device: HashMap<i64, PeerStats> = HashMap::new();
        for d in snap.devices.values() {
            let Some(key) = codec::decode_key(&d.public_key) else { continue };
            let Some(s) = raw.get(&key) else { continue };
            by_device.insert(d.id, *s);
            if let Some(hs) = s.last_handshake
                && persisted.get(&d.id).is_none_or(|p| hs - p >= 60)
            {
                persisted.insert(d.id, hs);
                if let Err(e) = state.db.device_seen(d.id, hs) {
                    tracing::warn!(error = %e, "recording device sighting");
                }
            }
        }
        state.record_peer_stats(by_device);
    }
}

/// Hourly housekeeping: expired tokens and sessions.
pub async fn prune_task(state: Arc<AppState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        if let Err(e) = state.db.prune() {
            tracing::warn!(error = %e, "pruning database");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> (AppState, User) {
        let config = Config::from_toml("domain = 'warren.test'\n[tls]\nmode = 'self-signed'").unwrap();
        let certs = Arc::new(
            CertStore::new(
                crate::config::TlsMode::SelfSigned,
                std::path::PathBuf::new(),
                config.admin_host(),
                None,
                None,
            )
            .unwrap(),
        );
        let state = AppState::new(config, Db::memory().unwrap(), &[2; 32], [3; 32], certs, Backend::None);
        let user = state.db.create_user("alice", "unused", "user").unwrap();
        (state, user)
    }

    fn key(b: u8) -> String {
        codec::encode_key(&x25519_dalek::x25519([b; 32], x25519_dalek::X25519_BASEPOINT_BYTES))
    }

    #[tokio::test]
    async fn transient_backend_failure_retries_without_another_edit() {
        let (sender, receiver) = watch::channel(0);
        let relay = Mutex::new(Relay::default());
        let old = Arc::new(Snapshot {
            peers: vec![PeerSpec { key: [1; 32], ip: Ipv4Addr::LOCALHOST }],
            ..Snapshot::default()
        });
        let empty = Arc::new(Snapshot::default());
        let desired = std::sync::Mutex::new(Arc::clone(&old));
        let (mut attempts, mut sender) = (0, Some(sender));
        let task = apply_snapshots(
            receiver,
            || Arc::clone(&desired.lock().unwrap()),
            &relay,
            |snap| {
                attempts += 1;
                assert!(lock(&relay).installed.is_none(), "relay authority must stay closed during each attempt");
                match attempts {
                    1 => {
                        assert!(Arc::ptr_eq(&snap, &old));
                        *desired.lock().unwrap() = Arc::clone(&empty);
                        let _ = sender.as_ref().unwrap().send(1);
                        std::future::ready(Ok(()))
                    }
                    2 => {
                        assert!(Arc::ptr_eq(&snap, &empty));
                        *desired.lock().unwrap() = Arc::clone(&old);
                        std::future::ready(Err(crate::wg::WgError::Io {
                            what: "test backend",
                            source: std::io::ErrorKind::Interrupted.into(),
                        }))
                    }
                    3 => {
                        assert!(Arc::ptr_eq(&snap, &old));
                        sender.take();
                        std::future::ready(Ok(()))
                    }
                    _ => panic!("unexpected attempt {attempts}"),
                }
            },
            || {},
        );
        tokio::time::timeout(Duration::from_secs(3), task).await.unwrap();
        assert_eq!(attempts, 3);
        assert!(lock(&relay).installed.as_ref().is_some_and(|s| Arc::ptr_eq(s, &old)));
    }

    #[test]
    fn rebuild_refreshes_installed_only_when_peers_match() {
        let (state, user) = test_state();
        state.db.create_device(user.id, "a", &key(4), Ipv4Addr::new(10, 77, 0, 2)).unwrap();
        state.rebuild().unwrap();
        state.db.create_acl_rule(crate::acl::Subject::Any, crate::acl::Subject::Any, "all").unwrap();
        state.rebuild().unwrap();
        assert!(lock(&state.relay).installed.is_none());

        let applied = state.snapshot();
        lock(&state.relay).installed = Some(Arc::clone(&applied));
        state.db.create_acl_rule(crate::acl::Subject::User(user.id), crate::acl::Subject::Any, "u").unwrap();
        state.rebuild().unwrap();
        let acl_snap = state.snapshot();
        assert!(!Arc::ptr_eq(&applied, &acl_snap));
        assert!(lock(&state.relay).installed.as_ref().is_some_and(|s| Arc::ptr_eq(s, &acl_snap)));

        state.db.create_device(user.id, "b", &key(5), Ipv4Addr::new(10, 77, 0, 3)).unwrap();
        state.rebuild().unwrap();
        let installed = lock(&state.relay).installed.clone().unwrap();
        assert!(Arc::ptr_eq(&installed, &acl_snap) && !installed.same_hub_policy(&state.snapshot()));
    }

    #[test]
    fn encrypted_config_and_route_view_suppress_ineligible_os_even_if_gateway_flag_set() {
        let (state, user) = test_state();
        let mac_id = state.db.create_device(user.id, "mac", &key(4), Ipv4Addr::new(10, 77, 0, 2)).unwrap();
        let peer_id = state.db.create_device(user.id, "peer", &key(5), Ipv4Addr::new(10, 77, 0, 3)).unwrap();
        let route = state.db.create_device_route(mac_id, "192.168.90.0/24", "Staged", true, state.network).unwrap();
        state.rebuild().unwrap();

        let base = state.snapshot();
        let mut snap = Snapshot {
            devices: base.devices.clone(),
            device_routes: base.device_routes.clone(),
            device_by_ip: base.device_by_ip.clone(),
            acl: base.acl.clone(),
            ..Snapshot::default()
        };
        let mac = snap.devices.get_mut(&mac_id).unwrap();
        mac.os = "macos-aarch64".into();
        mac.gateway_enabled = true;
        let (mac_copy, peer) = (mac.clone(), snap.devices[&peer_id].clone());

        let caps = ClientCaps { subnets: true, ..ClientCaps::default() };
        let no_bindings = HashMap::new();
        assert!(!DeviceRouteView::from_parts(&mac_copy, route).active);
        assert_eq!(state.encrypted_config(&snap, &mac_copy, [9; 32], caps, &no_bindings).gateway_routes, []);
        let peer_cfg = state.encrypted_config(&snap, &peer, [9; 32], caps, &no_bindings);
        let relay = peer_cfg.relay.as_ref().unwrap();
        assert_eq!(relay.routes, []);
        assert_eq!(relay.peers.len(), 1);
        assert_eq!(relay.peers[0].allowed_ips, ["10.77.0.2/32"]);
    }

    #[test]
    fn trim_dns_hosts_reserves_http_header_headroom_and_parses_cleanly() {
        let hosts: Vec<DnsHost> = (0u32..10_000)
            .map(|i| DnsHost {
                name: format!("device-{i:05}"),
                address: Ipv4Addr::new(
                    10,
                    77,
                    u8::try_from((i / 250) + 1).unwrap(),
                    u8::try_from((i % 250) + 2).unwrap(),
                ),
            })
            .collect();
        let mut cfg = AgentConfig {
            device_id: 1,
            name: "laptop".into(),
            address: "10.77.0.2/16".into(),
            control: "10.77.0.1:8080".into(),
            peers: vec![PeerConfig {
                public_key: codec::encode_key(&[7; 32]),
                endpoint: "203.0.113.1:51820".into(),
                allowed_ips: vec!["10.77.0.0/16".into()],
                keepalive: DEFAULT_KEEPALIVE,
            }],
            dns: DnsConfig { domain: Some("warren.internal".into()), rules: Vec::new(), hosts },
            ..AgentConfig::default()
        };
        assert!(cfg.to_kv().encode().len() > crate::agent_api::MAX_CONFIG_BYTES);

        trim_dns_hosts_to_budget(&mut cfg, crate::agent_api::MAX_CONFIG_BYTES);
        cfg.version = u64::MAX >> 1;
        let encoded = cfg.to_kv().encode();
        assert!(encoded.len() <= crate::agent_api::MAX_CONFIG_BYTES - 1024);
        assert!((1001..10_000).contains(&cfg.dns.hosts.len()));
        assert_eq!(AgentConfig::from_kv(&warren_proto::Kv::parse(&encoded).unwrap()).unwrap(), cfg);
    }

    #[test]
    fn wan_endpoint_pairing_respects_capabilities_lan_priority_family_and_config() {
        let make_state_with = |extra: &str| {
            let toml = format!("domain = 'warren.test'\n[tls]\nmode = 'self-signed'\n{extra}");
            let config = Config::from_toml(&toml).unwrap();
            let certs = Arc::new(
                CertStore::new(
                    crate::config::TlsMode::SelfSigned,
                    std::path::PathBuf::new(),
                    config.admin_host(),
                    None,
                    None,
                )
                .unwrap(),
            );
            let state = AppState::new(config, Db::memory().unwrap(), &[2; 32], [3; 32], certs, Backend::None);
            let user = state.db.create_user("alice", "unused", "user").unwrap();
            (state, user)
        };

        let (state, user) = make_state_with("");
        let dev_a = state.db.create_device(user.id, "a", &key(4), Ipv4Addr::new(10, 77, 0, 2)).unwrap();
        let dev_b = state.db.create_device(user.id, "b", &key(5), Ipv4Addr::new(10, 77, 0, 3)).unwrap();
        let dev_c = state.db.create_device(user.id, "c", &key(6), Ipv4Addr::new(10, 77, 0, 4)).unwrap();
        state.rebuild().unwrap();
        let snap = state.snapshot();
        let (da, db, dc) = (&snap.devices[&dev_a], &snap.devices[&dev_b], &snap.devices[&dev_c]);
        let wan_caps = ClientCaps { wan: true, ..ClientCaps::default() };
        let legacy_caps = ClientCaps::default();

        let bindings = HashMap::from([
            (da.address, "198.51.100.10:41001".parse().unwrap()),
            (db.address, "203.0.113.20:41002".parse().unwrap()),
            (dc.address, "[2001:db8::30]:41003".parse().unwrap()),
        ]);

        // Neither advertised wan=1 yet -> no WAN endpoints.
        let cfg_a = state.encrypted_config(&snap, da, [9; 32], wan_caps, &bindings);
        assert!(cfg_a.relay.unwrap().peers.iter().all(|p| p.endpoint.is_empty()));

        // Only a and b advertise wan=1 -> a gets b's WAN endpoint, not c's; legacy client gets none.
        state.record_wan_capable(dev_a, true);
        state.record_wan_capable(dev_b, true);
        let peer_ep = |cfg: &AgentConfig, ip: Ipv4Addr| -> String {
            cfg.relay.as_ref().unwrap().peers.iter().find(|p| p.overlay_ip() == Some(ip)).unwrap().endpoint.clone()
        };
        let cfg_a = state.encrypted_config(&snap, da, [9; 32], wan_caps, &bindings);
        assert_eq!(peer_ep(&cfg_a, db.address), "203.0.113.20:41002");
        assert_eq!(peer_ep(&cfg_a, dc.address), "");
        let cfg_a_legacy = state.encrypted_config(&snap, da, [9; 32], legacy_caps, &bindings);
        assert_eq!(peer_ep(&cfg_a_legacy, db.address), "");

        // Even with c wan=1, IPv4 a does not receive IPv6 c (family mismatch); IPv6 peer gets IPv6 c.
        state.record_wan_capable(dev_c, true);
        let cfg_a = state.encrypted_config(&snap, da, [9; 32], wan_caps, &bindings);
        assert_eq!(peer_ep(&cfg_a, dc.address), "");
        let v6_bindings = HashMap::from([
            (da.address, "[2001:db8::10]:41001".parse().unwrap()),
            (dc.address, "[2001:db8::30]:41003".parse().unwrap()),
        ]);
        let cfg_a_v6 = state.encrypted_config(&snap, da, [9; 32], wan_caps, &v6_bindings);
        assert_eq!(peer_ep(&cfg_a_v6, dc.address), "[2001:db8::30]:41003");

        // Same public IP (same NAT without LAN match) suppresses hairpinning.
        let same_nat = HashMap::from([
            (da.address, "203.0.113.20:41001".parse().unwrap()),
            (db.address, "203.0.113.20:41002".parse().unwrap()),
        ]);
        let cfg_a_nat = state.encrypted_config(&snap, da, [9; 32], wan_caps, &same_nat);
        assert_eq!(peer_ep(&cfg_a_nat, db.address), "");

        // Private IPv4 a -> public IPv4 b is allowed (e.g. local hub + public VPS peer),
        // while public IPv4 b does not get private IPv4 a.
        let mixed_priv = HashMap::from([
            (da.address, "192.168.1.50:41001".parse().unwrap()),
            (db.address, "203.0.113.20:41002".parse().unwrap()),
        ]);
        assert_eq!(
            peer_ep(&state.encrypted_config(&snap, da, [9; 32], wan_caps, &mixed_priv), db.address),
            "203.0.113.20:41002"
        );
        assert_eq!(peer_ep(&state.encrypted_config(&snap, db, [9; 32], wan_caps, &mixed_priv), da.address), "");

        // IPv4-mapped IPv6 binding is canonicalized before checking routability and formatting.
        let mapped_bindings = HashMap::from([
            (da.address, "198.51.100.10:41001".parse().unwrap()),
            (db.address, "[::ffff:203.0.113.20]:41002".parse().unwrap()),
        ]);
        assert_eq!(
            peer_ep(&state.encrypted_config(&snap, da, [9; 32], wan_caps, &mapped_bindings), db.address),
            "203.0.113.20:41002"
        );

        // LAN endpoint takes priority over WAN endpoint when both are available.
        state.record_peer_stats(HashMap::from([
            (dev_a, PeerStats { endpoint: Some("203.0.113.5:51820".parse().unwrap()), ..PeerStats::default() }),
            (dev_b, PeerStats { endpoint: Some("203.0.113.5:51821".parse().unwrap()), ..PeerStats::default() }),
        ]));
        state.record_lan(dev_a, LanReport::parse("192.168.1.10/24", 42001));
        state.record_lan(dev_b, LanReport::parse("192.168.1.11/24", 42002));
        assert_eq!(
            peer_ep(&state.encrypted_config(&snap, da, [9; 32], wan_caps, &bindings), db.address),
            "192.168.1.11:42002"
        );

        // wan_peers = false disables WAN endpoints globally.
        let (disabled, u2) = make_state_with("[wireguard]\nwan_peers = false\n");
        let dev_x = disabled.db.create_device(u2.id, "x", &key(7), Ipv4Addr::new(10, 77, 0, 2)).unwrap();
        let dev_y = disabled.db.create_device(u2.id, "y", &key(8), Ipv4Addr::new(10, 77, 0, 3)).unwrap();
        disabled.rebuild().unwrap();
        disabled.record_wan_capable(dev_x, true);
        disabled.record_wan_capable(dev_y, true);
        let snap2 = disabled.snapshot();
        let cfg_x = disabled.encrypted_config(&snap2, &snap2.devices[&dev_x], [9; 32], wan_caps, &bindings);
        assert_eq!(peer_ep(&cfg_x, snap2.devices[&dev_y].address), "");
    }
}
