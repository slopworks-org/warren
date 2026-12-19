//! Local split-DNS policy (`accept-dns`), resolver lifecycle, and `warren dns`.

pub mod os;
pub mod server;
pub mod wire;

use crate::error::Result;
use crate::routing::{EffectiveRoutes, ExternalRouteState};
use crate::selfupdate::{open_policy_dir, policy_lock_path};
use crate::state::{self, Paths};
use crate::update_files::{check_root_file, lock};
use os::{BackendKind, OsDns};
use server::{DnsServer, DnsTable};
use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddrV4;
use warren_proto::dns::format_nameserver;
use warren_proto::{DnsConfig, DnsHost, Kv};

/// Persisted flag file name for local split-DNS opt-in/out.
pub const ACCEPT_DNS_NAME: &CStr = c"accept-dns";

/// Local DNS preference persisted in the agent config directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsPolicy {
    /// Local opt-in for Warren-managed internal naming and split DNS (default on).
    pub accept_dns: bool,
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self { accept_dns: true }
    }
}

fn parse_flag(text: &str) -> Option<bool> {
    match text.strip_suffix('\n').unwrap_or(text) {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

fn encode_flag(enabled: bool) -> &'static [u8] {
    if enabled { b"on\n" } else { b"off\n" }
}

fn read_policy_at(dir: &File, require_root: bool) -> DnsPolicy {
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let accept_dns = (|| -> Option<bool> {
        let file = state::open_at(dir, ACCEPT_DNS_NAME, flags, 0).ok()?;
        if require_root {
            check_root_file(&file).ok()?;
        } else if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut text = String::new();
        file.take(9).read_to_string(&mut text).ok()?;
        parse_flag(&text)
    })()
    .unwrap_or(true);
    DnsPolicy { accept_dns }
}

impl DnsPolicy {
    /// Loads the local DNS policy, falling back to `accept_dns = true` if absent.
    #[must_use]
    pub fn load(paths: &Paths) -> Self {
        open_policy_dir(paths, false).ok().map_or_else(Self::default, |dir| read_policy_at(&dir, true))
    }
}

/// Persists the local `accept-dns` policy atomically under the shared policy lock.
pub fn store(paths: &Paths, accept_dns: bool) -> Result<DnsPolicy> {
    let dir = open_policy_dir(paths, true)?;
    let _guard = lock(&policy_lock_path(&dir)?)?;
    state::write_at(&dir, ACCEPT_DNS_NAME, encode_flag(accept_dns), 0o644)?;
    Ok(read_policy_at(&dir, true))
}

/// Implements `warren dns [--accept <on|off>]`.
pub fn run(paths: &Paths, accept: Option<bool>) -> Result<()> {
    if let Some(enabled) = accept {
        let policy = store(paths, enabled)?;
        crate::routing::notify_daemon(paths);
        print_policy(policy);
        return Ok(());
    }
    let policy = DnsPolicy::load(paths);
    print_policy(policy);
    crate::status::print_live_dns(&paths.status(), policy);
    Ok(())
}

fn print_policy(policy: DnsPolicy) {
    println!("Accept DNS:             {}", if policy.accept_dns { "on" } else { "off" });
}

/// Disposition of a single split-DNS forwarding rule on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsRuleState {
    /// Forwarding rule is active.
    Active,
    /// Skipped because local `accept-dns` is disabled.
    OptedOut,
    /// Skipped by the OS backend because an unmanaged resolver file exists for this zone.
    Conflict,
    /// Upstream nameservers lie inside external subnet routes that are opted out locally.
    RouteOptedOut,
    /// Upstream nameservers lie inside external subnet routes skipped due to a local conflict.
    RouteConflict,
}

impl DnsRuleState {
    /// Wire token written to the runtime status file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::OptedOut => "opted_out",
            Self::Conflict => "conflict",
            Self::RouteOptedOut => "route_opted_out",
            Self::RouteConflict => "route_conflict",
        }
    }

    /// Parses a wire token from the runtime status file.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "active" => Some(Self::Active),
            "opted_out" => Some(Self::OptedOut),
            "conflict" => Some(Self::Conflict),
            "route_opted_out" => Some(Self::RouteOptedOut),
            "route_conflict" => Some(Self::RouteConflict),
            _ => None,
        }
    }
}

/// Runtime status of a single split-DNS rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRuleStatus {
    /// Normalized domain suffix.
    pub domain: String,
    /// Configured upstream IPv4 resolvers.
    pub nameservers: Vec<SocketAddrV4>,
    /// Optional human-readable label.
    pub label: String,
    /// Local disposition of this rule.
    pub state: DnsRuleState,
}

/// Snapshot of live DNS subsystem state published to the daemon status file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsStatus {
    /// Active OS backend name, or `disabled` / `opted_out`.
    pub backend: String,
    /// Local UDP stub listen address when running.
    pub listen: Option<SocketAddrV4>,
    /// Internal device naming domain, if configured.
    pub domain: Option<String>,
    /// Internal device host records.
    pub hosts: Vec<DnsHost>,
    /// Split-DNS rules with local dispositions.
    pub rules: Vec<DnsRuleStatus>,
}

impl Default for DnsStatus {
    fn default() -> Self {
        Self { backend: "disabled".to_string(), listen: None, domain: None, hosts: Vec::new(), rules: Vec::new() }
    }
}

impl DnsStatus {
    /// Appends DNS status fields to `kv`.
    pub fn record(&self, kv: &mut Kv, policy: DnsPolicy) {
        kv.push("accept_dns", if policy.accept_dns { "on" } else { "off" });
        kv.push("dns_backend", &self.backend);
        if let Some(listen) = self.listen {
            kv.push("dns_listen", listen.to_string());
        }
        if let Some(domain) = &self.domain {
            kv.push("dns_domain", domain);
        }
        for host in &self.hosts {
            kv.push("dns_host", format!("{} {}", host.name, host.address));
        }
        for rule in &self.rules {
            let ns: Vec<String> = rule.nameservers.iter().map(|&a| format_nameserver(a)).collect();
            let value = if rule.label.is_empty() {
                format!("{} {} {}", rule.state.as_str(), rule.domain, ns.join(","))
            } else {
                format!("{} {} {} {}", rule.state.as_str(), rule.domain, ns.join(","), rule.label)
            };
            kv.push("dns_rule", value);
        }
    }
}

fn nameserver_route_issue(ns: SocketAddrV4, effective: &EffectiveRoutes) -> Option<DnsRuleState> {
    let mut opted_out = false;
    let mut conflict = false;
    for route in &effective.external_routes {
        if route.cidr.contains_ip(*ns.ip()) {
            match route.state {
                ExternalRouteState::Active => return None,
                ExternalRouteState::OptedOut => opted_out = true,
                ExternalRouteState::LocalConflict => conflict = true,
            }
        }
    }
    if opted_out {
        Some(DnsRuleState::RouteOptedOut)
    } else if conflict {
        Some(DnsRuleState::RouteConflict)
    } else {
        None
    }
}

fn rule_state(
    rule: &warren_proto::DnsRule,
    policy: DnsPolicy,
    conflicted_zones: &BTreeSet<String>,
    effective: &EffectiveRoutes,
) -> DnsRuleState {
    if !policy.accept_dns {
        return DnsRuleState::OptedOut;
    }
    if conflicted_zones.contains(&rule.domain) {
        return DnsRuleState::Conflict;
    }
    let issues: Vec<Option<DnsRuleState>> =
        rule.nameservers.iter().map(|&ns| nameserver_route_issue(ns, effective)).collect();
    if !issues.is_empty() && issues.iter().all(Option::is_some) {
        if issues.contains(&Some(DnsRuleState::RouteOptedOut)) {
            return DnsRuleState::RouteOptedOut;
        }
        return DnsRuleState::RouteConflict;
    }
    DnsRuleState::Active
}

fn build_rule_statuses(
    cfg: &DnsConfig,
    policy: DnsPolicy,
    conflicted_zones: &BTreeSet<String>,
    effective: &EffectiveRoutes,
) -> Vec<DnsRuleStatus> {
    cfg.rules
        .iter()
        .map(|rule| DnsRuleStatus {
            domain: rule.domain.clone(),
            nameservers: rule.nameservers.clone(),
            label: rule.label.clone(),
            state: rule_state(rule, policy, conflicted_zones, effective),
        })
        .collect()
}

/// Owns the live local DNS resolver and OS DNS hooks inside the daemon loop.
pub struct DnsManager {
    backend: BackendKind,
    os_dns: OsDns,
    server: Option<DnsServer>,
    policy: DnsPolicy,
    status: DnsStatus,
    active_iface: Option<String>,
}

impl DnsManager {
    /// Initializes a DNS manager for the current platform with the initial `policy`.
    #[must_use]
    pub fn new(policy: DnsPolicy) -> Self {
        let backend = os::detect_backend();
        let os_dns = OsDns::new(backend.clone());
        let status = DnsStatus {
            backend: if policy.accept_dns { "disabled" } else { "opted_out" }.to_string(),
            ..DnsStatus::default()
        };
        Self { backend, os_dns, server: None, policy, status, active_iface: None }
    }

    /// Updates the local `accept-dns` policy and reports whether it changed.
    pub fn set_policy(&mut self, policy: DnsPolicy) -> bool {
        let changed = self.policy != policy;
        self.policy = policy;
        changed
    }

    /// Returns the currently loaded local DNS policy.
    #[must_use]
    pub const fn policy(&self) -> DnsPolicy {
        self.policy
    }

    /// Returns the current DNS status snapshot for the daemon status file.
    #[must_use]
    pub const fn status(&self) -> &DnsStatus {
        &self.status
    }

    /// Reconciles the local stub and OS DNS hooks with the current config, policy, and routes.
    pub fn reconcile(&mut self, iface: &str, cfg: &DnsConfig, effective: &EffectiveRoutes, tunnel_active: bool) {
        if !tunnel_active || cfg.is_empty() {
            self.stop_active(Some(iface));
            self.status = DnsStatus {
                backend: if self.policy.accept_dns { "disabled" } else { "opted_out" }.to_string(),
                listen: None,
                domain: cfg.domain.clone(),
                hosts: cfg.hosts.clone(),
                rules: build_rule_statuses(cfg, self.policy, &BTreeSet::new(), effective),
            };
            return;
        }
        if !self.policy.accept_dns {
            self.stop_active(Some(iface));
            self.status = DnsStatus {
                backend: "opted_out".to_string(),
                listen: None,
                domain: cfg.domain.clone(),
                hosts: cfg.hosts.clone(),
                rules: build_rule_statuses(cfg, self.policy, &BTreeSet::new(), effective),
            };
            return;
        }

        let table = DnsTable::from_config(cfg);
        let listen = if let Some(srv) = &self.server {
            srv.update_table(table);
            srv.local_addr()
        } else {
            let addrs = os::preferred_listen_addrs(&self.backend);
            match DnsServer::start(&addrs, table) {
                Ok(srv) => {
                    let addr = srv.local_addr();
                    crate::log!(Info, "local split-DNS resolver started", listen = addr);
                    self.server = Some(srv);
                    addr
                }
                Err(e) => {
                    crate::log!(Error, "cannot start local split-DNS resolver", error = e);
                    self.stop_active(Some(iface));
                    self.status = DnsStatus {
                        backend: "disabled".to_string(),
                        listen: None,
                        domain: cfg.domain.clone(),
                        hosts: cfg.hosts.clone(),
                        rules: build_rule_statuses(cfg, self.policy, &BTreeSet::new(), effective),
                    };
                    return;
                }
            }
        };

        self.active_iface = Some(iface.to_string());
        let (backend_name, conflicted_zones) = match self.os_dns.apply(iface, listen, cfg) {
            Ok(report) => {
                for zone in &report.conflicted_zones {
                    crate::log!(
                        Warn,
                        "skipping OS DNS hook for zone with existing unmanaged configuration",
                        zone = zone
                    );
                }
                (report.backend, report.conflicted_zones)
            }
            Err(e) => {
                crate::log!(Warn, "cannot apply OS split-DNS hooks; local stub remains active", error = e);
                ("stub-only", BTreeSet::new())
            }
        };

        self.status = DnsStatus {
            backend: backend_name.to_string(),
            listen: Some(listen),
            domain: cfg.domain.clone(),
            hosts: cfg.hosts.clone(),
            rules: build_rule_statuses(cfg, self.policy, &conflicted_zones, effective),
        };
    }

    /// Tears down OS DNS hooks and stops the local resolver.
    pub fn teardown(&mut self, iface: Option<&str>) {
        self.stop_active(iface);
        self.status = DnsStatus {
            backend: if self.policy.accept_dns { "disabled" } else { "opted_out" }.to_string(),
            ..DnsStatus::default()
        };
    }

    fn stop_active(&mut self, iface: Option<&str>) {
        let had_active = self.server.is_some() || self.active_iface.is_some();
        let target = iface.map(str::to_string).or_else(|| self.active_iface.take());
        self.active_iface = None;
        if had_active {
            self.os_dns.teardown(target.as_deref());
            self.server = None;
        }
    }
}

impl Drop for DnsManager {
    fn drop(&mut self) {
        let iface = self.active_iface.take();
        self.stop_active(iface.as_deref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::ExternalRoute;
    use crate::update_files::open_dir;
    use std::fs;
    use std::net::Ipv4Addr;
    use warren_proto::{DnsRule, codec};

    #[test]
    fn parse_and_read_accept_dns_policy_flags_and_defaults() {
        let suffix = codec::hex_encode(&state::random_bytes::<6>().unwrap());
        let dir_path = std::env::temp_dir().join(format!("warren-dns-policy-test-{suffix}"));
        fs::create_dir(&dir_path).unwrap();
        let dir = open_dir(&dir_path).unwrap();

        assert_eq!(read_policy_at(&dir, false), DnsPolicy { accept_dns: true });

        state::write_at(&dir, ACCEPT_DNS_NAME, encode_flag(false), 0o644).unwrap();
        assert_eq!(read_policy_at(&dir, false), DnsPolicy { accept_dns: false });

        state::write_at(&dir, ACCEPT_DNS_NAME, encode_flag(true), 0o644).unwrap();
        assert_eq!(read_policy_at(&dir, false), DnsPolicy { accept_dns: true });

        // Malformed content falls back to default (on).
        state::write_at(&dir, ACCEPT_DNS_NAME, b"bogus\n", 0o644).unwrap();
        assert_eq!(read_policy_at(&dir, false), DnsPolicy { accept_dns: true });

        // Symlinks are rejected (O_NOFOLLOW) and fall back to default.
        let outside = dir_path.join("outside");
        fs::write(&outside, b"off\n").unwrap();
        fs::remove_file(dir_path.join("accept-dns")).unwrap();
        std::os::unix::fs::symlink(&outside, dir_path.join("accept-dns")).unwrap();
        assert!(read_policy_at(&dir, false).accept_dns);

        fs::remove_dir_all(dir_path).unwrap();
    }

    #[test]
    fn rule_states_reflect_policy_conflicts_and_route_dispositions() {
        let cfg = DnsConfig {
            domain: Some("warren.internal".into()),
            rules: vec![
                DnsRule {
                    domain: "corp1.local".into(),
                    nameservers: vec![SocketAddrV4::new(Ipv4Addr::new(10, 50, 0, 2), 53)],
                    label: "Corp1".into(),
                },
                DnsRule {
                    domain: "corp2.local".into(),
                    nameservers: vec![SocketAddrV4::new(Ipv4Addr::new(10, 60, 0, 2), 53)],
                    label: "Corp2".into(),
                },
                DnsRule {
                    domain: "conflict.local".into(),
                    nameservers: vec![SocketAddrV4::new(Ipv4Addr::new(10, 70, 0, 2), 53)],
                    label: String::new(),
                },
            ],
            hosts: Vec::new(),
        };
        let effective = EffectiveRoutes {
            external_routes: vec![
                ExternalRoute {
                    gateway: Ipv4Addr::new(10, 77, 0, 10),
                    cidr: "10.50.0.0/24".parse().unwrap(),
                    label: "LAN1".into(),
                    state: ExternalRouteState::OptedOut,
                },
                ExternalRoute {
                    gateway: Ipv4Addr::new(10, 77, 0, 11),
                    cidr: "10.60.0.0/24".parse().unwrap(),
                    label: "LAN2".into(),
                    state: ExternalRouteState::LocalConflict,
                },
            ],
            ..EffectiveRoutes::default()
        };
        let conflicts = BTreeSet::from(["conflict.local".to_string()]);
        let statuses = build_rule_statuses(&cfg, DnsPolicy { accept_dns: true }, &conflicts, &effective);
        assert_eq!(statuses[0].state, DnsRuleState::RouteOptedOut);
        assert_eq!(statuses[1].state, DnsRuleState::RouteConflict);
        assert_eq!(statuses[2].state, DnsRuleState::Conflict);

        let opted_out = build_rule_statuses(&cfg, DnsPolicy { accept_dns: false }, &conflicts, &effective);
        assert!(opted_out.iter().all(|r| r.state == DnsRuleState::OptedOut));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root-owned update fixtures"]
    fn accept_dns_policy_persists_with_root_permissions_and_cleans_up_on_forget() {
        use std::os::unix::fs::MetadataExt;

        let fixture = crate::update_service::tests::Fixture::new();
        let paths = fixture.paths();
        assert_eq!(DnsPolicy::load(&paths), DnsPolicy { accept_dns: true });

        let updated = store(&paths, false).unwrap();
        assert_eq!(updated, DnsPolicy { accept_dns: false });
        assert_eq!(DnsPolicy::load(&paths), updated);
        let meta = fs::metadata(paths.config_dir.join("accept-dns")).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o644);

        crate::selfupdate::Forget::open(&paths).unwrap().unwrap().revoke().unwrap();
        assert!(!paths.config_dir.join("accept-dns").exists());
        assert_eq!(DnsPolicy::load(&paths), DnsPolicy { accept_dns: true });
    }
}
