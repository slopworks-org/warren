//! Local split-DNS policy (`accept-dns`), resolver lifecycle, and `warren dns`.

pub mod os;
pub mod server;
pub mod wire;

use crate::error::{Error, Result};
use crate::routing::{EffectiveRoutes, ExternalRouteState};
use crate::selfupdate::{open_policy_dir, policy_lock_path};
use crate::state::{self, Paths};
use crate::update_files::lock;
use os::{BackendKind, OsDns};
pub use server::ExitDnsMode;
use server::{DnsServer, DnsTable};
use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs::File;
use std::net::SocketAddrV4;
use std::path::PathBuf;
use warren_proto::dns::format_nameserver;
use warren_proto::{DnsConfig, DnsHost, Kv};

/// Persisted flag file name for local split-DNS opt-in/out.
pub const ACCEPT_DNS_NAME: &CStr = c"accept-dns";
/// Persisted flag file name for managing OS DNS hooks (`on`/`off`).
pub const DNS_MANAGE_OS_NAME: &CStr = c"dns-manage-os";
/// Persisted fixed loopback listen address for the local stub resolver.
pub const DNS_LISTEN_NAME: &CStr = c"dns-listen";

/// Local DNS preferences persisted in the agent config directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsPolicy {
    /// Local opt-in for Warren-managed internal naming and split DNS (default on on desktop, off on OpenWrt).
    pub accept_dns: bool,
    /// Local opt-in for modifying OS DNS hooks (default on on desktop, off on OpenWrt).
    pub manage_os: bool,
    /// Fixed loopback IPv4 listen address for the local DNS stub (`None` = automatic).
    pub listen: Option<SocketAddrV4>,
}

impl DnsPolicy {
    /// Returns platform-appropriate defaults given `is_openwrt`.
    #[must_use]
    pub const fn defaults(is_openwrt: bool) -> Self {
        Self { accept_dns: !is_openwrt, manage_os: !is_openwrt, listen: None }
    }
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self::defaults(state::is_openwrt())
    }
}

/// Override for the local DNS stub listen address (`Auto` clears any fixed override).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsListen {
    Auto,
    Fixed(SocketAddrV4),
}

/// Parses a DNS listen address override: `auto`/`off`/`none`/empty -> `Auto`,
/// otherwise a loopback IPv4 `127.x.x.x:port` with non-zero port.
pub fn parse_dns_listen(s: &str) -> Result<DnsListen> {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("auto")
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return Ok(DnsListen::Auto);
    }
    let addr: SocketAddrV4 = trimmed
        .parse()
        .map_err(|_| Error::Usage(format!("invalid DNS listen address {s:?}; expected 127.x.x.x:port or auto")))?;
    if !addr.ip().is_loopback() {
        return Err(Error::Usage(format!("DNS listen address {addr} must be a loopback IPv4 address (127.0.0.0/8)")));
    }
    if addr.port() == 0 {
        return Err(Error::Usage("DNS listen port must be non-zero (or use auto)".into()));
    }
    Ok(DnsListen::Fixed(addr))
}

fn read_policy_at(dir: &File, require_root: bool, is_openwrt: bool) -> DnsPolicy {
    let defaults = DnsPolicy::defaults(is_openwrt);
    DnsPolicy {
        accept_dns: state::read_flag_at(dir, ACCEPT_DNS_NAME, require_root).unwrap_or(defaults.accept_dns),
        manage_os: state::read_flag_at(dir, DNS_MANAGE_OS_NAME, require_root).unwrap_or(defaults.manage_os),
        listen: state::read_policy_at(dir, DNS_LISTEN_NAME, 64, require_root).and_then(|s| {
            match parse_dns_listen(&s) {
                Ok(DnsListen::Fixed(addr)) => Some(addr),
                _ => None,
            }
        }),
    }
}

impl DnsPolicy {
    /// Loads the local DNS policy, falling back to platform-safe defaults if absent.
    #[must_use]
    pub fn load(paths: &Paths) -> Self {
        let openwrt = state::is_openwrt();
        open_policy_dir(paths, false)
            .ok()
            .map_or_else(|| Self::defaults(openwrt), |dir| read_policy_at(&dir, true, openwrt))
    }
}

/// Persists requested local DNS policy settings atomically under the shared policy lock.
pub fn store(
    paths: &Paths,
    accept_dns: Option<bool>,
    manage_os: Option<bool>,
    listen: Option<DnsListen>,
) -> Result<DnsPolicy> {
    let dir = open_policy_dir(paths, true)?;
    let _guard = lock(&policy_lock_path(&dir)?)?;
    if let Some(enabled) = accept_dns {
        state::write_at(&dir, ACCEPT_DNS_NAME, state::flag_bytes(enabled), 0o644)?;
    }
    if let Some(enabled) = manage_os {
        state::write_at(&dir, DNS_MANAGE_OS_NAME, state::flag_bytes(enabled), 0o644)?;
    }
    match listen {
        Some(DnsListen::Fixed(v4)) => state::write_at(&dir, DNS_LISTEN_NAME, format!("{v4}\n").as_bytes(), 0o644)?,
        Some(DnsListen::Auto) => {
            let _ = state::remove_at(&dir, DNS_LISTEN_NAME)?;
        }
        None => {}
    }
    Ok(read_policy_at(&dir, true, state::is_openwrt()))
}

/// Implements `warren dns [--accept <on|off>] [--manage-os <on|off>] [--listen <127.x.x.x:port|auto>]`.
pub fn run(paths: &Paths, accept: Option<bool>, manage_os: Option<bool>, listen: Option<DnsListen>) -> Result<()> {
    if accept.is_some() || manage_os.is_some() || listen.is_some() {
        let policy = store(paths, accept, manage_os, listen)?;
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
    println!("Manage OS DNS:          {}", if policy.manage_os { "on" } else { "off" });
    match policy.listen {
        Some(addr) => println!("DNS listen:             {addr}"),
        None => println!("DNS listen:             auto"),
    }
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
        kv.push("dns_manage_os", if policy.manage_os { "on" } else { "off" });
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

fn select_backend(manage_os: bool) -> BackendKind {
    if manage_os { os::detect_backend() } else { BackendKind::StubOnly }
}

fn target_listen_addrs(backend: &BackendKind, listen: Option<SocketAddrV4>, full_tunnel: bool) -> Vec<SocketAddrV4> {
    if let Some(addr) = listen { vec![addr] } else { os::preferred_listen_addrs(backend, full_tunnel) }
}

/// Owns the live local DNS resolver and OS DNS hooks inside the daemon loop.
pub struct DnsManager {
    backend: BackendKind,
    backup_dir: PathBuf,
    os_dns: OsDns,
    server: Option<DnsServer>,
    server_desired_addrs: Vec<SocketAddrV4>,
    policy: DnsPolicy,
    status: DnsStatus,
    active_iface: Option<String>,
}

impl DnsManager {
    /// Initializes a DNS manager for the current platform with the initial `policy` and persistent `backup_dir`.
    #[must_use]
    pub fn new(policy: DnsPolicy, backup_dir: PathBuf) -> Self {
        let backend = select_backend(policy.manage_os);
        let os_dns = OsDns::new(backend.clone(), backup_dir.clone());
        let status = DnsStatus {
            backend: if policy.accept_dns { "disabled" } else { "opted_out" }.to_string(),
            ..DnsStatus::default()
        };
        Self {
            backend,
            backup_dir,
            os_dns,
            server: None,
            server_desired_addrs: Vec::new(),
            policy,
            status,
            active_iface: None,
        }
    }

    /// Updates the local DNS policy and reports whether it changed.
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

    fn sync_backend(&mut self, iface: &str) {
        let want_stub = !self.policy.manage_os;
        if matches!(self.backend, BackendKind::StubOnly) != want_stub {
            if self.active_iface.is_some() {
                let target = self.active_iface.clone().or_else(|| Some(iface.to_string()));
                self.os_dns.teardown(target.as_deref());
            }
            self.backend = select_backend(self.policy.manage_os);
            self.os_dns = OsDns::new(self.backend.clone(), self.backup_dir.clone());
        }
    }

    fn set_status(
        &mut self,
        backend: &str,
        listen: Option<SocketAddrV4>,
        cfg: &DnsConfig,
        conflicts: &BTreeSet<String>,
        effective: &EffectiveRoutes,
    ) {
        self.status = DnsStatus {
            backend: backend.to_string(),
            listen,
            domain: cfg.domain.clone(),
            hosts: cfg.hosts.clone(),
            rules: build_rule_statuses(cfg, self.policy, conflicts, effective),
        };
    }

    /// Reconciles the local stub and OS DNS hooks with the current config, policy, routes, and exit-DNS mode.
    pub fn reconcile(
        &mut self,
        iface: &str,
        cfg: &DnsConfig,
        effective: &EffectiveRoutes,
        tunnel_active: bool,
        exit_mode: &ExitDnsMode,
    ) {
        let full_tunnel = *exit_mode != ExitDnsMode::Off;
        let want_split = self.policy.accept_dns && !cfg.is_empty();
        if !tunnel_active || (!want_split && !full_tunnel) {
            self.stop_active(Some(iface));
            self.sync_backend(iface);
            let backend = if self.policy.accept_dns { "disabled" } else { "opted_out" };
            self.set_status(backend, None, cfg, &BTreeSet::new(), effective);
            return;
        }

        self.sync_backend(iface);
        let desired_addrs = target_listen_addrs(&self.backend, self.policy.listen, full_tunnel);
        if self.server.is_some() && self.server_desired_addrs != desired_addrs {
            self.server = None;
            self.server_desired_addrs.clear();
        }

        let empty_cfg = DnsConfig::default();
        let active_cfg = if self.policy.accept_dns { cfg } else { &empty_cfg };
        let table = DnsTable::from_config(active_cfg, exit_mode);
        let listen = if let Some(srv) = &self.server {
            srv.update_table(table);
            srv.local_addr()
        } else {
            match DnsServer::start(&desired_addrs, table) {
                Ok(srv) => {
                    let addr = srv.local_addr();
                    crate::log!(Info, "local DNS resolver started", listen = addr);
                    self.server = Some(srv);
                    self.server_desired_addrs = desired_addrs;
                    addr
                }
                Err(e) => {
                    crate::log!(Error, "cannot start local DNS resolver", error = e);
                    self.stop_active(Some(iface));
                    self.set_status("disabled", None, cfg, &BTreeSet::new(), effective);
                    return;
                }
            }
        };

        self.active_iface = Some(iface.to_string());
        let (backend_name, conflicted_zones) = match self.os_dns.apply(iface, listen, active_cfg, exit_mode) {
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
                crate::log!(Warn, "cannot apply OS DNS hooks; local stub remains active", error = e);
                ("stub-only", BTreeSet::new())
            }
        };
        self.set_status(backend_name, Some(listen), cfg, &conflicted_zones, effective);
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
            self.server_desired_addrs.clear();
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
    use crate::test_util::TempDir;
    use crate::update_files::open_dir;
    use std::fs;
    use std::net::Ipv4Addr;
    use warren_proto::DnsRule;

    #[test]
    fn parse_dns_listen_and_policy_flags() {
        for auto in ["", " ", "auto", "AUTO", "off", "Off", "none", "NONE"] {
            assert_eq!(parse_dns_listen(auto).unwrap(), DnsListen::Auto, "{auto:?}");
        }
        assert_eq!(
            parse_dns_listen("127.0.0.1:5355").unwrap(),
            DnsListen::Fixed(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5355))
        );
        assert_eq!(
            parse_dns_listen(" 127.0.0.53:5353 \n").unwrap(),
            DnsListen::Fixed(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 53), 5353))
        );
        for invalid in ["0.0.0.0:5355", "192.168.1.1:5355", "127.0.0.1:0", "127.0.0.1", "[::1]:5355", "bad"] {
            assert!(parse_dns_listen(invalid).is_err(), "expected error for {invalid:?}");
        }

        let tmp = TempDir::new("dns-policy");
        let dir = open_dir(tmp.path()).unwrap();
        assert_eq!(read_policy_at(&dir, false, false), DnsPolicy { accept_dns: true, manage_os: true, listen: None });
        assert_eq!(read_policy_at(&dir, false, true), DnsPolicy { accept_dns: false, manage_os: false, listen: None });

        state::write_at(&dir, ACCEPT_DNS_NAME, state::flag_bytes(false), 0o644).unwrap();
        state::write_at(&dir, DNS_MANAGE_OS_NAME, state::flag_bytes(true), 0o644).unwrap();
        state::write_at(&dir, DNS_LISTEN_NAME, b"127.0.0.1:5355\n", 0o644).unwrap();
        assert_eq!(
            read_policy_at(&dir, false, true),
            DnsPolicy {
                accept_dns: false,
                manage_os: true,
                listen: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5355))
            }
        );

        state::write_at(&dir, ACCEPT_DNS_NAME, state::flag_bytes(true), 0o644).unwrap();
        state::remove_at(&dir, DNS_LISTEN_NAME).unwrap();
        assert_eq!(read_policy_at(&dir, false, true), DnsPolicy { accept_dns: true, manage_os: true, listen: None });

        for (name, bad) in [
            (ACCEPT_DNS_NAME, b"bogus\n".as_slice()),
            (DNS_MANAGE_OS_NAME, b"bogus\n"),
            (DNS_LISTEN_NAME, b"192.168.1.1:53\n"),
        ] {
            state::write_at(&dir, name, bad, 0o644).unwrap();
        }
        assert_eq!(read_policy_at(&dir, false, false), DnsPolicy { accept_dns: true, manage_os: true, listen: None });
        assert_eq!(read_policy_at(&dir, false, true), DnsPolicy { accept_dns: false, manage_os: false, listen: None });

        let outside = tmp.join("outside");
        fs::write(&outside, b"off\n").unwrap();
        fs::remove_file(tmp.join("accept-dns")).unwrap();
        std::os::unix::fs::symlink(&outside, tmp.join("accept-dns")).unwrap();
        assert!(read_policy_at(&dir, false, false).accept_dns);
    }

    #[test]
    fn stub_only_manager_binds_fixed_listen_and_rebinds_on_policy_change() {
        let free_addr = || {
            let s = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let std::net::SocketAddr::V4(a) = s.local_addr().unwrap() else { unreachable!() };
            a
        };
        let (addr1, addr2) = (free_addr(), free_addr());
        let cfg = DnsConfig {
            domain: Some("warren.internal".into()),
            rules: Vec::new(),
            hosts: vec![DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 2) }],
        };
        let mut mgr = DnsManager::new(
            DnsPolicy { accept_dns: true, manage_os: false, listen: Some(addr1) },
            PathBuf::from(crate::state::DEFAULT_RUN_DIR),
        );
        mgr.reconcile("warren0", &cfg, &EffectiveRoutes::default(), true, &ExitDnsMode::Off);
        assert_eq!((mgr.status().backend.as_str(), mgr.status().listen), ("stub-only", Some(addr1)));

        assert!(mgr.set_policy(DnsPolicy { accept_dns: true, manage_os: false, listen: Some(addr2) }));
        mgr.reconcile("warren0", &cfg, &EffectiveRoutes::default(), true, &ExitDnsMode::Off);
        assert_eq!((mgr.status().backend.as_str(), mgr.status().listen), ("stub-only", Some(addr2)));

        assert!(mgr.set_policy(DnsPolicy { accept_dns: false, manage_os: false, listen: Some(addr2) }));
        mgr.reconcile("warren0", &cfg, &EffectiveRoutes::default(), true, &ExitDnsMode::Off);
        assert_eq!((mgr.status().backend.as_str(), mgr.status().listen), ("opted_out", None));

        // Exit DNS keeps stub running even when split-DNS is empty or opted out.
        mgr.reconcile(
            "warren0",
            &DnsConfig::default(),
            &EffectiveRoutes::default(),
            true,
            &ExitDnsMode::Active(vec![Ipv4Addr::new(1, 1, 1, 1)]),
        );
        assert_eq!((mgr.status().backend.as_str(), mgr.status().listen), ("stub-only", Some(addr2)));
        mgr.reconcile("warren0", &DnsConfig::default(), &EffectiveRoutes::default(), true, &ExitDnsMode::FailClosed);
        assert_eq!((mgr.status().backend.as_str(), mgr.status().listen), ("stub-only", Some(addr2)));
        mgr.reconcile("warren0", &DnsConfig::default(), &EffectiveRoutes::default(), true, &ExitDnsMode::Off);
        assert_eq!((mgr.status().backend.as_str(), mgr.status().listen), ("opted_out", None));
    }

    #[test]
    fn rule_states_reflect_policy_conflicts_and_route_dispositions() {
        let rule = |domain: &str, ip, label: &str| DnsRule {
            domain: domain.into(),
            nameservers: vec![SocketAddrV4::new(ip, 53)],
            label: label.into(),
        };
        let cfg = DnsConfig {
            domain: Some("warren.internal".into()),
            rules: vec![
                rule("corp1.local", Ipv4Addr::new(10, 50, 0, 2), "Corp1"),
                rule("corp2.local", Ipv4Addr::new(10, 60, 0, 2), "Corp2"),
                rule("conflict.local", Ipv4Addr::new(10, 70, 0, 2), ""),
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
        let statuses = build_rule_statuses(
            &cfg,
            DnsPolicy { accept_dns: true, manage_os: true, listen: None },
            &conflicts,
            &effective,
        );
        assert_eq!(
            statuses.iter().map(|s| s.state).collect::<Vec<_>>(),
            [DnsRuleState::RouteOptedOut, DnsRuleState::RouteConflict, DnsRuleState::Conflict]
        );
        let opted_out = build_rule_statuses(
            &cfg,
            DnsPolicy { accept_dns: false, manage_os: false, listen: None },
            &conflicts,
            &effective,
        );
        assert!(opted_out.iter().all(|r| r.state == DnsRuleState::OptedOut));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root-owned update fixtures"]
    fn accept_dns_policy_persists_with_root_permissions_and_cleans_up_on_forget() {
        use std::os::unix::fs::MetadataExt;

        let fixture = crate::update_service::tests::Fixture::new();
        let paths = fixture.paths();
        let defaults = DnsPolicy::defaults(state::is_openwrt());
        assert_eq!(DnsPolicy::load(&paths), defaults);

        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5355);
        let updated = store(&paths, Some(false), Some(false), Some(DnsListen::Fixed(addr))).unwrap();
        assert_eq!(updated, DnsPolicy { accept_dns: false, manage_os: false, listen: Some(addr) });
        assert_eq!(DnsPolicy::load(&paths), updated);
        for name in ["accept-dns", "dns-manage-os", "dns-listen"] {
            assert_eq!(fs::metadata(paths.config_dir.join(name)).unwrap().mode() & 0o777, 0o644);
        }
        crate::selfupdate::Forget::open(&paths).unwrap().unwrap().revoke().unwrap();
        for name in ["accept-dns", "dns-manage-os", "dns-listen"] {
            assert!(!paths.config_dir.join(name).exists());
        }
        assert_eq!(DnsPolicy::load(&paths), defaults);
    }
}
