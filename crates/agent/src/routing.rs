//! Local subnet routing policy, effective route computation, and `warren routes`.

use crate::error::{Error, Result};
use crate::selfupdate::{open_policy_dir, policy_lock_path};
use crate::state::{self, Paths};
use crate::update_files::{check_root_file, lock};
use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr};
use warren_proto::{AgentConfig, ExitNode, Ipv4Cidr, Kv, SubnetRoute};
use warren_wgctl::AllowedIp;

pub const GATEWAY_NAME: &CStr = c"gateway";
pub const ACCEPT_ROUTES_NAME: &CStr = c"accept-routes";
pub const MANAGE_FIREWALL_NAME: &CStr = c"manage-firewall";
pub const FWMARK_NAME: &CStr = c"fwmark";
pub const EXIT_NODE_NAME: &CStr = c"exit-node";
pub const USE_EXIT_NAME: &CStr = c"use-exit";
#[cfg(not(target_os = "linux"))]
pub const GATEWAY_UNSUPPORTED: &str = "gateway mode is only supported on Linux and OpenWrt";
#[cfg(not(target_os = "linux"))]
pub const MANAGE_FIREWALL_UNSUPPORTED: &str = "manage-firewall is only supported on Linux and OpenWrt";
#[cfg(not(target_os = "linux"))]
pub const FWMARK_UNSUPPORTED: &str = "fwmark is only supported on Linux and OpenWrt";
#[cfg(not(target_os = "linux"))]
pub const EXIT_NODE_UNSUPPORTED: &str = "exit node advertising is only supported on Linux and OpenWrt";

/// Local routing preferences persisted in the agent config directory.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools, reason = "independent persisted local policy flags")]
pub struct RoutingPolicy {
    /// Local opt-in for acting as a subnet gateway (Linux/OpenWrt only; default off).
    pub gateway: bool,
    /// Local opt-in for accepting external subnet routes from gateways (default on on desktop, off on OpenWrt).
    pub accept_routes: bool,
    /// Local opt-in for managing host firewall/NAT rules in gateway mode (default on on desktop Linux, off on OpenWrt).
    pub manage_firewall: bool,
    /// Linux `SO_MARK` / WireGuard `fwmark` for outer tunnel, relay, and enrollment packets (`0` = off).
    pub fwmark: u32,
    /// Local opt-in to advertise this device as an exit node (Linux/OpenWrt only; default off).
    pub exit_node: bool,
    /// Optional explicitly selected exit node (overlay IPv4 string or device name; default `None`).
    pub use_exit: Option<String>,
}

impl RoutingPolicy {
    /// Returns platform-appropriate defaults for `(is_linux, is_openwrt)`.
    #[must_use]
    pub const fn defaults_for(is_linux: bool, is_openwrt: bool) -> Self {
        Self {
            gateway: false,
            accept_routes: !is_openwrt,
            manage_firewall: is_linux && !is_openwrt,
            fwmark: 0,
            exit_node: false,
            use_exit: None,
        }
    }

    /// Returns platform defaults for the current OS given `is_openwrt`.
    #[must_use]
    pub const fn defaults(is_openwrt: bool) -> Self {
        Self::defaults_for(cfg!(target_os = "linux"), is_openwrt)
    }

    /// Returns the effective Linux `fwmark` (`SO_MARK`) to apply to outer tunnel and relay sockets.
    /// When an exit node is selected on Linux/OpenWrt, ensures a non-zero mark for anti-loop policy routing.
    #[must_use]
    pub const fn effective_fwmark(&self) -> u32 {
        if cfg!(target_os = "linux") && self.use_exit.is_some() {
            if self.fwmark != 0 { self.fwmark } else { warren_wgctl::DEFAULT_EXIT_FWMARK }
        } else {
            self.fwmark
        }
    }
}

impl Default for RoutingPolicy {
    fn default() -> Self {
        Self::defaults(state::is_openwrt())
    }
}

/// Validates and trims an exit-node target (overlay IPv4 address or single-line device name).
pub fn parse_use_exit(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::Usage(format!(
            "invalid exit node target {raw:?}; expected an overlay IPv4 address or device name"
        )));
    }
    Ok(trimmed.to_string())
}

/// Parses a firewall mark value (`0`, `off`, `none`, decimal `u32`, or `0x...` hex `u32`).
pub fn parse_fwmark(s: &str) -> Result<u32> {
    let trimmed = s.trim();
    if trimmed.eq_ignore_ascii_case("0") || trimmed.eq_ignore_ascii_case("off") || trimmed.eq_ignore_ascii_case("none")
    {
        return Ok(0);
    }
    let bad = || Error::Usage(format!("invalid fwmark {s:?}; expected decimal, 0xHEX, or off"));
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        return u32::from_str_radix(hex, 16).map_err(|_| bad());
    }
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    trimmed.parse::<u32>().map_err(|_| bad())
}

#[cfg(any(target_os = "linux", test))]
fn encode_fwmark(mark: u32) -> String {
    if mark == 0 { "0\n".into() } else { format!("0x{mark:x}\n") }
}

#[cfg(any(target_os = "linux", test))]
fn read_fwmark_at(dir: &File, require_root: bool) -> Option<u32> {
    state::read_policy_at(dir, FWMARK_NAME, 32, require_root).and_then(|s| parse_fwmark(&s).ok())
}

fn read_use_exit_at(dir: &File, require_root: bool) -> Option<String> {
    let raw = state::read_policy_at(dir, USE_EXIT_NAME, 128, require_root)?;
    let trimmed = raw.strip_suffix('\n').unwrap_or(&raw);
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    parse_use_exit(trimmed).ok()
}

fn read_policy_at(dir: &File, require_root: bool, is_openwrt: bool) -> RoutingPolicy {
    let defaults = RoutingPolicy::defaults(is_openwrt);
    let accept_routes = state::read_flag_at(dir, ACCEPT_ROUTES_NAME, require_root).unwrap_or(defaults.accept_routes);
    let use_exit = read_use_exit_at(dir, require_root);
    #[cfg(target_os = "linux")]
    let (gateway, manage_firewall, fwmark, exit_node) = (
        state::read_flag_at(dir, GATEWAY_NAME, require_root).unwrap_or(defaults.gateway),
        state::read_flag_at(dir, MANAGE_FIREWALL_NAME, require_root).unwrap_or(defaults.manage_firewall),
        read_fwmark_at(dir, require_root).unwrap_or(defaults.fwmark),
        state::read_flag_at(dir, EXIT_NODE_NAME, require_root).unwrap_or(defaults.exit_node),
    );
    #[cfg(not(target_os = "linux"))]
    let (gateway, manage_firewall, fwmark, exit_node) = (false, false, 0, false);
    RoutingPolicy { gateway, accept_routes, manage_firewall, fwmark, exit_node, use_exit }
}

impl RoutingPolicy {
    /// Loads the local routing policy, falling back to platform-safe defaults if files are missing.
    pub fn load(paths: &Paths) -> Self {
        let openwrt = state::is_openwrt();
        open_policy_dir(paths, false)
            .ok()
            .map_or_else(|| Self::defaults(openwrt), |dir| read_policy_at(&dir, true, openwrt))
    }
}

/// Validates platform-specific routing policy overrides before touching state or the network.
#[cfg_attr(target_os = "linux", expect(clippy::unnecessary_wraps, reason = "returns Usage errors on non-Linux"))]
pub fn validate_overrides(
    gateway: Option<bool>,
    manage_firewall: Option<bool>,
    fwmark: Option<u32>,
    exit_node: Option<bool>,
) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        if gateway == Some(true) {
            return Err(Error::Usage(GATEWAY_UNSUPPORTED.into()));
        }
        if manage_firewall.is_some() {
            return Err(Error::Usage(MANAGE_FIREWALL_UNSUPPORTED.into()));
        }
        if fwmark.is_some_and(|mark| mark != 0) {
            return Err(Error::Usage(FWMARK_UNSUPPORTED.into()));
        }
        if exit_node.is_some() {
            return Err(Error::Usage(EXIT_NODE_UNSUPPORTED.into()));
        }
    }
    #[cfg(target_os = "linux")]
    let _ = (gateway, manage_firewall, fwmark, exit_node);
    Ok(())
}

/// Persists requested local routing policy flags atomically under the policy lock.
pub fn store(
    paths: &Paths,
    gateway: Option<bool>,
    accept_routes: Option<bool>,
    manage_firewall: Option<bool>,
    fwmark: Option<u32>,
) -> Result<RoutingPolicy> {
    validate_overrides(gateway, manage_firewall, fwmark, None)?;
    let dir = open_policy_dir(paths, true)?;
    let _guard = lock(&policy_lock_path(&dir)?)?;
    if let Some(enabled) = gateway {
        state::write_at(&dir, GATEWAY_NAME, state::flag_bytes(enabled), 0o644)?;
    }
    if let Some(enabled) = accept_routes {
        state::write_at(&dir, ACCEPT_ROUTES_NAME, state::flag_bytes(enabled), 0o644)?;
    }
    #[cfg(target_os = "linux")]
    if let Some(enabled) = manage_firewall {
        state::write_at(&dir, MANAGE_FIREWALL_NAME, state::flag_bytes(enabled), 0o644)?;
    }
    #[cfg(target_os = "linux")]
    if let Some(mark) = fwmark {
        state::write_at(&dir, FWMARK_NAME, encode_fwmark(mark).as_bytes(), 0o644)?;
    }
    Ok(read_policy_at(&dir, true, state::is_openwrt()))
}

/// Update operation for the persisted `use-exit` selection file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitSelection<'a> {
    /// Leave the current selection untouched.
    Unchanged,
    /// Clear the selection (direct internet).
    Clear,
    /// Select a specific exit node by overlay IPv4 address or name.
    Set(&'a str),
}

/// Persists exit-node local policy (`exit-node` opt-in and/or `use-exit` target) under the policy lock.
pub fn store_exit(paths: &Paths, exit_node: Option<bool>, use_exit: ExitSelection<'_>) -> Result<RoutingPolicy> {
    validate_overrides(None, None, None, exit_node)?;
    let validated_use = match use_exit {
        ExitSelection::Unchanged => None,
        ExitSelection::Clear => Some(None),
        ExitSelection::Set(raw) => Some(Some(parse_use_exit(raw)?)),
    };
    let dir = open_policy_dir(paths, true)?;
    let _guard = lock(&policy_lock_path(&dir)?)?;
    #[cfg(target_os = "linux")]
    if let Some(enabled) = exit_node {
        state::write_at(&dir, EXIT_NODE_NAME, state::flag_bytes(enabled), 0o644)?;
    }
    match validated_use {
        Some(Some(target)) => state::write_at(&dir, USE_EXIT_NAME, format!("{target}\n").as_bytes(), 0o644)?,
        Some(None) => {
            let _ = state::remove_at(&dir, USE_EXIT_NAME)?;
        }
        None => {}
    }
    Ok(read_policy_at(&dir, true, state::is_openwrt()))
}

/// Matches a configured `use-exit` target against authorized `available` exit nodes.
/// Exact `overlay_ip` match takes precedence; otherwise an unambiguous case-insensitive exact `name` match.
#[must_use]
pub fn resolve_exit_node<'a>(target: &str, available: &'a [ExitNode]) -> Option<&'a ExitNode> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return available.iter().find(|node| node.overlay_ip == ip);
    }
    let mut matches = available.iter().filter(|node| !node.name.is_empty() && node.name.eq_ignore_ascii_case(trimmed));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(first)
}

/// Disposition of an external subnet route advertised by a gateway peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalRouteState {
    /// Installed in WireGuard `AllowedIPs` and the OS routing table.
    Active,
    /// Skipped because local `accept-routes` is disabled.
    OptedOut,
    /// Skipped because the subnet overlaps a local interface or the server underlay IP.
    LocalConflict,
}

impl ExternalRouteState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::OptedOut => "opted_out",
            Self::LocalConflict => "conflict",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "opted_out" => Some(Self::OptedOut),
            "conflict" => Some(Self::LocalConflict),
            _ => None,
        }
    }
}

/// An external subnet route advertised by a gateway peer with its local disposition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalRoute {
    pub gateway: Ipv4Addr,
    pub cidr: Ipv4Cidr,
    pub label: String,
    pub state: ExternalRouteState,
}

/// Effective routing state derived from server config, local policy, and local interfaces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EffectiveRoutes {
    /// Subnets this device is actively forwarding as a gateway.
    pub gateway_routes: Vec<SubnetRoute>,
    /// External subnets advertised by peers and whether each is active, opted out, or skipped.
    pub external_routes: Vec<ExternalRoute>,
    /// Active external subnet CIDRs per gateway peer overlay IP (sorted and deduplicated).
    pub peer_subnets: BTreeMap<Ipv4Addr, Vec<Ipv4Cidr>>,
    /// True when this device is both locally opted in and server-approved to act as an exit node.
    pub exit_self: bool,
    /// Authorized exit node currently selected by local policy (`None` when direct or unavailable).
    pub active_exit: Option<ExitNode>,
}

impl EffectiveRoutes {
    /// Canonical list of active gateway subnet CIDRs.
    pub fn gateway_cidrs(&self) -> Vec<Ipv4Cidr> {
        let mut cidrs: Vec<_> = self.gateway_routes.iter().map(|r| r.cidr).collect();
        cidrs.sort();
        cidrs.dedup();
        cidrs
    }

    /// Iterates over all active external subnet CIDRs to install in the OS routing table.
    pub fn active_external_cidrs(&self) -> impl Iterator<Item = Ipv4Cidr> + '_ {
        self.peer_subnets.values().flatten().copied()
    }

    /// Computes sorted, deduplicated WireGuard `AllowedIPs` for a peer gateway
    /// (`<gw_ip>/32` + active subnets + `0.0.0.0/0` when selected as the active exit node).
    pub fn allowed_ips_for(&self, gw_ip: Ipv4Addr) -> Vec<AllowedIp> {
        let mut ips = vec![AllowedIp { addr: IpAddr::V4(gw_ip), cidr: 32 }];
        if let Some(subnets) = self.peer_subnets.get(&gw_ip) {
            ips.extend(subnets.iter().map(|c| AllowedIp { addr: IpAddr::V4(c.addr()), cidr: c.prefix() }));
        }
        if self.active_exit.as_ref().is_some_and(|e| e.overlay_ip == gw_ip) {
            ips.push(AllowedIp { addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), cidr: 0 });
        }
        ips.sort();
        ips.dedup();
        ips
    }
}

/// Computes effective gateway, external subnet, and exit-node routes after applying local policy and conflict checks.
pub fn effective_routes(
    cfg: &AgentConfig,
    policy: &RoutingPolicy,
    local_subnets: &[Ipv4Cidr],
    server_ip: Option<Ipv4Addr>,
) -> Result<EffectiveRoutes> {
    let gateway_routes =
        if cfg!(target_os = "linux") && policy.gateway { cfg.gateway_routes.clone() } else { Vec::new() };
    let exit_self = cfg!(target_os = "linux") && policy.exit_node && cfg.exit_self;
    let active_exit = if cfg.relay.is_some() {
        policy.use_exit.as_deref().and_then(|target| resolve_exit_node(target, &cfg.exit_nodes).cloned())
    } else {
        None
    };
    let mut external_routes = Vec::new();
    let mut peer_subnets: BTreeMap<Ipv4Addr, Vec<Ipv4Cidr>> = BTreeMap::new();
    let mut all_active: Vec<Ipv4Cidr> = Vec::new();

    if let Some(relay) = &cfg.relay {
        let labels: BTreeMap<(Ipv4Addr, Ipv4Cidr), &str> =
            relay.routes.iter().map(|r| ((r.gateway, r.cidr), r.label.as_str())).collect();

        for peer in &relay.peers {
            let gw_ip = peer.overlay_ip().ok_or(Error::InvalidConfig("expected an IPv4 /32 overlay route"))?;
            let subnets = peer.subnet_routes().map_err(|_| Error::InvalidConfig("invalid peer subnet route"))?;
            for cidr in subnets {
                let label = labels.get(&(gw_ip, cidr)).copied().unwrap_or("").to_string();
                let state = if !policy.accept_routes {
                    ExternalRouteState::OptedOut
                } else if local_subnets.iter().any(|local| local.overlaps(cidr))
                    || server_ip.is_some_and(|ip| cidr.contains_ip(ip))
                {
                    ExternalRouteState::LocalConflict
                } else {
                    if all_active.iter().any(|existing| existing.overlaps(cidr)) {
                        return Err(Error::InvalidConfig("overlapping external subnet route"));
                    }
                    all_active.push(cidr);
                    peer_subnets.entry(gw_ip).or_default().push(cidr);
                    ExternalRouteState::Active
                };
                external_routes.push(ExternalRoute { gateway: gw_ip, cidr, label, state });
            }
        }
    }

    for cidrs in peer_subnets.values_mut() {
        cidrs.sort();
        cidrs.dedup();
    }

    Ok(EffectiveRoutes { gateway_routes, external_routes, peer_subnets, exit_self, active_exit })
}

fn is_own_pid(pid: libc::pid_t) -> bool {
    libc::pid_t::try_from(std::process::id()).is_ok_and(|own| pid == own)
}

fn reload_target_pid(kv: &Kv) -> Option<libc::pid_t> {
    if !crate::status::status_is_current(kv) || kv.get("reload_sighup") != Some("1") {
        return None;
    }
    kv.get("pid")?.parse::<libc::pid_t>().ok().filter(|&pid| pid > 1 && !is_own_pid(pid))
}

#[cfg(target_os = "linux")]
fn target_matches_daemon(pid: libc::pid_t) -> bool {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    if pid <= 1 || is_own_pid(pid) {
        return false;
    }
    let Ok(meta) = std::fs::metadata(format!("/proc/{pid}")) else { return false };
    if meta.uid() != 0 {
        return false;
    }
    let Ok(expected) = std::env::current_exe().and_then(std::fs::canonicalize) else { return false };
    let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else { return false };
    if std::fs::canonicalize(&exe).is_ok_and(|p| p == expected) {
        return true;
    }
    exe.as_os_str()
        .as_bytes()
        .strip_suffix(b" (deleted)")
        .map(|bytes| Path::new(OsStr::from_bytes(bytes)))
        .is_some_and(|path| path == expected || std::fs::canonicalize(path).is_ok_and(|p| p == expected))
}

#[cfg(target_os = "macos")]
fn target_matches_daemon(pid: libc::pid_t) -> bool {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    if pid <= 1 || is_own_pid(pid) {
        return false;
    }
    let Ok(expected) = std::env::current_exe().and_then(std::fs::canonicalize) else { return false };

    // SAFETY: `proc_bsdinfo` is plain old data; all-zero is a valid initial value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let Ok(info_size) = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()) else {
        return false;
    };
    // SAFETY: `info` is a valid writable buffer of `info_size` bytes.
    let n =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, std::ptr::from_mut(&mut info).cast(), info_size) };
    if n < info_size || info.pbi_uid != 0 {
        return false;
    }

    let Ok(max_size) = usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE) else { return false };
    let Ok(buf_size) = u32::try_from(max_size) else { return false };
    let mut buf = vec![0u8; max_size];
    // SAFETY: `buf` is a valid writable buffer of `buf_size` bytes.
    let len = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf_size) };
    let Ok(len) = usize::try_from(len) else { return false };
    if len == 0 || len > buf.len() {
        return false;
    }
    let path = Path::new(OsStr::from_bytes(&buf[..len]));
    std::fs::canonicalize(path).is_ok_and(|p| p == expected) || path == expected
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn target_matches_daemon(_pid: libc::pid_t) -> bool {
    false
}

/// Sends `SIGHUP` to a running daemon when the runtime status file is trusted and current.
pub fn notify_daemon(paths: &Paths) {
    let Ok(dir) = state::open_public_dir(&paths.run_dir) else { return };
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let Ok(file) = state::open_at(&dir, c"status", flags, 0) else { return };
    if check_root_file(&file).is_err() {
        return;
    }
    let mut text = String::new();
    if file.take(65_536).read_to_string(&mut text).is_err() {
        return;
    }
    let Ok(kv) = Kv::parse(&text) else { return };
    let Some(pid) = reload_target_pid(&kv) else { return };
    if !target_matches_daemon(pid) {
        return;
    }
    // SAFETY: `pid` is a validated positive non-self PID from a root-owned current status file
    // whose owner and executable path match this binary.
    if unsafe { libc::kill(pid, libc::SIGHUP) } != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            crate::log!(Debug, "cannot signal running daemon to reload", pid = pid, error = err);
        }
    }
}

/// Implements `warren routes [--gateway <on|off>] [--accept <on|off>] [--manage-firewall <on|off>] [--fwmark <val>]`.
pub fn run(
    paths: &Paths,
    gateway: Option<bool>,
    accept: Option<bool>,
    manage_firewall: Option<bool>,
    fwmark: Option<u32>,
) -> Result<()> {
    if gateway.is_some() || accept.is_some() || manage_firewall.is_some() || fwmark.is_some() {
        let policy = store(paths, gateway, accept, manage_firewall, fwmark)?;
        notify_daemon(paths);
        print_policy(&policy);
        return Ok(());
    }
    let policy = RoutingPolicy::load(paths);
    print_policy(&policy);
    crate::status::print_live_routes(&paths.status(), &policy);
    Ok(())
}

/// Implements `warren exit [status | list | advertise <on|off> | use <name-or-ip> | off]`.
pub fn run_exit(paths: &Paths, cmd: crate::cli::ExitCommand) -> Result<()> {
    use crate::cli::ExitCommand;
    match cmd {
        ExitCommand::Status => {
            let policy = RoutingPolicy::load(paths);
            crate::status::print_exit_status(&paths.status(), &policy);
            Ok(())
        }
        ExitCommand::List => {
            let policy = RoutingPolicy::load(paths);
            crate::status::print_exit_list(&paths.status(), &policy);
            Ok(())
        }
        ExitCommand::Advertise(on) => {
            let policy = store_exit(paths, Some(on), ExitSelection::Unchanged)?;
            notify_daemon(paths);
            crate::status::print_exit_status(&paths.status(), &policy);
            Ok(())
        }
        ExitCommand::Use(raw) => {
            let target = parse_use_exit(&raw)?;
            let chosen = resolve_cli_exit_target(&target, &crate::status::live_exit_nodes(&paths.status()))?;
            let policy = store_exit(paths, None, ExitSelection::Set(&chosen))?;
            notify_daemon(paths);
            println!("Selected exit node: {}", policy.use_exit.as_deref().unwrap_or(&chosen));
            Ok(())
        }
        ExitCommand::Off => {
            let _ = store_exit(paths, None, ExitSelection::Clear)?;
            notify_daemon(paths);
            println!("Exit node routing: off (direct internet)");
            Ok(())
        }
    }
}

fn resolve_cli_exit_target(target: &str, available: &[ExitNode]) -> Result<String> {
    if let Ok(ip) = target.parse::<Ipv4Addr>() {
        return Ok(ip.to_string());
    }
    let matches: Vec<&ExitNode> =
        available.iter().filter(|n| !n.name.is_empty() && n.name.eq_ignore_ascii_case(target)).collect();
    match matches.as_slice() {
        [only] => Ok(only.overlay_ip.to_string()),
        [] => Ok(target.to_string()),
        many => {
            let ips: Vec<String> = many.iter().map(|n| n.overlay_ip.to_string()).collect();
            Err(Error::Usage(format!(
                "exit node name {target:?} is ambiguous ({}); specify the overlay IP instead",
                ips.join(", ")
            )))
        }
    }
}

fn print_policy(policy: &RoutingPolicy) {
    if cfg!(target_os = "linux") {
        println!("Gateway:                {}", if policy.gateway { "on" } else { "off" });
    } else {
        println!("Gateway:                off (Linux and OpenWrt only)");
    }
    println!("Accept external routes: {}", if policy.accept_routes { "on" } else { "off" });
    if cfg!(target_os = "linux") {
        println!("Manage firewall:        {}", if policy.manage_firewall { "on" } else { "off" });
        if policy.fwmark == 0 {
            println!("Firewall mark:          off");
        } else {
            println!("Firewall mark:          0x{:x} ({})", policy.fwmark, policy.fwmark);
        }
    } else {
        println!("Manage firewall:        off (Linux and OpenWrt only)");
        println!("Firewall mark:          off (Linux and OpenWrt only)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;
    use crate::update_files::open_dir;
    use std::fs;
    use warren_proto::{PeerConfig, PeerRoute, RelayConfig, codec};

    #[test]
    fn parse_and_encode_fwmark_values() {
        for (raw, want) in [
            ("0", 0),
            ("off", 0),
            ("OFF", 0),
            ("none", 0),
            ("None", 0),
            ("42", 42),
            ("2097152", 0x0020_0000),
            ("0x200000", 0x0020_0000),
            ("0X200000", 0x0020_0000),
            ("0x0", 0),
            ("0xffffffff", u32::MAX),
            (" 0x10 \n", 16),
        ] {
            assert_eq!(parse_fwmark(raw).unwrap(), want);
        }
        assert_eq!((encode_fwmark(0), encode_fwmark(0x0020_0000)), ("0\n".into(), "0x200000\n".into()));
        for invalid in ["", " ", "0x", "0X", "-1", "+1", "0x+1", "0x100000000", "4294967296", "xyz", "on"] {
            assert!(parse_fwmark(invalid).is_err(), "expected error for {invalid:?}");
        }
    }

    #[test]
    fn defaults_and_policy_flag_files() {
        assert_eq!(
            RoutingPolicy::defaults_for(true, false),
            RoutingPolicy {
                gateway: false,
                accept_routes: true,
                manage_firewall: true,
                fwmark: 0,
                exit_node: false,
                use_exit: None,
            }
        );
        assert_eq!(
            RoutingPolicy::defaults_for(true, true),
            RoutingPolicy {
                gateway: false,
                accept_routes: false,
                manage_firewall: false,
                fwmark: 0,
                exit_node: false,
                use_exit: None,
            }
        );
        assert_eq!(
            RoutingPolicy::defaults_for(false, false),
            RoutingPolicy {
                gateway: false,
                accept_routes: true,
                manage_firewall: false,
                fwmark: 0,
                exit_node: false,
                use_exit: None,
            }
        );

        let tmp = TempDir::new("routing");
        let dir = open_dir(tmp.path()).unwrap();
        assert_eq!(
            (read_policy_at(&dir, false, false), read_policy_at(&dir, false, true)),
            (RoutingPolicy::defaults(false), RoutingPolicy::defaults(true))
        );

        state::write_at(&dir, GATEWAY_NAME, state::flag_bytes(true), 0o644).unwrap();
        state::write_at(&dir, ACCEPT_ROUTES_NAME, state::flag_bytes(false), 0o644).unwrap();
        state::write_at(&dir, MANAGE_FIREWALL_NAME, state::flag_bytes(true), 0o644).unwrap();
        state::write_at(&dir, FWMARK_NAME, encode_fwmark(0x0020_0000).as_bytes(), 0o644).unwrap();
        state::write_at(&dir, EXIT_NODE_NAME, state::flag_bytes(true), 0o644).unwrap();
        state::write_at(&dir, USE_EXIT_NAME, b"10.77.0.10\n", 0o644).unwrap();
        assert_eq!(read_fwmark_at(&dir, false), Some(0x0020_0000));
        let loaded = read_policy_at(&dir, false, true);
        assert_eq!(
            loaded,
            RoutingPolicy {
                gateway: cfg!(target_os = "linux"),
                accept_routes: false,
                manage_firewall: cfg!(target_os = "linux"),
                fwmark: if cfg!(target_os = "linux") { 0x0020_0000 } else { 0 },
                exit_node: cfg!(target_os = "linux"),
                use_exit: Some("10.77.0.10".into()),
            }
        );

        for (name, bad) in [
            (GATEWAY_NAME, b"yes\n".as_slice()),
            (ACCEPT_ROUTES_NAME, b"invalid\n"),
            (MANAGE_FIREWALL_NAME, b"invalid\n"),
            (FWMARK_NAME, b"not-a-mark\n"),
            (EXIT_NODE_NAME, b"maybe\n"),
            (USE_EXIT_NAME, b"line1\nline2\n"),
        ] {
            state::write_at(&dir, name, bad, 0o644).unwrap();
        }
        assert_eq!(
            (read_policy_at(&dir, false, false), read_policy_at(&dir, false, true)),
            (RoutingPolicy::defaults(false), RoutingPolicy::defaults(true))
        );

        let outside = tmp.join("outside");
        fs::write(&outside, b"off\n").unwrap();
        fs::remove_file(tmp.join("accept-routes")).unwrap();
        std::os::unix::fs::symlink(&outside, tmp.join("accept-routes")).unwrap();
        assert!(read_policy_at(&dir, false, false).accept_routes);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_rejects_linux_only_routing_flags() {
        let paths = Paths { config_dir: "/tmp/warren-nonexistent".into(), run_dir: "/tmp/warren-nonexistent".into() };
        assert!(store(&paths, Some(true), None, None, None).unwrap_err().to_string().contains(GATEWAY_UNSUPPORTED));
        assert!(
            store(&paths, None, None, Some(false), None).unwrap_err().to_string().contains(MANAGE_FIREWALL_UNSUPPORTED)
        );
        assert!(
            store(&paths, None, None, Some(true), None).unwrap_err().to_string().contains(MANAGE_FIREWALL_UNSUPPORTED)
        );
        assert!(store(&paths, None, None, None, Some(0x20_0000)).unwrap_err().to_string().contains(FWMARK_UNSUPPORTED));
        assert!(
            store_exit(&paths, Some(true), ExitSelection::Unchanged)
                .unwrap_err()
                .to_string()
                .contains(EXIT_NODE_UNSUPPORTED)
        );
        assert!(
            store_exit(&paths, Some(false), ExitSelection::Unchanged)
                .unwrap_err()
                .to_string()
                .contains(EXIT_NODE_UNSUPPORTED)
        );
    }

    #[test]
    fn exit_node_matching_and_allowed_ips() {
        let exits = vec![
            ExitNode { overlay_ip: Ipv4Addr::new(10, 77, 0, 10), name: "Home-Router".into() },
            ExitNode { overlay_ip: Ipv4Addr::new(10, 77, 0, 11), name: "Office".into() },
            ExitNode { overlay_ip: Ipv4Addr::new(10, 77, 0, 12), name: "Dup".into() },
            ExitNode { overlay_ip: Ipv4Addr::new(10, 77, 0, 13), name: "dup".into() },
        ];
        assert_eq!(resolve_exit_node("10.77.0.10", &exits), Some(&exits[0]));
        assert_eq!(resolve_exit_node("home-router", &exits), Some(&exits[0]));
        assert_eq!(resolve_exit_node("OFFICE", &exits), Some(&exits[1]));
        assert_eq!(resolve_exit_node("dup", &exits), None);
        assert_eq!(resolve_exit_node("10.77.0.12", &exits), Some(&exits[2]));
        assert_eq!(resolve_exit_node("missing", &exits), None);

        assert_eq!(resolve_cli_exit_target("home-router", &exits).unwrap(), "10.77.0.10");
        assert_eq!(resolve_cli_exit_target("10.77.0.11", &exits).unwrap(), "10.77.0.11");
        assert_eq!(resolve_cli_exit_target("offline-box", &exits).unwrap(), "offline-box");
        assert!(resolve_cli_exit_target("dup", &exits).is_err());

        assert_eq!(parse_use_exit("  home-router  ").unwrap(), "home-router");
        assert!(parse_use_exit("").is_err());
        assert!(parse_use_exit("bad\nname").is_err());

        let policy_with_exit = RoutingPolicy {
            gateway: false,
            accept_routes: true,
            manage_firewall: false,
            fwmark: 0,
            exit_node: true,
            use_exit: Some("home-router".into()),
        };
        assert_eq!(
            policy_with_exit.effective_fwmark(),
            if cfg!(target_os = "linux") { warren_wgctl::DEFAULT_EXIT_FWMARK } else { 0 }
        );
        let custom_fw = RoutingPolicy { fwmark: 0x20_0000, ..policy_with_exit.clone() };
        assert_eq!(custom_fw.effective_fwmark(), 0x20_0000);

        let cfg = AgentConfig {
            exit_self: true,
            exit_nodes: exits.clone(),
            relay: Some(RelayConfig {
                port: 51821,
                secret: [1; 32],
                peers: vec![PeerConfig {
                    public_key: codec::encode_key(&[2; 32]),
                    endpoint: String::new(),
                    allowed_ips: vec!["10.77.0.10/32".into()],
                    keepalive: 0,
                }],
                routes: Vec::new(),
            }),
            ..Default::default()
        };
        let eff = effective_routes(&cfg, &policy_with_exit, &[], None).unwrap();
        assert_eq!(eff.exit_self, cfg!(target_os = "linux"));
        assert_eq!(eff.active_exit, Some(exits[0].clone()));
        assert_eq!(
            eff.allowed_ips_for(Ipv4Addr::new(10, 77, 0, 10)),
            vec!["0.0.0.0/0".parse().unwrap(), "10.77.0.10/32".parse().unwrap()]
        );
        assert_eq!(eff.allowed_ips_for(Ipv4Addr::new(10, 77, 0, 11)), vec!["10.77.0.11/32".parse().unwrap()]);
    }

    #[test]
    fn reload_target_pid_and_notify_safety() {
        let boot = state::boot_id().unwrap();
        let other: libc::pid_t = if std::process::id() == 4242 { 4243 } else { 4242 };
        let own = libc::pid_t::try_from(std::process::id()).unwrap();
        let make = |b: &str, flag: Option<&str>, pid: &str| {
            let mut kv = Kv::new();
            kv.push("boot_id", b);
            if let Some(f) = flag {
                kv.push("reload_sighup", f);
            }
            kv.push("pid", pid);
            kv
        };
        assert_eq!(reload_target_pid(&make(&boot, Some("1"), &other.to_string())), Some(other));
        assert_eq!(reload_target_pid(&make(&boot, None, &other.to_string())), None);
        assert_eq!(reload_target_pid(&make(&boot, Some("1"), "1")), None);
        assert_eq!(reload_target_pid(&make(&boot, Some("1"), &own.to_string())), None);
        assert_eq!(
            reload_target_pid(&make("00000000-0000-0000-0000-000000000000", Some("1"), &other.to_string())),
            None
        );
        assert!(!target_matches_daemon(own) && !target_matches_daemon(1));

        let tmp = TempDir::new("notify");
        fs::write(tmp.join("status"), make(&boot, Some("1"), &own.to_string()).encode()).unwrap();
        notify_daemon(&tmp.paths());
    }

    #[test]
    fn effective_routes_filters_opt_out_local_conflicts_and_server_ip() {
        let (gw1, gw2) = (Ipv4Addr::new(10, 77, 0, 10), Ipv4Addr::new(10, 77, 0, 11));
        let peer = |k, ips: &[&str]| PeerConfig {
            public_key: codec::encode_key(&[k; 32]),
            endpoint: String::new(),
            allowed_ips: ips.iter().map(|s| (*s).into()).collect(),
            keepalive: 0,
        };
        let cfg = AgentConfig {
            gateway_routes: vec![SubnetRoute { cidr: "192.168.50.0/24".parse().unwrap(), label: "Home".into() }],
            relay: Some(RelayConfig {
                port: 51821,
                secret: [1; 32],
                peers: vec![
                    peer(2, &["10.77.0.10/32", "192.168.10.0/24", "192.168.1.0/24"]),
                    peer(3, &["10.77.0.11/32", "198.51.100.0/24", "172.16.0.0/20"]),
                ],
                routes: vec![
                    PeerRoute { gateway: gw1, cidr: "192.168.10.0/24".parse().unwrap(), label: "Office".into() },
                    PeerRoute { gateway: gw1, cidr: "192.168.1.0/24".parse().unwrap(), label: "Local LAN".into() },
                    PeerRoute { gateway: gw2, cidr: "198.51.100.0/24".parse().unwrap(), label: "Server net".into() },
                ],
            }),
            ..Default::default()
        };
        let local = vec!["192.168.1.0/24".parse().unwrap()];
        let server_ip = Some(Ipv4Addr::new(198, 51, 100, 42));
        let eff = effective_routes(
            &cfg,
            &RoutingPolicy {
                gateway: true,
                accept_routes: true,
                manage_firewall: true,
                fwmark: 0,
                exit_node: false,
                use_exit: None,
            },
            &local,
            server_ip,
        )
        .unwrap();
        assert_eq!(eff.gateway_routes.len(), usize::from(cfg!(target_os = "linux")));
        assert_eq!(eff.peer_subnets[&gw1], ["192.168.10.0/24".parse().unwrap()]);
        assert_eq!(eff.peer_subnets[&gw2], ["172.16.0.0/20".parse().unwrap()]);
        assert_eq!(
            eff.external_routes,
            [
                ExternalRoute {
                    gateway: gw1,
                    cidr: "192.168.10.0/24".parse().unwrap(),
                    label: "Office".into(),
                    state: ExternalRouteState::Active
                },
                ExternalRoute {
                    gateway: gw1,
                    cidr: "192.168.1.0/24".parse().unwrap(),
                    label: "Local LAN".into(),
                    state: ExternalRouteState::LocalConflict
                },
                ExternalRoute {
                    gateway: gw2,
                    cidr: "198.51.100.0/24".parse().unwrap(),
                    label: "Server net".into(),
                    state: ExternalRouteState::LocalConflict
                },
                ExternalRoute {
                    gateway: gw2,
                    cidr: "172.16.0.0/20".parse().unwrap(),
                    label: String::new(),
                    state: ExternalRouteState::Active
                },
            ]
        );
        let opted_out = effective_routes(
            &cfg,
            &RoutingPolicy {
                gateway: false,
                accept_routes: false,
                manage_firewall: false,
                fwmark: 0,
                exit_node: false,
                use_exit: None,
            },
            &local,
            server_ip,
        )
        .unwrap();
        assert!(opted_out.gateway_routes.is_empty() && opted_out.peer_subnets.is_empty());
        assert!(opted_out.external_routes.iter().all(|r| r.state == ExternalRouteState::OptedOut));
        assert_eq!(opted_out.allowed_ips_for(gw1), [AllowedIp { addr: IpAddr::V4(gw1), cidr: 32 }]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root-owned update fixtures"]
    fn policy_persists_with_root_permissions_and_cleans_up_on_forget() {
        use std::os::unix::fs::MetadataExt;

        let fixture = crate::update_service::tests::Fixture::new();
        let paths = fixture.paths();
        let defaults = RoutingPolicy::defaults(state::is_openwrt());
        assert_eq!(RoutingPolicy::load(&paths), defaults);

        let _ = store(&paths, Some(true), Some(false), Some(false), Some(0x0020_0000)).unwrap();
        let updated = store_exit(&paths, Some(true), ExitSelection::Set("10.77.0.10")).unwrap();
        assert_eq!(
            updated,
            RoutingPolicy {
                gateway: true,
                accept_routes: false,
                manage_firewall: false,
                fwmark: 0x0020_0000,
                exit_node: true,
                use_exit: Some("10.77.0.10".into()),
            }
        );
        assert_eq!(RoutingPolicy::load(&paths), updated);
        for name in ["gateway", "accept-routes", "manage-firewall", "fwmark", "exit-node", "use-exit"] {
            assert_eq!(fs::metadata(paths.config_dir.join(name)).unwrap().mode() & 0o777, 0o644);
        }
        crate::selfupdate::Forget::open(&paths).unwrap().unwrap().revoke().unwrap();
        for name in ["gateway", "accept-routes", "manage-firewall", "fwmark", "exit-node", "use-exit"] {
            assert!(!paths.config_dir.join(name).exists());
        }
        assert_eq!(RoutingPolicy::load(&paths), defaults);
    }
}
