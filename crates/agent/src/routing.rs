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
use warren_proto::{AgentConfig, Ipv4Cidr, Kv, SubnetRoute};
use warren_wgctl::AllowedIp;

pub const GATEWAY_NAME: &CStr = c"gateway";
pub const ACCEPT_ROUTES_NAME: &CStr = c"accept-routes";
pub const MANAGE_FIREWALL_NAME: &CStr = c"manage-firewall";
pub const FWMARK_NAME: &CStr = c"fwmark";
#[cfg(not(target_os = "linux"))]
pub const GATEWAY_UNSUPPORTED: &str = "gateway mode is only supported on Linux and OpenWrt";
#[cfg(not(target_os = "linux"))]
pub const MANAGE_FIREWALL_UNSUPPORTED: &str = "manage-firewall is only supported on Linux and OpenWrt";
#[cfg(not(target_os = "linux"))]
pub const FWMARK_UNSUPPORTED: &str = "fwmark is only supported on Linux and OpenWrt";

/// Local routing preferences persisted in the agent config directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoutingPolicy {
    /// Local opt-in for acting as a subnet gateway (Linux/OpenWrt only; default off).
    pub gateway: bool,
    /// Local opt-in for accepting external subnet routes from gateways (default on on desktop, off on OpenWrt).
    pub accept_routes: bool,
    /// Local opt-in for managing host firewall/NAT rules in gateway mode (default on on desktop Linux, off on OpenWrt).
    pub manage_firewall: bool,
    /// Linux `SO_MARK` / WireGuard `fwmark` for outer tunnel, relay, and enrollment packets (`0` = off).
    pub fwmark: u32,
}

impl RoutingPolicy {
    /// Returns platform-appropriate defaults for `(is_linux, is_openwrt)`.
    #[must_use]
    pub const fn defaults_for(is_linux: bool, is_openwrt: bool) -> Self {
        Self { gateway: false, accept_routes: !is_openwrt, manage_firewall: is_linux && !is_openwrt, fwmark: 0 }
    }

    /// Returns platform defaults for the current OS given `is_openwrt`.
    #[must_use]
    pub const fn defaults(is_openwrt: bool) -> Self {
        Self::defaults_for(cfg!(target_os = "linux"), is_openwrt)
    }
}

impl Default for RoutingPolicy {
    fn default() -> Self {
        Self::defaults(state::is_openwrt())
    }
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
    if mark == 0 { "0\n".to_string() } else { format!("0x{mark:x}\n") }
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

fn read_flag_at(dir: &File, name: &CStr, require_root: bool) -> Option<bool> {
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let file = state::open_at(dir, name, flags, 0).ok()?;
    if require_root {
        check_root_file(&file).ok()?;
    } else if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(9).read_to_string(&mut text).ok()?;
    parse_flag(&text)
}

#[cfg(any(target_os = "linux", test))]
fn read_fwmark_at(dir: &File, require_root: bool) -> Option<u32> {
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let file = state::open_at(dir, FWMARK_NAME, flags, 0).ok()?;
    if require_root {
        check_root_file(&file).ok()?;
    } else if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(33).read_to_string(&mut text).ok()?;
    if text.len() > 32 {
        return None;
    }
    parse_fwmark(&text).ok()
}

fn read_policy_at(dir: &File, require_root: bool, is_openwrt: bool) -> RoutingPolicy {
    let defaults = RoutingPolicy::defaults(is_openwrt);
    let accept_routes = read_flag_at(dir, ACCEPT_ROUTES_NAME, require_root).unwrap_or(defaults.accept_routes);
    #[cfg(target_os = "linux")]
    let gateway = read_flag_at(dir, GATEWAY_NAME, require_root).unwrap_or(defaults.gateway);
    #[cfg(not(target_os = "linux"))]
    let gateway = false;
    #[cfg(target_os = "linux")]
    let manage_firewall = read_flag_at(dir, MANAGE_FIREWALL_NAME, require_root).unwrap_or(defaults.manage_firewall);
    #[cfg(not(target_os = "linux"))]
    let manage_firewall = false;
    #[cfg(target_os = "linux")]
    let fwmark = read_fwmark_at(dir, require_root).unwrap_or(defaults.fwmark);
    #[cfg(not(target_os = "linux"))]
    let fwmark = 0;
    RoutingPolicy { gateway, accept_routes, manage_firewall, fwmark }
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
pub fn validate_overrides(gateway: Option<bool>, manage_firewall: Option<bool>, fwmark: Option<u32>) -> Result<()> {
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
    }
    #[cfg(target_os = "linux")]
    let _ = (gateway, manage_firewall, fwmark);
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
    validate_overrides(gateway, manage_firewall, fwmark)?;
    let dir = open_policy_dir(paths, true)?;
    let _guard = lock(&policy_lock_path(&dir)?)?;
    if let Some(enabled) = gateway {
        state::write_at(&dir, GATEWAY_NAME, encode_flag(enabled), 0o644)?;
    }
    if let Some(enabled) = accept_routes {
        state::write_at(&dir, ACCEPT_ROUTES_NAME, encode_flag(enabled), 0o644)?;
    }
    #[cfg(target_os = "linux")]
    if let Some(enabled) = manage_firewall {
        state::write_at(&dir, MANAGE_FIREWALL_NAME, encode_flag(enabled), 0o644)?;
    }
    #[cfg(target_os = "linux")]
    if let Some(mark) = fwmark {
        state::write_at(&dir, FWMARK_NAME, encode_fwmark(mark).as_bytes(), 0o644)?;
    }
    Ok(read_policy_at(&dir, true, state::is_openwrt()))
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

    /// Computes sorted, deduplicated WireGuard `AllowedIPs` for a peer gateway (`<gw_ip>/32` + active subnets).
    pub fn allowed_ips_for(&self, gw_ip: Ipv4Addr) -> Vec<AllowedIp> {
        let mut ips = vec![AllowedIp { addr: IpAddr::V4(gw_ip), cidr: 32 }];
        if let Some(subnets) = self.peer_subnets.get(&gw_ip) {
            ips.extend(subnets.iter().map(|c| AllowedIp { addr: IpAddr::V4(c.addr()), cidr: c.prefix() }));
        }
        ips.sort();
        ips.dedup();
        ips
    }
}

/// Computes effective gateway and external subnet routes after applying local policy and conflict checks.
pub fn effective_routes(
    cfg: &AgentConfig,
    policy: RoutingPolicy,
    local_subnets: &[Ipv4Cidr],
    server_ip: Option<Ipv4Addr>,
) -> Result<EffectiveRoutes> {
    let gateway_routes =
        if cfg!(target_os = "linux") && policy.gateway { cfg.gateway_routes.clone() } else { Vec::new() };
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

    Ok(EffectiveRoutes { gateway_routes, external_routes, peer_subnets })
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
        print_policy(policy);
        return Ok(());
    }
    let policy = RoutingPolicy::load(paths);
    print_policy(policy);
    crate::status::print_live_routes(&paths.status(), policy);
    Ok(())
}

fn print_policy(policy: RoutingPolicy) {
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
    use crate::update_files::open_dir;
    use std::fs;
    use warren_proto::{PeerConfig, PeerRoute, RelayConfig, codec};

    #[test]
    fn parse_and_encode_fwmark_values() {
        assert_eq!(parse_fwmark("0").unwrap(), 0);
        assert_eq!(parse_fwmark("off").unwrap(), 0);
        assert_eq!(parse_fwmark("OFF").unwrap(), 0);
        assert_eq!(parse_fwmark("none").unwrap(), 0);
        assert_eq!(parse_fwmark("None").unwrap(), 0);
        assert_eq!(parse_fwmark("42").unwrap(), 42);
        assert_eq!(parse_fwmark("2097152").unwrap(), 0x0020_0000);
        assert_eq!(parse_fwmark("0x200000").unwrap(), 0x0020_0000);
        assert_eq!(parse_fwmark("0X200000").unwrap(), 0x0020_0000);
        assert_eq!(parse_fwmark("0x0").unwrap(), 0);
        assert_eq!(parse_fwmark("0xffffffff").unwrap(), u32::MAX);
        assert_eq!(parse_fwmark(" 0x10 \n").unwrap(), 16);

        assert_eq!(encode_fwmark(0), "0\n");
        assert_eq!(encode_fwmark(0x0020_0000), "0x200000\n");

        for invalid in ["", " ", "0x", "0X", "-1", "+1", "0x+1", "0x100000000", "4294967296", "xyz", "on"] {
            assert!(parse_fwmark(invalid).is_err(), "expected error for {invalid:?}");
        }
    }

    #[test]
    fn defaults_distinguish_desktop_and_openwrt() {
        assert_eq!(
            RoutingPolicy::defaults_for(true, false),
            RoutingPolicy { gateway: false, accept_routes: true, manage_firewall: true, fwmark: 0 }
        );
        assert_eq!(
            RoutingPolicy::defaults_for(true, true),
            RoutingPolicy { gateway: false, accept_routes: false, manage_firewall: false, fwmark: 0 }
        );
        assert_eq!(
            RoutingPolicy::defaults_for(false, false),
            RoutingPolicy { gateway: false, accept_routes: true, manage_firewall: false, fwmark: 0 }
        );
    }

    #[test]
    fn parse_and_read_policy_flags_and_defaults() {
        let suffix = codec::hex_encode(&state::random_bytes::<6>().unwrap());
        let dir_path = std::env::temp_dir().join(format!("warren-routing-test-{suffix}"));
        fs::create_dir(&dir_path).unwrap();
        let dir = open_dir(&dir_path).unwrap();

        assert_eq!(read_policy_at(&dir, false, false), RoutingPolicy::defaults(false));
        assert_eq!(read_policy_at(&dir, false, true), RoutingPolicy::defaults(true));
        assert!(read_policy_at(&dir, false, false).accept_routes);
        assert!(!read_policy_at(&dir, false, true).accept_routes);
        assert_eq!(read_policy_at(&dir, false, false).manage_firewall, cfg!(target_os = "linux"));
        assert!(!read_policy_at(&dir, false, true).manage_firewall);

        state::write_at(&dir, GATEWAY_NAME, encode_flag(true), 0o644).unwrap();
        state::write_at(&dir, ACCEPT_ROUTES_NAME, encode_flag(false), 0o644).unwrap();
        state::write_at(&dir, MANAGE_FIREWALL_NAME, encode_flag(true), 0o644).unwrap();
        state::write_at(&dir, FWMARK_NAME, encode_fwmark(0x0020_0000).as_bytes(), 0o644).unwrap();
        assert_eq!(read_fwmark_at(&dir, false), Some(0x0020_0000));
        let loaded = read_policy_at(&dir, false, true);
        assert_eq!(loaded.gateway, cfg!(target_os = "linux"));
        assert!(!loaded.accept_routes);
        assert_eq!(loaded.manage_firewall, cfg!(target_os = "linux"));
        assert_eq!(loaded.fwmark, if cfg!(target_os = "linux") { 0x0020_0000 } else { 0 });

        // Malformed values fall back to safe defaults.
        state::write_at(&dir, GATEWAY_NAME, b"yes\n", 0o644).unwrap();
        state::write_at(&dir, ACCEPT_ROUTES_NAME, b"invalid\n", 0o644).unwrap();
        state::write_at(&dir, MANAGE_FIREWALL_NAME, b"invalid\n", 0o644).unwrap();
        state::write_at(&dir, FWMARK_NAME, b"not-a-mark\n", 0o644).unwrap();
        assert_eq!(read_policy_at(&dir, false, false), RoutingPolicy::defaults(false));
        assert_eq!(read_policy_at(&dir, false, true), RoutingPolicy::defaults(true));

        // Symlinks are rejected (O_NOFOLLOW) and fall back to defaults.
        let outside = dir_path.join("outside");
        fs::write(&outside, b"off\n").unwrap();
        fs::remove_file(dir_path.join("accept-routes")).unwrap();
        std::os::unix::fs::symlink(&outside, dir_path.join("accept-routes")).unwrap();
        assert!(read_policy_at(&dir, false, false).accept_routes);

        fs::remove_dir_all(dir_path).unwrap();
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_rejects_linux_only_routing_flags() {
        let paths = Paths { config_dir: "/tmp/warren-nonexistent".into(), run_dir: "/tmp/warren-nonexistent".into() };
        let err = store(&paths, Some(true), None, None, None).unwrap_err();
        assert!(err.to_string().contains(GATEWAY_UNSUPPORTED), "unexpected error: {err}");
        let err = store(&paths, None, None, Some(false), None).unwrap_err();
        assert!(err.to_string().contains(MANAGE_FIREWALL_UNSUPPORTED), "unexpected error: {err}");
        let err = store(&paths, None, None, Some(true), None).unwrap_err();
        assert!(err.to_string().contains(MANAGE_FIREWALL_UNSUPPORTED), "unexpected error: {err}");
        let err = store(&paths, None, None, None, Some(0x20_0000)).unwrap_err();
        assert!(err.to_string().contains(FWMARK_UNSUPPORTED), "unexpected error: {err}");
    }

    #[test]
    fn reload_target_pid_requires_current_boot_flag_and_valid_pid() {
        let boot = state::boot_id().unwrap();
        let other_pid: libc::pid_t = if std::process::id() == 4242 { 4243 } else { 4242 };
        let mut kv = Kv::new();
        kv.push("boot_id", &boot);
        kv.push("reload_sighup", "1");
        kv.push("pid", other_pid.to_string());
        assert_eq!(reload_target_pid(&kv), Some(other_pid));

        let mut no_flag = Kv::new();
        no_flag.push("boot_id", &boot);
        no_flag.push("pid", other_pid.to_string());
        assert_eq!(reload_target_pid(&no_flag), None);

        let mut bad_pid = Kv::new();
        bad_pid.push("boot_id", &boot);
        bad_pid.push("reload_sighup", "1");
        bad_pid.push("pid", "1");
        assert_eq!(reload_target_pid(&bad_pid), None);

        let mut own_pid = Kv::new();
        own_pid.push("boot_id", &boot);
        own_pid.push("reload_sighup", "1");
        own_pid.push("pid", std::process::id().to_string());
        assert_eq!(reload_target_pid(&own_pid), None);

        let mut stale = Kv::new();
        stale.push("boot_id", "00000000-0000-0000-0000-000000000000");
        stale.push("reload_sighup", "1");
        stale.push("pid", other_pid.to_string());
        assert_eq!(reload_target_pid(&stale), None);
    }

    #[test]
    fn notify_daemon_refuses_to_signal_own_pid() {
        let own_pid = libc::pid_t::try_from(std::process::id()).unwrap();
        assert!(!target_matches_daemon(own_pid));
        assert!(!target_matches_daemon(1));

        let suffix = codec::hex_encode(&state::random_bytes::<6>().unwrap());
        let dir_path = std::env::temp_dir().join(format!("warren-notify-test-{suffix}"));
        fs::create_dir(&dir_path).unwrap();
        let boot = state::boot_id().unwrap();
        let mut kv = Kv::new();
        kv.push("boot_id", &boot);
        kv.push("reload_sighup", "1");
        kv.push("pid", own_pid.to_string());
        fs::write(dir_path.join("status"), kv.encode()).unwrap();

        let paths = Paths { config_dir: dir_path.clone(), run_dir: dir_path.clone() };
        notify_daemon(&paths);

        fs::remove_dir_all(dir_path).unwrap();
    }

    #[test]
    fn effective_routes_filters_opt_out_local_conflicts_and_server_ip() {
        let gw1 = Ipv4Addr::new(10, 77, 0, 10);
        let gw2 = Ipv4Addr::new(10, 77, 0, 11);
        let cfg = AgentConfig {
            gateway_routes: vec![SubnetRoute { cidr: "192.168.50.0/24".parse().unwrap(), label: "Home".into() }],
            relay: Some(RelayConfig {
                port: 51821,
                secret: [1; 32],
                peers: vec![
                    PeerConfig {
                        public_key: codec::encode_key(&[2; 32]),
                        endpoint: String::new(),
                        allowed_ips: vec!["10.77.0.10/32".into(), "192.168.10.0/24".into(), "192.168.1.0/24".into()],
                        keepalive: 0,
                    },
                    PeerConfig {
                        public_key: codec::encode_key(&[3; 32]),
                        endpoint: String::new(),
                        allowed_ips: vec!["10.77.0.11/32".into(), "198.51.100.0/24".into(), "172.16.0.0/20".into()],
                        keepalive: 0,
                    },
                ],
                routes: vec![
                    PeerRoute { gateway: gw1, cidr: "192.168.10.0/24".parse().unwrap(), label: "Office".into() },
                    PeerRoute { gateway: gw1, cidr: "192.168.1.0/24".parse().unwrap(), label: "Local LAN".into() },
                    PeerRoute { gateway: gw2, cidr: "198.51.100.0/24".parse().unwrap(), label: "Server net".into() },
                ],
            }),
            ..Default::default()
        };

        let local_subnets = vec!["192.168.1.0/24".parse().unwrap()];
        let server_ip = Some(Ipv4Addr::new(198, 51, 100, 42));

        // Accepting routes: active routes installed, local LAN and server IP subnets skipped.
        let eff = effective_routes(
            &cfg,
            RoutingPolicy { gateway: true, accept_routes: true, manage_firewall: true, fwmark: 0 },
            &local_subnets,
            server_ip,
        )
        .unwrap();
        assert_eq!(eff.gateway_routes.len(), usize::from(cfg!(target_os = "linux")));
        assert_eq!(eff.peer_subnets[&gw1], vec!["192.168.10.0/24".parse().unwrap()]);
        assert_eq!(eff.peer_subnets[&gw2], vec!["172.16.0.0/20".parse().unwrap()]);
        assert_eq!(
            eff.external_routes,
            vec![
                ExternalRoute {
                    gateway: gw1,
                    cidr: "192.168.10.0/24".parse().unwrap(),
                    label: "Office".into(),
                    state: ExternalRouteState::Active,
                },
                ExternalRoute {
                    gateway: gw1,
                    cidr: "192.168.1.0/24".parse().unwrap(),
                    label: "Local LAN".into(),
                    state: ExternalRouteState::LocalConflict,
                },
                ExternalRoute {
                    gateway: gw2,
                    cidr: "198.51.100.0/24".parse().unwrap(),
                    label: "Server net".into(),
                    state: ExternalRouteState::LocalConflict,
                },
                ExternalRoute {
                    gateway: gw2,
                    cidr: "172.16.0.0/20".parse().unwrap(),
                    label: String::new(),
                    state: ExternalRouteState::Active,
                },
            ]
        );

        // Opted out: no external subnets active, all marked OptedOut.
        let opted_out = effective_routes(
            &cfg,
            RoutingPolicy { gateway: false, accept_routes: false, manage_firewall: false, fwmark: 0 },
            &local_subnets,
            server_ip,
        )
        .unwrap();
        assert_eq!(opted_out.gateway_routes, Vec::new());
        assert!(opted_out.peer_subnets.is_empty());
        assert!(opted_out.external_routes.iter().all(|r| r.state == ExternalRouteState::OptedOut));
        assert_eq!(opted_out.allowed_ips_for(gw1), vec![AllowedIp { addr: IpAddr::V4(gw1), cidr: 32 }]);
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

        let updated = store(&paths, Some(true), Some(false), Some(false), Some(0x0020_0000)).unwrap();
        assert_eq!(
            updated,
            RoutingPolicy { gateway: true, accept_routes: false, manage_firewall: false, fwmark: 0x0020_0000 }
        );
        assert_eq!(RoutingPolicy::load(&paths), updated);
        for name in ["gateway", "accept-routes", "manage-firewall", "fwmark"] {
            let meta = fs::metadata(paths.config_dir.join(name)).unwrap();
            assert_eq!(meta.mode() & 0o777, 0o644);
        }

        crate::selfupdate::Forget::open(&paths).unwrap().unwrap().revoke().unwrap();
        for name in ["gateway", "accept-routes", "manage-firewall", "fwmark"] {
            assert!(!paths.config_dir.join(name).exists());
        }
        assert_eq!(RoutingPolicy::load(&paths), defaults);
    }
}
