//! OS-specific split-DNS integration and residual cleanup.

use crate::dns::server::ExitDnsMode;
use crate::error::{Error, Result};
use crate::state::write_file_atomic;
use std::collections::BTreeSet;
#[cfg(any(target_os = "linux", test))]
use std::ffi::OsStr;
#[cfg(any(target_os = "linux", test))]
use std::fmt::Write as _;
use std::fs;
#[cfg(any(target_os = "linux", test))]
use std::fs::OpenOptions;
use std::io;
#[cfg(any(target_os = "linux", test))]
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddrV4};
#[cfg(any(target_os = "linux", test))]
use std::os::unix::ffi::OsStrExt;
#[cfg(any(target_os = "linux", test))]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(any(target_os = "macos", test))]
use std::os::unix::fs::PermissionsExt;
#[cfg(any(target_os = "linux", test))]
use std::path::Component;
use std::path::{Path, PathBuf};
use warren_proto::DnsConfig;
#[cfg(any(target_os = "linux", test))]
use warren_proto::DnsHost;
use warren_proto::dns::normalize_dns_domain;

/// First line written to every Warren-managed resolver configuration file.
pub const MARKER: &str = "# Managed by warren — do not edit";

/// RFC 5737 TEST-NET-1 address routed into Warren's fail-closed exit table/tunnel so DNS never leaks.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
const FAIL_CLOSED_DNS_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

#[cfg(any(target_os = "linux", test))]
const HOSTS_BEGIN: &str = "# BEGIN WARREN MANAGED HOSTS";
#[cfg(any(target_os = "linux", test))]
const HOSTS_END: &str = "# END WARREN MANAGED HOSTS";
#[cfg(target_os = "macos")]
const MACOS_RESOLVER_DIR: &str = "/etc/resolver";
#[cfg(any(target_os = "macos", test))]
const MACOS_DNS_BACKUP_NAME: &str = "macos-dns-backup";
#[cfg(target_os = "linux")]
const LINUX_HOSTS_PATH: &str = "/etc/hosts";
#[cfg(target_os = "linux")]
const LINUX_RESOLV_PATH: &str = "/etc/resolv.conf";
#[cfg(any(target_os = "linux", test))]
const LINUX_RESOLV_BACKUP_NAME: &str = "resolv.conf.bak";
#[cfg(any(target_os = "linux", test))]
const RESOLV_BACKUP_SYMLINK_MAGIC: &[u8] = b"WARREN-RESOLV-BACKUP-V1\nsymlink\n";
#[cfg(any(target_os = "linux", test))]
const RESOLV_BACKUP_FILE_MAGIC: &[u8] = b"WARREN-RESOLV-BACKUP-V1\nfile\n";
#[cfg(any(target_os = "linux", test))]
const RESOLV_BACKUP_MISSING_MAGIC: &[u8] = b"WARREN-RESOLV-BACKUP-V1\nmissing\n";

/// Detected OS DNS backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendKind {
    /// macOS per-domain resolver files under `/etc/resolver/<zone>`.
    #[cfg(target_os = "macos")]
    MacosResolver,
    /// OpenWrt `dnsmasq` drop-in files (`server=/<zone>/...` + `rebind-domain-ok`).
    #[cfg(target_os = "linux")]
    OpenWrtDnsmasq(Vec<PathBuf>),
    /// Linux `systemd-resolved` per-link routing domains (`resolvectl`).
    #[cfg(target_os = "linux")]
    SystemdResolved,
    /// Minimal Linux/container fallback: local UDP stub + `/etc/hosts` fenced block.
    #[cfg(not(target_os = "macos"))]
    HostsFallback,
    /// Local UDP stub only; never touches OS DNS resolvers, dnsmasq, or `/etc/hosts`.
    StubOnly,
}

/// Outcome of applying OS DNS hooks for the current active configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    /// Human-readable backend identifier for `warren status` and `warren dns`.
    pub backend: &'static str,
    /// Zones skipped because an existing unmanaged OS configuration file conflicted.
    pub conflicted_zones: BTreeSet<String>,
}

/// Detects the best available OS split-DNS backend for the current platform.
#[must_use]
pub fn detect_backend() -> BackendKind {
    #[cfg(target_os = "macos")]
    {
        BackendKind::MacosResolver
    }
    #[cfg(target_os = "linux")]
    {
        let conf_paths = openwrt_dnsmasq_paths(Path::new("/"), false);
        if !conf_paths.is_empty() {
            BackendKind::OpenWrtDnsmasq(conf_paths)
        } else if resolvectl_available() {
            BackendKind::SystemdResolved
        } else {
            BackendKind::HostsFallback
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        BackendKind::HostsFallback
    }
}

/// Returns ordered local UDP bind addresses preferred for `backend`.
#[must_use]
pub fn preferred_listen_addrs(backend: &BackendKind, full_tunnel: bool) -> Vec<SocketAddrV4> {
    let ephemeral = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    match backend {
        #[cfg(target_os = "linux")]
        BackendKind::SystemdResolved | BackendKind::HostsFallback => {
            vec![SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 100), 53), ephemeral]
        }
        #[cfg(target_os = "macos")]
        BackendKind::MacosResolver if full_tunnel => {
            vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53), ephemeral]
        }
        BackendKind::StubOnly => vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5355), ephemeral],
        _ => {
            let _ = full_tunnel;
            vec![ephemeral]
        }
    }
}

fn is_safe_zone(zone: &str) -> bool {
    !zone.contains('/') && !zone.contains("..") && normalize_dns_domain(zone).as_deref() == Some(zone)
}

fn collect_zones(cfg: &DnsConfig) -> Vec<String> {
    cfg.domain
        .iter()
        .chain(cfg.rules.iter().map(|r| &r.domain))
        .filter(|z| is_safe_zone(z))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn has_warren_marker(content: &str) -> bool {
    content.lines().next() == Some(MARKER)
}

#[cfg(any(target_os = "linux", test))]
fn write_hosts_file(path: &Path, data: &[u8]) -> io::Result<()> {
    match write_file_atomic(path, data, 0o644, false) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::EBUSY | libc::EXDEV)) => {
            // Bind-mounted /etc/hosts (Docker / ip netns) cannot be atomically replaced via rename.
            let mut file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .create(true)
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            file.write_all(data)?;
            file.sync_all()
        }
        res => res,
    }
}

/// Manages active OS DNS hooks and tracks applied state to avoid redundant reloads.
#[derive(Debug)]
pub struct OsDns {
    backend: BackendKind,
    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    backup_dir: PathBuf,
    #[cfg(target_os = "linux")]
    last_resolved: Option<(String, SocketAddrV4, Vec<String>, bool)>,
    #[cfg(target_os = "macos")]
    last_macos_exit_dns: Option<Vec<String>>,
}

impl OsDns {
    /// Creates a new OS DNS controller for `backend` storing persistent backup state under `backup_dir`.
    #[must_use]
    pub fn new(backend: BackendKind, backup_dir: PathBuf) -> Self {
        #[cfg(not(any(target_os = "linux", target_os = "macos", test)))]
        let _ = backup_dir;
        Self {
            backend,
            #[cfg(any(target_os = "linux", target_os = "macos", test))]
            backup_dir,
            #[cfg(target_os = "linux")]
            last_resolved: None,
            #[cfg(target_os = "macos")]
            last_macos_exit_dns: None,
        }
    }

    #[cfg(any(target_os = "macos", test))]
    fn macos_backup_path(&self) -> PathBuf {
        self.backup_dir.join(MACOS_DNS_BACKUP_NAME)
    }

    #[cfg(any(target_os = "linux", test))]
    fn linux_backup_path(&self) -> PathBuf {
        self.backup_dir.join(LINUX_RESOLV_BACKUP_NAME)
    }

    /// Reconciles OS split-DNS and optional full-tunnel exit DNS configuration with `cfg` pointing at `listen`.
    pub fn apply(
        &mut self,
        iface: &str,
        listen: SocketAddrV4,
        cfg: &DnsConfig,
        exit_mode: &ExitDnsMode,
    ) -> Result<ApplyReport> {
        let zones = collect_zones(cfg);
        let full_tunnel = *exit_mode != ExitDnsMode::Off;
        match &self.backend {
            #[cfg(target_os = "macos")]
            BackendKind::MacosResolver => {
                let _ = iface;
                let conflicted_zones = reconcile_macos_resolver_dir(Path::new(MACOS_RESOLVER_DIR), listen, &zones)?;
                if full_tunnel {
                    let desired_servers = macos_exit_dns_servers(listen, exit_mode);
                    if self.last_macos_exit_dns.as_ref() != Some(&desired_servers) {
                        apply_macos_exit_dns(&self.macos_backup_path(), &desired_servers)?;
                        self.last_macos_exit_dns = Some(desired_servers);
                    }
                } else if self.last_macos_exit_dns.is_some() || self.macos_backup_path().exists() {
                    restore_macos_exit_dns(&self.macos_backup_path())?;
                    self.last_macos_exit_dns = None;
                }
                Ok(ApplyReport { backend: "macos-resolver", conflicted_zones })
            }
            #[cfg(target_os = "linux")]
            BackendKind::OpenWrtDnsmasq(conf_paths) => {
                let _ = iface;
                if reconcile_openwrt_files(conf_paths, listen, &zones, full_tunnel)? {
                    reload_openwrt_dnsmasq();
                }
                Ok(ApplyReport { backend: "openwrt-dnsmasq", conflicted_zones: BTreeSet::new() })
            }
            #[cfg(target_os = "linux")]
            BackendKind::SystemdResolved => {
                let desired = (iface.to_string(), listen, zones, full_tunnel);
                if self.last_resolved.as_ref() != Some(&desired) {
                    if let Err(err) = apply_systemd_resolved(iface, listen, &desired.2, full_tunnel) {
                        self.last_resolved = None;
                        return Err(err);
                    }
                    self.last_resolved = Some(desired);
                }
                Ok(ApplyReport { backend: "systemd-resolved", conflicted_zones: BTreeSet::new() })
            }
            #[cfg(not(target_os = "macos"))]
            BackendKind::HostsFallback => {
                let _ = (iface, listen, full_tunnel);
                #[cfg(target_os = "linux")]
                let backend = {
                    let hosts_ok = reconcile_hosts_file(Path::new(LINUX_HOSTS_PATH), cfg.domain.as_deref(), &cfg.hosts)
                        .inspect_err(|e| {
                            crate::log!(Warn, "cannot update /etc/hosts for internal DNS names", error = e);
                        })
                        .is_ok();
                    if full_tunnel {
                        let nameservers = linux_resolv_conf_nameservers(listen, exit_mode);
                        if listen.port() != 53 {
                            crate::log!(
                                Warn,
                                "local DNS stub is not on port 53; writing exit DNS directly to /etc/resolv.conf",
                                listen = listen
                            );
                        }
                        match apply_resolv_conf(Path::new(LINUX_RESOLV_PATH), &self.linux_backup_path(), &nameservers) {
                            Ok(()) => "resolv-conf",
                            Err(e) => {
                                crate::log!(Warn, "cannot update /etc/resolv.conf for exit DNS", error = e);
                                if hosts_ok && cfg.domain.is_some() && !cfg.hosts.is_empty() {
                                    "hosts-only"
                                } else {
                                    "stub-only"
                                }
                            }
                        }
                    } else {
                        restore_resolv_conf(Path::new(LINUX_RESOLV_PATH), &self.linux_backup_path());
                        if hosts_ok && cfg.domain.is_some() && !cfg.hosts.is_empty() {
                            "hosts-only"
                        } else {
                            "stub-only"
                        }
                    }
                };
                #[cfg(not(target_os = "linux"))]
                let backend = {
                    let _ = cfg;
                    "stub-only"
                };
                Ok(ApplyReport { backend, conflicted_zones: BTreeSet::new() })
            }
            BackendKind::StubOnly => {
                let _ = (iface, listen, zones, full_tunnel);
                Ok(ApplyReport { backend: "stub-only", conflicted_zones: BTreeSet::new() })
            }
        }
    }

    /// Removes all OS split-DNS and exit-DNS hooks installed by this controller.
    pub fn teardown(&mut self, iface: Option<&str>) {
        match &self.backend {
            #[cfg(target_os = "macos")]
            BackendKind::MacosResolver => {
                prune_macos_resolver_dir(Path::new(MACOS_RESOLVER_DIR), &BTreeSet::new());
                self.last_macos_exit_dns = None;
                if let Err(e) = restore_macos_exit_dns(&self.macos_backup_path()) {
                    crate::log!(Warn, "cannot restore macOS DNS servers", error = e);
                }
            }
            #[cfg(target_os = "linux")]
            BackendKind::OpenWrtDnsmasq(conf_paths) => {
                if remove_openwrt_files(conf_paths) {
                    reload_openwrt_dnsmasq();
                }
            }
            #[cfg(target_os = "linux")]
            BackendKind::SystemdResolved => {
                if let Some(target) =
                    self.last_resolved.take().map(|(i, _, _, _)| i).or_else(|| iface.map(str::to_string))
                {
                    revert_systemd_resolved(&target);
                }
            }
            #[cfg(not(target_os = "macos"))]
            BackendKind::HostsFallback => {
                #[cfg(target_os = "linux")]
                {
                    cleanup_hosts_file(Path::new(LINUX_HOSTS_PATH));
                    restore_resolv_conf(Path::new(LINUX_RESOLV_PATH), &self.linux_backup_path());
                }
            }
            BackendKind::StubOnly => {}
        }
        let _ = iface;
    }
}

/// Removes any leftover Warren-managed OS DNS state after a crash or on `warren down`.
pub fn cleanup_residual(iface: Option<&str>, backup_dir: &Path) {
    #[cfg(target_os = "macos")]
    {
        prune_macos_resolver_dir(Path::new(MACOS_RESOLVER_DIR), &BTreeSet::new());
        if let Err(e) = restore_macos_exit_dns(&backup_dir.join(MACOS_DNS_BACKUP_NAME)) {
            crate::log!(Warn, "cannot restore macOS DNS servers", error = e);
        }
    }
    #[cfg(target_os = "linux")]
    {
        if remove_openwrt_files(&openwrt_dnsmasq_paths(Path::new("/"), true)) {
            reload_openwrt_dnsmasq();
        }
        if let Some(iface) = iface
            && resolvectl_available()
        {
            revert_systemd_resolved(iface);
        }
        cleanup_hosts_file(Path::new(LINUX_HOSTS_PATH));
        restore_resolv_conf(Path::new(LINUX_RESOLV_PATH), &backup_dir.join(LINUX_RESOLV_BACKUP_NAME));
    }
    let _ = (iface, backup_dir);
}

enum ManagedFile {
    Missing,
    Unmanaged,
    Managed(String),
}

fn inspect_managed_file(path: &Path) -> io::Result<ManagedFile> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Ok(ManagedFile::Unmanaged),
        Ok(_) => {
            let content = fs::read_to_string(path).unwrap_or_default();
            Ok(if has_warren_marker(&content) { ManagedFile::Managed(content) } else { ManagedFile::Unmanaged })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ManagedFile::Missing),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// macOS `/etc/resolver` backend
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "macos", test))]
fn prune_macos_resolver_dir(dir: &Path, keep: &BTreeSet<&str>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        if entry.file_name().to_str().is_some_and(|n| n.starts_with('.') || keep.contains(n)) {
            continue;
        }
        if matches!(inspect_managed_file(&entry.path()), Ok(ManagedFile::Managed(_))) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn reconcile_macos_resolver_dir(dir: &Path, listen: SocketAddrV4, zones: &[String]) -> Result<BTreeSet<String>> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(Error::io(format!("creating {}", dir.display())))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
            .map_err(Error::io(format!("setting permissions on {}", dir.display())))?;
    }
    let desired = format!("{MARKER}\nnameserver {}\nport {}\n", listen.ip(), listen.port());
    let (mut active, mut conflicts) = (BTreeSet::new(), BTreeSet::new());

    for zone in zones.iter().filter(|z| is_safe_zone(z)) {
        active.insert(zone.as_str());
        let path = dir.join(zone);
        match inspect_managed_file(&path).map_err(Error::io(format!("inspecting {}", path.display())))? {
            ManagedFile::Unmanaged => {
                conflicts.insert(zone.clone());
                continue;
            }
            ManagedFile::Managed(existing) if existing == desired => continue,
            ManagedFile::Missing | ManagedFile::Managed(_) => {}
        }
        write_file_atomic(&path, desired.as_bytes(), 0o644, false)
            .map_err(Error::io(format!("writing {}", path.display())))?;
    }
    prune_macos_resolver_dir(dir, &active);
    Ok(conflicts)
}

#[cfg(any(target_os = "macos", test))]
fn macos_exit_dns_servers(listen: SocketAddrV4, exit_mode: &ExitDnsMode) -> Vec<String> {
    if listen.port() == 53 {
        return vec![listen.ip().to_string()];
    }
    match exit_mode {
        ExitDnsMode::Active(ips) if !ips.is_empty() => ips.iter().map(ToString::to_string).collect(),
        ExitDnsMode::FailClosed | ExitDnsMode::Active(_) | ExitDnsMode::Off => vec![FAIL_CLOSED_DNS_IP.to_string()],
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_service_for_device(service_order: &str, device: &str) -> Option<String> {
    let mut current_service: Option<String> = None;
    for line in service_order.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix('(')
            && let Some((num, name)) = rest.split_once(") ")
            && num.bytes().all(|b| b.is_ascii_digit())
        {
            current_service = Some(name.trim().to_string());
        } else if trimmed.starts_with("(Hardware Port:")
            && let Some(dev) = trimmed.split("Device:").nth(1)
        {
            let dev_name = dev.trim().trim_end_matches(')').trim();
            if dev_name == device {
                return current_service;
            }
        }
    }
    None
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_getdnsservers(output: &str) -> Vec<String> {
    let trimmed = output.trim();
    if trimmed.is_empty() || trimmed.starts_with("There aren't any DNS Servers") {
        return Vec::new();
    }
    trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && l.parse::<std::net::IpAddr>().is_ok())
        .map(str::to_string)
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn encode_macos_dns_backup(service: &str, servers: &[String]) -> String {
    let list = if servers.is_empty() { "empty".to_string() } else { servers.join(",") };
    format!("{service}\t{list}\n")
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_dns_backup(text: &str) -> Option<(String, Vec<String>)> {
    let line = text.lines().next()?;
    let (service, rest) = line.split_once('\t')?;
    let service = service.trim();
    if service.is_empty() {
        return None;
    }
    let rest = rest.trim();
    let servers = if rest.is_empty() || rest.eq_ignore_ascii_case("empty") {
        Vec::new()
    } else {
        rest.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
    };
    Some((service.to_string(), servers))
}

#[cfg(target_os = "macos")]
fn active_macos_network_service() -> Option<String> {
    let route = std::process::Command::new("/sbin/route").args(["-n", "get", "default"]).output().ok()?;
    if !route.status.success() {
        return None;
    }
    let device = String::from_utf8_lossy(&route.stdout).lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim() == "interface").then(|| v.trim().to_string())
    })?;
    let order = std::process::Command::new("/usr/sbin/networksetup").arg("-listnetworkserviceorder").output().ok()?;
    if !order.status.success() {
        return None;
    }
    parse_macos_service_for_device(&String::from_utf8_lossy(&order.stdout), &device)
}

#[cfg(target_os = "macos")]
fn run_networksetup(args: &[&str]) -> Result<String> {
    let out = std::process::Command::new("/usr/sbin/networksetup")
        .args(args)
        .output()
        .map_err(Error::io("running networksetup"))?;
    if !out.status.success() {
        return Err(Error::io("configuring macOS DNS via networksetup")(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim(),
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "macos")]
fn apply_macos_exit_dns(backup_path: &Path, servers: &[String]) -> Result<()> {
    let service = if let Ok(text) = fs::read_to_string(backup_path)
        && let Some((svc, _)) = parse_macos_dns_backup(&text)
    {
        svc
    } else {
        let Some(svc) = active_macos_network_service() else {
            return Err(Error::io("detecting active macOS network service")(io::Error::new(
                io::ErrorKind::NotFound,
                "no active default network service found",
            )));
        };
        let current_out = run_networksetup(&["-getdnsservers", &svc])?;
        let current = parse_macos_getdnsservers(&current_out);
        let encoded = encode_macos_dns_backup(&svc, &current);
        write_file_atomic(backup_path, encoded.as_bytes(), 0o644, false)
            .map_err(Error::io(format!("writing {}", backup_path.display())))?;
        svc
    };

    let mut args: Vec<&str> = vec!["-setdnsservers", &service];
    if servers.is_empty() {
        args.push("empty");
    } else {
        args.extend(servers.iter().map(String::as_str));
    }
    run_networksetup(&args).map(drop)
}

#[cfg(any(target_os = "macos", test))]
fn restore_macos_exit_dns_with(backup_path: &Path, mut run_cmd: impl FnMut(&[&str]) -> Result<()>) -> Result<()> {
    let text = match fs::read_to_string(backup_path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::io(format!("reading {}", backup_path.display()))(e)),
    };
    if let Some((service, servers)) = parse_macos_dns_backup(&text) {
        let mut args: Vec<&str> = vec!["-setdnsservers", &service];
        if servers.is_empty() {
            args.push("empty");
        } else {
            args.extend(servers.iter().map(String::as_str));
        }
        run_cmd(&args)?;
    }
    match fs::remove_file(backup_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::io(format!("removing {}", backup_path.display()))(e)),
    }
}

#[cfg(target_os = "macos")]
fn restore_macos_exit_dns(backup_path: &Path) -> Result<()> {
    restore_macos_exit_dns_with(backup_path, |args| run_networksetup(args).map(drop))
}

// ---------------------------------------------------------------------------
// Linux OpenWrt `dnsmasq` backend
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
const MAX_OPENWRT_CONFIG_BYTES: u64 = 256 * 1024;

#[cfg(any(target_os = "linux", test))]
fn insert_unique_dir(dirs: &mut BTreeSet<PathBuf>, seen: &mut BTreeSet<PathBuf>, dir: PathBuf) {
    if fs::canonicalize(&dir).map_or(true, |c| seen.insert(c)) {
        dirs.insert(dir);
    }
}

#[cfg(any(target_os = "linux", test))]
fn resolve_openwrt_abs_dir(root: &Path, raw: &str) -> Option<PathBuf> {
    let rel = raw.strip_prefix('/')?;
    let rel = rel.strip_suffix('/').unwrap_or(rel);
    if rel.is_empty() || rel.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return None;
    }
    let rel_path = Path::new(rel);
    if !rel_path.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    let dir = root.join(rel_path);
    dir.is_dir().then_some(dir)
}

#[cfg(any(target_os = "linux", test))]
fn openwrt_dnsmasq_paths(root: &Path, all_tiers: bool) -> Vec<PathBuf> {
    if !root.join("etc/openwrt_release").is_file() || (!all_tiers && !root.join("etc/init.d/dnsmasq").is_file()) {
        return Vec::new();
    }
    let (mut dirs, mut seen) = (BTreeSet::new(), BTreeSet::new());

    // Tier 1: active per-instance configs under /var/etc and /tmp/etc.
    for rel_etc in ["var/etc", "tmp/etc"] {
        let Ok(entries) = fs::read_dir(root.join(rel_etc)) else { continue };
        for entry in entries.flatten() {
            if entry.file_name().to_str().is_none_or(|n| n.strip_prefix("dnsmasq.conf.").is_none_or(str::is_empty)) {
                continue;
            }
            let path = entry.path();
            if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let Ok(file) = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path)
            else {
                continue;
            };
            if !file.metadata().is_ok_and(|m| m.is_file()) {
                continue;
            }
            let mut content = String::new();
            if file.take(MAX_OPENWRT_CONFIG_BYTES).read_to_string(&mut content).is_err() {
                continue;
            }
            for line in content.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                let Some((k, v)) = line.split_once('=') else { continue };
                if k.trim() != "conf-dir" {
                    continue;
                }
                let raw_dir = v.trim().split_once(',').map_or(v.trim(), |(d, _)| d.trim());
                if let Some(dir) = resolve_openwrt_abs_dir(root, raw_dir) {
                    insert_unique_dir(&mut dirs, &mut seen, dir);
                }
            }
        }
    }

    // Tier 2: per-instance drop-in directories under /tmp/dnsmasq.<instance>.d.
    if (all_tiers || dirs.is_empty())
        && let Ok(entries) = fs::read_dir(root.join("tmp"))
    {
        for entry in entries.flatten() {
            let ok = entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix("dnsmasq.").and_then(|s| s.strip_suffix(".d")))
                .is_some_and(|s| !s.is_empty());
            let path = entry.path();
            if ok && fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                insert_unique_dir(&mut dirs, &mut seen, path);
            }
        }
    }

    // Tier 3: legacy shared drop-in directories.
    if all_tiers || dirs.is_empty() {
        for legacy in ["tmp/dnsmasq.d", "etc/dnsmasq.d"] {
            let dir = root.join(legacy);
            if dir.is_dir() {
                insert_unique_dir(&mut dirs, &mut seen, dir);
                if !all_tiers {
                    break;
                }
            }
        }
    }

    dirs.into_iter().map(|d| d.join("warren.conf")).collect()
}

#[cfg(any(target_os = "linux", test))]
fn validate_openwrt_target(conf_path: &Path) -> Result<Option<String>> {
    match inspect_managed_file(conf_path).map_err(Error::io(format!("inspecting {}", conf_path.display())))? {
        ManagedFile::Missing => Ok(None),
        ManagedFile::Managed(existing) => Ok(Some(existing)),
        ManagedFile::Unmanaged => Err(Error::InvalidConfig("existing dnsmasq config is not managed by warren")),
    }
}

#[cfg(any(target_os = "linux", test))]
fn reconcile_openwrt_files(
    conf_paths: &[PathBuf],
    listen: SocketAddrV4,
    zones: &[String],
    full_tunnel: bool,
) -> Result<bool> {
    if zones.is_empty() && !full_tunnel {
        let mut changed = false;
        for path in conf_paths {
            if validate_openwrt_target(path).is_ok_and(|e| e.is_some()) {
                fs::remove_file(path).map_err(Error::io(format!("removing {}", path.display())))?;
                changed = true;
            }
        }
        return Ok(changed);
    }
    let mut desired = format!("{MARKER}\n");
    for zone in zones.iter().filter(|z| is_safe_zone(z)) {
        let _ = writeln!(desired, "server=/{zone}/{}#{}\nrebind-domain-ok=/{zone}/", listen.ip(), listen.port());
    }
    if full_tunnel {
        let _ = writeln!(desired, "no-resolv\nserver={}#{}", listen.ip(), listen.port());
    }
    // Pre-validate every target so an unmanaged conflict on one instance never leaves others partially updated.
    let existing: Vec<Option<String>> = conf_paths.iter().map(|p| validate_openwrt_target(p)).collect::<Result<_>>()?;
    let mut changed = false;
    for (path, cur) in conf_paths.iter().zip(existing) {
        if cur.as_deref() != Some(desired.as_str()) {
            write_file_atomic(path, desired.as_bytes(), 0o644, false)
                .map_err(Error::io(format!("writing {}", path.display())))?;
            changed = true;
        }
    }
    Ok(changed)
}

#[cfg(any(target_os = "linux", test))]
fn remove_openwrt_files(conf_paths: &[PathBuf]) -> bool {
    let mut removed = false;
    for path in conf_paths {
        if validate_openwrt_target(path).is_ok_and(|e| e.is_some()) && fs::remove_file(path).is_ok() {
            removed = true;
        }
    }
    removed
}

#[cfg(target_os = "linux")]
fn reload_openwrt_dnsmasq() {
    let init = Path::new("/etc/init.d/dnsmasq");
    if !init.is_file() {
        return;
    }
    // dnsmasq does not re-read conf-dir drop-ins on SIGHUP (procd `reload`), so restart is required.
    match std::process::Command::new(init).arg("restart").output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => crate::log!(
            Warn,
            "dnsmasq restart failed",
            status = out.status,
            stderr = String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(e) => crate::log!(Warn, "cannot execute /etc/init.d/dnsmasq restart", error = e),
    }
}

// ---------------------------------------------------------------------------
// Linux `systemd-resolved` backend
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn find_resolvectl() -> Option<PathBuf> {
    ["/usr/bin/resolvectl", "/bin/resolvectl"].into_iter().map(PathBuf::from).find(|p| p.is_file())
}

#[cfg(target_os = "linux")]
fn resolvectl_available() -> bool {
    find_resolvectl().is_some_and(|bin| {
        std::process::Command::new(bin)
            .arg("status")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

#[cfg(target_os = "linux")]
fn run_resolvectl(args: &[String]) -> Result<()> {
    let bin = find_resolvectl()
        .ok_or_else(|| Error::io("finding resolvectl")(io::Error::new(io::ErrorKind::NotFound, "not found")))?;
    let out = std::process::Command::new(bin).args(args).output().map_err(Error::io("running resolvectl"))?;
    if !out.status.success() {
        return Err(Error::io("configuring systemd-resolved")(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim(),
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_systemd_resolved(iface: &str, listen: SocketAddrV4, zones: &[String], full_tunnel: bool) -> Result<()> {
    crate::gateway::validate_iface(iface)?;
    if zones.is_empty() && !full_tunnel {
        revert_systemd_resolved(iface);
        return Ok(());
    }
    let dns_arg = if listen.port() == 53 { listen.ip().to_string() } else { listen.to_string() };
    run_resolvectl(&["dns".into(), iface.into(), dns_arg])?;
    let mut domain_args = vec!["domain".into(), iface.into()];
    if full_tunnel {
        domain_args.push("~.".into());
    }
    domain_args.extend(zones.iter().filter(|z| is_safe_zone(z)).map(|z| format!("~{z}")));
    let default_route = if full_tunnel { "yes" } else { "no" };
    if let Err(err) = run_resolvectl(&domain_args)
        .and_then(|()| run_resolvectl(&["default-route".into(), iface.into(), default_route.into()]))
    {
        revert_systemd_resolved(iface);
        return Err(err);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn revert_systemd_resolved(iface: &str) {
    if crate::gateway::validate_iface(iface).is_err() {
        return;
    }
    if let Some(bin) = find_resolvectl() {
        let _ = std::process::Command::new(bin)
            .args(["revert", iface])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

// ---------------------------------------------------------------------------
// Fallback `/etc/hosts` fenced block
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
fn render_hosts_content(existing: &str, domain: Option<&str>, hosts: &[DnsHost]) -> Result<String> {
    let mut out = String::with_capacity(existing.len() + 128);
    let mut inside = false;
    for line in existing.lines() {
        if line == HOSTS_BEGIN {
            if inside {
                return Err(Error::InvalidConfig("malformed Warren managed hosts block in /etc/hosts"));
            }
            inside = true;
            continue;
        }
        if inside {
            inside = line != HOSTS_END;
            continue;
        }
        let _ = writeln!(out, "{line}");
    }
    if inside {
        return Err(Error::InvalidConfig("unclosed Warren managed hosts block in /etc/hosts"));
    }
    if let Some(domain) = domain
        && is_safe_zone(domain)
        && !hosts.is_empty()
    {
        let mut sorted = hosts.to_vec();
        sorted.sort();
        sorted.dedup();
        let _ = writeln!(out, "{HOSTS_BEGIN}");
        for host in &sorted {
            let _ = writeln!(out, "{} {}.{domain}", host.address, host.name);
        }
        let _ = writeln!(out, "{HOSTS_END}");
    }
    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn reconcile_hosts_file(hosts_path: &Path, domain: Option<&str>, hosts: &[DnsHost]) -> Result<bool> {
    let existing = match fs::read_to_string(hosts_path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(Error::io(format!("reading {}", hosts_path.display()))(e)),
    };
    let desired = render_hosts_content(&existing, domain, hosts)?;
    if existing == desired {
        return Ok(false);
    }
    write_hosts_file(hosts_path, desired.as_bytes()).map_err(Error::io(format!("writing {}", hosts_path.display())))?;
    Ok(true)
}

#[cfg(any(target_os = "linux", test))]
fn cleanup_hosts_file(hosts_path: &Path) {
    let Ok(existing) = fs::read_to_string(hosts_path) else { return };
    if existing.contains(HOSTS_BEGIN)
        && let Err(e) = reconcile_hosts_file(hosts_path, None, &[])
    {
        crate::log!(Warn, "cannot clean managed entries from /etc/hosts", error = e);
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_resolv_conf_nameservers(listen: SocketAddrV4, exit_mode: &ExitDnsMode) -> Vec<Ipv4Addr> {
    if listen.port() == 53 {
        return vec![*listen.ip()];
    }
    match exit_mode {
        ExitDnsMode::Active(ips) if !ips.is_empty() => ips.clone(),
        ExitDnsMode::FailClosed | ExitDnsMode::Active(_) | ExitDnsMode::Off => vec![FAIL_CLOSED_DNS_IP],
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
enum ResolvBackup {
    Symlink(PathBuf),
    File(Vec<u8>),
    Missing,
}

#[cfg(any(target_os = "linux", test))]
impl ResolvBackup {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Symlink(target) => {
                let mut buf = Vec::with_capacity(RESOLV_BACKUP_SYMLINK_MAGIC.len() + target.as_os_str().len());
                buf.extend_from_slice(RESOLV_BACKUP_SYMLINK_MAGIC);
                buf.extend_from_slice(target.as_os_str().as_bytes());
                buf
            }
            Self::File(bytes) => {
                let mut buf = Vec::with_capacity(RESOLV_BACKUP_FILE_MAGIC.len() + bytes.len());
                buf.extend_from_slice(RESOLV_BACKUP_FILE_MAGIC);
                buf.extend_from_slice(bytes);
                buf
            }
            Self::Missing => RESOLV_BACKUP_MISSING_MAGIC.to_vec(),
        }
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if let Some(rest) = raw.strip_prefix(RESOLV_BACKUP_SYMLINK_MAGIC) {
            (!rest.is_empty()).then(|| Self::Symlink(PathBuf::from(OsStr::from_bytes(rest))))
        } else if let Some(rest) = raw.strip_prefix(RESOLV_BACKUP_FILE_MAGIC) {
            Some(Self::File(rest.to_vec()))
        } else if raw == RESOLV_BACKUP_MISSING_MAGIC {
            Some(Self::Missing)
        } else {
            // Backward compatibility with legacy raw file backups.
            Some(Self::File(raw.to_vec()))
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn replace_symlink_atomic(path: &Path, target: &Path) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let rand = crate::state::random_bytes::<8>().map_err(|e| io::Error::other(e.to_string()))?;
    let tmp = parent.join(format!(".warren-sym-{}", warren_proto::codec::hex_encode(&rand)));
    std::os::unix::fs::symlink(target, &tmp)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn apply_resolv_conf(resolv_path: &Path, backup_path: &Path, nameservers: &[Ipv4Addr]) -> Result<()> {
    let mut desired = format!("{MARKER}\n");
    for ip in nameservers {
        let _ = writeln!(desired, "nameserver {ip}");
    }
    let backup = match fs::symlink_metadata(resolv_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target =
                fs::read_link(resolv_path).map_err(Error::io(format!("reading symlink {}", resolv_path.display())))?;
            Some(ResolvBackup::Symlink(target))
        }
        Ok(meta) if meta.is_file() => {
            let existing = fs::read(resolv_path).map_err(Error::io(format!("reading {}", resolv_path.display())))?;
            if existing == desired.as_bytes() {
                return Ok(());
            }
            if std::str::from_utf8(&existing).is_ok_and(has_warren_marker) {
                None
            } else {
                Some(ResolvBackup::File(existing))
            }
        }
        Ok(_) => return Err(Error::InvalidConfig("/etc/resolv.conf is not a regular file or symlink")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(ResolvBackup::Missing),
        Err(e) => return Err(Error::io(format!("inspecting {}", resolv_path.display()))(e)),
    };
    if !backup_path.exists()
        && let Some(entry) = backup
    {
        write_file_atomic(backup_path, &entry.encode(), 0o644, true)
            .map_err(Error::io(format!("backing up {}", resolv_path.display())))?;
    }
    write_hosts_file(resolv_path, desired.as_bytes()).map_err(Error::io(format!("writing {}", resolv_path.display())))
}

#[cfg(any(target_os = "linux", test))]
fn restore_resolv_conf(resolv_path: &Path, backup_path: &Path) {
    let raw = match fs::read(backup_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            crate::log!(Warn, "cannot read /etc/resolv.conf backup", error = e);
            return;
        }
    };
    let Some(backup) = ResolvBackup::decode(&raw) else {
        crate::log!(Warn, "ignoring corrupt /etc/resolv.conf backup", path = backup_path.display());
        return;
    };
    let should_restore = match fs::symlink_metadata(resolv_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Ok(meta) if meta.is_file() => match fs::read_to_string(resolv_path) {
            Ok(text) => has_warren_marker(&text),
            Err(e) => {
                crate::log!(Warn, "cannot read /etc/resolv.conf before restore", error = e);
                return;
            }
        },
        Ok(_) => false,
        Err(e) => {
            crate::log!(Warn, "cannot inspect /etc/resolv.conf before restore", error = e);
            return;
        }
    };
    if should_restore {
        let res = match backup {
            ResolvBackup::File(original) => write_hosts_file(resolv_path, &original),
            ResolvBackup::Symlink(target) => replace_symlink_atomic(resolv_path, &target),
            ResolvBackup::Missing => match fs::remove_file(resolv_path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            },
        };
        if let Err(e) = res {
            crate::log!(Warn, "cannot restore /etc/resolv.conf from backup", error = e);
            return;
        }
    }
    let _ = fs::remove_file(backup_path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;

    struct OpenWrtRoot(TempDir);

    impl OpenWrtRoot {
        fn new(name: &str, openwrt: bool, init: bool) -> Self {
            let r = Self(TempDir::new(name));
            if openwrt {
                r.write("etc/openwrt_release", "DISTRIB_ID='OpenWrt'\n");
            }
            if init {
                r.write("etc/init.d/dnsmasq", "#!/bin/sh\n");
            }
            r
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }

        fn mkdir(&self, rel: &str) -> PathBuf {
            let p = self.path(rel);
            fs::create_dir_all(&p).unwrap();
            p
        }

        fn write(&self, rel: &str, content: &str) -> PathBuf {
            let p = self.path(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, content).unwrap();
            p
        }

        fn detect(&self) -> Vec<PathBuf> {
            openwrt_dnsmasq_paths(self.0.path(), false)
        }

        fn cleanup(&self) -> bool {
            remove_openwrt_files(&openwrt_dnsmasq_paths(self.0.path(), true))
        }
    }

    #[test]
    fn macos_resolver_reconciles_protects_unmanaged_files_and_cleans_up() {
        let dir = TempDir::new("dns-macos");
        let unmanaged = dir.join("custom.local");
        fs::write(&unmanaged, "nameserver 9.9.9.9\n").unwrap();

        let listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353);
        let zones = vec!["corp1.local".into(), "custom.local".into(), "warren.internal".into()];
        assert_eq!(
            reconcile_macos_resolver_dir(dir.path(), listen, &zones).unwrap(),
            BTreeSet::from(["custom.local".into()])
        );
        assert_eq!(fs::read_to_string(&unmanaged).unwrap(), "nameserver 9.9.9.9\n");

        let expected = format!("{MARKER}\nnameserver 127.0.0.1\nport 5353\n");
        assert_eq!(fs::read_to_string(dir.join("warren.internal")).unwrap(), expected);
        assert_eq!(fs::read_to_string(dir.join("corp1.local")).unwrap(), expected);

        assert!(reconcile_macos_resolver_dir(dir.path(), listen, &["warren.internal".into()]).unwrap().is_empty());
        assert!(!dir.join("corp1.local").exists() && dir.join("warren.internal").exists() && unmanaged.exists());

        prune_macos_resolver_dir(dir.path(), &BTreeSet::new());
        assert!(!dir.join("warren.internal").exists());
        assert_eq!(fs::read_to_string(&unmanaged).unwrap(), "nameserver 9.9.9.9\n");
    }

    #[test]
    fn hosts_fenced_block_reconciles_cleans_up_and_protects_unclosed_blocks() {
        let dir = TempDir::new("dns-hosts");
        let hosts_file = dir.join("hosts");
        let original = "127.0.0.1 localhost\n::1 localhost\n10.0.0.5 custom.host\n";
        fs::write(&hosts_file, original).unwrap();

        let v1 = vec![
            DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 2) },
            DnsHost { name: "gw".into(), address: Ipv4Addr::new(10, 77, 0, 3) },
        ];
        assert!(reconcile_hosts_file(&hosts_file, Some("warren.internal"), &v1).unwrap());
        assert!(!reconcile_hosts_file(&hosts_file, Some("warren.internal"), &v1).unwrap());
        assert_eq!(
            fs::read_to_string(&hosts_file).unwrap(),
            format!(
                "{original}{HOSTS_BEGIN}\n10.77.0.3 gw.warren.internal\n10.77.0.2 nas.warren.internal\n{HOSTS_END}\n"
            )
        );

        let with_footer = format!("{}192.168.1.1 router.lan\n", fs::read_to_string(&hosts_file).unwrap());
        fs::write(&hosts_file, &with_footer).unwrap();
        let v2 = vec![DnsHost { name: "laptop".into(), address: Ipv4Addr::new(10, 77, 0, 9) }];
        assert!(reconcile_hosts_file(&hosts_file, Some("warren.internal"), &v2).unwrap());
        assert_eq!(
            fs::read_to_string(&hosts_file).unwrap(),
            format!("{original}192.168.1.1 router.lan\n{HOSTS_BEGIN}\n10.77.0.9 laptop.warren.internal\n{HOSTS_END}\n")
        );
        cleanup_hosts_file(&hosts_file);
        assert_eq!(fs::read_to_string(&hosts_file).unwrap(), format!("{original}192.168.1.1 router.lan\n"));

        // Unclosed begin marker refuses to clobber subsequent user lines.
        let corrupted = format!(
            "127.0.0.1 localhost\n{HOSTS_BEGIN}\n10.77.0.2 stale.warren.internal\n192.168.1.50 user.important\n"
        );
        fs::write(&hosts_file, &corrupted).unwrap();
        assert!(reconcile_hosts_file(&hosts_file, Some("warren.internal"), &v1).is_err());
        cleanup_hosts_file(&hosts_file);
        assert_eq!(fs::read_to_string(&hosts_file).unwrap(), corrupted);
    }

    #[test]
    fn openwrt_detection_tiers_conf_dir_parsing_and_var_symlink() {
        let r = OpenWrtRoot::new("owrt-tiers", false, true);
        r.mkdir("etc/dnsmasq.d");
        assert_eq!(r.detect(), Vec::<PathBuf>::new());

        r.write("etc/openwrt_release", "DISTRIB_ID='OpenWrt'\n");
        assert_eq!(r.detect(), [r.path("etc/dnsmasq.d/warren.conf")]);

        fs::remove_file(r.path("etc/init.d/dnsmasq")).unwrap();
        assert_eq!(r.detect(), Vec::<PathBuf>::new());
        r.write("etc/init.d/dnsmasq", "#!/bin/sh\n");

        r.mkdir("tmp/dnsmasq.d");
        assert_eq!(r.detect(), [r.path("tmp/dnsmasq.d/warren.conf")]);

        r.mkdir("tmp/dnsmasq.cfg01411c.d");
        r.mkdir("tmp/dnsmasq..d");
        assert_eq!(r.detect(), [r.path("tmp/dnsmasq.cfg01411c.d/warren.conf")]);

        r.mkdir("tmp/custom-instance.d");
        r.write("var/etc/dnsmasq.conf.cfg01411c", "# comment\nconf-dir=/tmp/custom-instance.d,*.conf\n");
        assert_eq!(r.detect(), [r.path("tmp/custom-instance.d/warren.conf")]);

        // Unsafe directives and duplicate entries.
        let p = OpenWrtRoot::new("owrt-parse", true, true);
        for d in [
            "tmp/dnsmasq.cfg01411c.d",
            "tmp/dnsmasq.second.d",
            "tmp/ignored-comment.d",
            "tmp/ignored-relative.d",
            "etc/ignored-parent.d",
            "tmp/ignored-dot.d",
            "tmp/ignored-empty-seg.d",
            "tmp/ignored-empty-suffix.d",
        ] {
            p.mkdir(d);
        }
        p.write(
            "var/etc/dnsmasq.conf.cfg01411c",
            "\n# conf-dir=/tmp/ignored-comment.d\n  conf-dir = /tmp/dnsmasq.cfg01411c.d , *.conf\n\
             conf-dir=/tmp/does-not-exist.d\nconf-dir=tmp/ignored-relative.d\nconf-dir=/tmp/../etc/ignored-parent.d\n\
             conf-dir=/tmp/./ignored-dot.d\nconf-dir=/tmp//ignored-empty-seg.d\nconf-dir=/\n",
        );
        p.write("tmp/etc/dnsmasq.conf.", "conf-dir=/tmp/ignored-empty-suffix.d\n");
        p.write("tmp/etc/dnsmasq.conf.second", "conf-dir=/tmp/dnsmasq.second.d/\nconf-dir=/tmp/dnsmasq.cfg01411c.d\n");
        assert_eq!(
            p.detect(),
            [p.path("tmp/dnsmasq.cfg01411c.d/warren.conf"), p.path("tmp/dnsmasq.second.d/warren.conf")]
        );

        // Symlinked /var -> /tmp deduplicates canonical directories.
        let s = OpenWrtRoot::new("owrt-symvar", true, true);
        let inst = s.mkdir("tmp/dnsmasq.cfg01411c.d");
        std::os::unix::fs::symlink(s.path("tmp"), s.path("var")).unwrap();
        s.write("tmp/etc/dnsmasq.conf.cfg01411c", "conf-dir=/tmp/dnsmasq.cfg01411c.d\n");
        s.write("tmp/etc/dnsmasq.conf.other", "conf-dir=/var/dnsmasq.cfg01411c.d\n");
        let detected = s.detect();
        assert_eq!(detected.len(), 1);
        assert_eq!(fs::canonicalize(detected[0].parent().unwrap()).unwrap(), fs::canonicalize(&inst).unwrap());
    }

    #[test]
    fn openwrt_reconcile_prevalidates_multi_instance_and_cleans_up_residuals() {
        let dir = TempDir::new("owrt-multi");
        let (dir_a, dir_b) = (dir.join("a"), dir.join("b"));
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let (conf_a, conf_b) = (dir_a.join("warren.conf"), dir_b.join("warren.conf"));
        let paths = vec![conf_a.clone(), conf_b.clone()];
        let listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54321);
        let zones = vec!["corp1.local".into(), "warren.internal".into()];

        // Unmanaged conflict in B prevents modifying A.
        fs::write(&conf_b, "server=/manual.local/1.1.1.1\n").unwrap();
        assert!(reconcile_openwrt_files(&paths, listen, &zones, false).is_err());
        assert!(!conf_a.exists() && fs::read_to_string(&conf_b).unwrap() == "server=/manual.local/1.1.1.1\n");

        fs::remove_file(&conf_b).unwrap();
        assert!(reconcile_openwrt_files(&paths, listen, &zones, false).unwrap());
        assert!(!reconcile_openwrt_files(&paths, listen, &zones, false).unwrap());
        assert_eq!(
            fs::read_to_string(&conf_a).unwrap(),
            format!(
                "{MARKER}\nserver=/corp1.local/127.0.0.1#54321\nrebind-domain-ok=/corp1.local/\nserver=/warren.internal/127.0.0.1#54321\nrebind-domain-ok=/warren.internal/\n"
            )
        );
        assert_eq!(fs::metadata(&conf_a).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(fs::metadata(&conf_b).unwrap().permissions().mode() & 0o777, 0o644);

        // Full-tunnel exit DNS adds catch-all server and no-resolv even with empty zones.
        assert!(reconcile_openwrt_files(&paths, listen, &[], true).unwrap());
        assert_eq!(fs::read_to_string(&conf_a).unwrap(), format!("{MARKER}\nno-resolv\nserver=127.0.0.1#54321\n"));

        assert!(reconcile_openwrt_files(&paths, listen, &[], false).unwrap());
        assert!(!conf_a.exists() && !conf_b.exists() && !reconcile_openwrt_files(&paths, listen, &[], false).unwrap());

        assert!(reconcile_openwrt_files(&paths, listen, &zones, false).unwrap());
        assert!(remove_openwrt_files(&paths) && !remove_openwrt_files(&paths));

        // Residual cleanup covers union, ignores non-OpenWrt hosts, and ignores leaf symlinks.
        let managed = format!("{MARKER}\nserver=/warren.internal/127.0.0.1#5353\n");
        let r = OpenWrtRoot::new("owrt-res", true, false);
        r.write("var/etc/dnsmasq.conf.custom", "conf-dir=/tmp/custom-conf.d\n");
        let victim = r.write("victim.conf", &managed);
        r.write("tmp/custom-conf.d/warren.conf", &managed);
        r.write("tmp/dnsmasq.cfg01411c.d/warren.conf", &managed);
        r.write("tmp/dnsmasq.d/warren.conf", "server=/user.local/9.9.9.9\n");
        r.mkdir("etc/dnsmasq.d");
        std::os::unix::fs::symlink(&victim, r.path("etc/dnsmasq.d/warren.conf")).unwrap();
        assert!(r.cleanup() && !r.cleanup());
        assert!(
            !r.path("tmp/custom-conf.d/warren.conf").exists()
                && !r.path("tmp/dnsmasq.cfg01411c.d/warren.conf").exists()
        );
        assert_eq!(fs::read_to_string(r.path("tmp/dnsmasq.d/warren.conf")).unwrap(), "server=/user.local/9.9.9.9\n");
        assert!(
            fs::symlink_metadata(r.path("etc/dnsmasq.d/warren.conf")).unwrap().file_type().is_symlink()
                && victim.exists()
        );

        let non_owrt = OpenWrtRoot::new("owrt-non", false, false);
        non_owrt.write("tmp/etc/dnsmasq.conf.fake", "conf-dir=/tmp/dnsmasq.fake.d\n");
        non_owrt.write("tmp/dnsmasq.fake.d/warren.conf", &managed);
        non_owrt.write("tmp/dnsmasq.d/warren.conf", &managed);
        assert!(!non_owrt.cleanup());
        assert!(
            non_owrt.path("tmp/dnsmasq.fake.d/warren.conf").exists()
                && non_owrt.path("tmp/dnsmasq.d/warren.conf").exists()
        );

        let leaf = OpenWrtRoot::new("owrt-leaf", true, true);
        let valid_dir = leaf.mkdir("tmp/dnsmasq.valid.d");
        let sym_conf_dir = leaf.mkdir("tmp/symlink-target-conf.d");
        let sym_inst_dir = leaf.mkdir("real-instance-target");
        std::os::unix::fs::symlink(leaf.path("tmp"), leaf.path("var")).unwrap();
        let target_cfg = leaf.write("real-cfg-target.conf", "conf-dir=/tmp/symlink-target-conf.d\n");
        leaf.mkdir("tmp/etc");
        std::os::unix::fs::symlink(&target_cfg, leaf.path("tmp/etc/dnsmasq.conf.link")).unwrap();
        std::os::unix::fs::symlink(&sym_inst_dir, leaf.path("tmp/dnsmasq.link.d")).unwrap();
        for d in [&sym_conf_dir, &sym_inst_dir, &valid_dir] {
            fs::write(d.join("warren.conf"), &managed).unwrap();
        }
        assert_eq!(leaf.detect(), [valid_dir.join("warren.conf")]);
        leaf.write("tmp/etc/dnsmasq.conf.valid", "conf-dir=/var/dnsmasq.valid.d\n");
        assert_eq!(
            fs::canonicalize(leaf.detect()[0].parent().unwrap()).unwrap(),
            fs::canonicalize(&valid_dir).unwrap()
        );
        assert!(leaf.cleanup());
        assert!(
            !valid_dir.join("warren.conf").exists()
                && sym_conf_dir.join("warren.conf").exists()
                && sym_inst_dir.join("warren.conf").exists()
        );
    }

    #[test]
    fn resolv_conf_backup_restore_symlinks_and_non53() {
        let dir = TempDir::new("dns-resolv-bak");
        let resolv = dir.join("resolv.conf");
        let backup = dir.join("etc/warren/resolv.conf.bak");
        let original = "nameserver 192.168.1.1\nsearch lan\n";
        fs::write(&resolv, original).unwrap();

        // Persistent backup path lives under config_dir (not run_dir).
        let os_dns = OsDns::new(BackendKind::StubOnly, dir.join("etc/warren"));
        assert_eq!(os_dns.linux_backup_path(), backup);
        assert_eq!(os_dns.macos_backup_path(), dir.join("etc/warren/macos-dns-backup"));

        apply_resolv_conf(&resolv, &backup, &[Ipv4Addr::new(127, 0, 0, 100)]).unwrap();
        assert_eq!(fs::read_to_string(&resolv).unwrap(), format!("{MARKER}\nnameserver 127.0.0.100\n"));
        assert_eq!(ResolvBackup::decode(&fs::read(&backup).unwrap()), Some(ResolvBackup::File(original.into())));

        // Re-applying with different nameservers (e.g. FailClosed -> Active) does not overwrite the original backup.
        apply_resolv_conf(&resolv, &backup, &[Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]).unwrap();
        assert_eq!(fs::read_to_string(&resolv).unwrap(), format!("{MARKER}\nnameserver 1.1.1.1\nnameserver 9.9.9.9\n"));
        assert_eq!(ResolvBackup::decode(&fs::read(&backup).unwrap()), Some(ResolvBackup::File(original.into())));

        restore_resolv_conf(&resolv, &backup);
        assert_eq!(fs::read_to_string(&resolv).unwrap(), original);
        assert!(!backup.exists());

        // Non-53 stub port on Linux HostsFallback MUST NOT leak LAN DNS:
        // Active writes exit upstreams directly; FailClosed writes RFC 5737 192.0.2.1.
        assert_eq!(
            linux_resolv_conf_nameservers(
                SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 100), 53),
                &ExitDnsMode::Active(vec![Ipv4Addr::new(1, 1, 1, 1)]),
            ),
            vec![Ipv4Addr::new(127, 0, 0, 100)]
        );
        assert_eq!(
            linux_resolv_conf_nameservers(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353),
                &ExitDnsMode::Active(vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]),
            ),
            vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]
        );
        assert_eq!(
            linux_resolv_conf_nameservers(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353), &ExitDnsMode::FailClosed),
            vec![Ipv4Addr::new(192, 0, 2, 1)]
        );

        // Symlinked /etc/resolv.conf (NetworkManager/resolvconf/dhcpcd) is preserved atomically
        // without mutating the symlink target!
        let nm_target = dir.join("run-nm-resolv.conf");
        fs::write(&nm_target, "nameserver 10.0.0.1\n").unwrap();
        fs::remove_file(&resolv).unwrap();
        std::os::unix::fs::symlink(&nm_target, &resolv).unwrap();

        apply_resolv_conf(&resolv, &backup, &[Ipv4Addr::new(127, 0, 0, 100)]).unwrap();
        assert!(!fs::symlink_metadata(&resolv).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(&resolv).unwrap(), format!("{MARKER}\nnameserver 127.0.0.100\n"));
        assert_eq!(fs::read_to_string(&nm_target).unwrap(), "nameserver 10.0.0.1\n");
        assert_eq!(ResolvBackup::decode(&fs::read(&backup).unwrap()), Some(ResolvBackup::Symlink(nm_target.clone())));

        restore_resolv_conf(&resolv, &backup);
        assert!(fs::symlink_metadata(&resolv).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_link(&resolv).unwrap(), nm_target);
        assert_eq!(fs::read_to_string(&resolv).unwrap(), "nameserver 10.0.0.1\n");
        assert!(!backup.exists());

        // Missing /etc/resolv.conf is recorded as Missing and cleanly removed on restore.
        fs::remove_file(&resolv).unwrap();
        apply_resolv_conf(&resolv, &backup, &[Ipv4Addr::new(192, 0, 2, 1)]).unwrap();
        assert_eq!(ResolvBackup::decode(&fs::read(&backup).unwrap()), Some(ResolvBackup::Missing));
        restore_resolv_conf(&resolv, &backup);
        assert!(!resolv.exists() && !backup.exists());

        // Directory at resolv_path fails explicitly without clobbering or creating backup.
        let bad_resolv = dir.join("resolv-dir");
        fs::create_dir(&bad_resolv).unwrap();
        assert!(apply_resolv_conf(&bad_resolv, &backup, &[Ipv4Addr::new(127, 0, 0, 100)]).is_err());
        assert!(!backup.exists());

        // If user manually overwrote resolv.conf with unmanaged content, restore does not clobber it.
        fs::write(&resolv, original).unwrap();
        apply_resolv_conf(&resolv, &backup, &[Ipv4Addr::new(127, 0, 0, 100)]).unwrap();
        fs::write(&resolv, "nameserver 8.8.8.8\n").unwrap();
        restore_resolv_conf(&resolv, &backup);
        assert_eq!(fs::read_to_string(&resolv).unwrap(), "nameserver 8.8.8.8\n");
        assert!(!backup.exists());
    }

    #[test]
    fn macos_dns_exit_servers_and_backup_preservation() {
        let dir = TempDir::new("dns-macos-bak");
        let order = "\
An asterisk (*) denotes that a network service is disabled.\n\
(1) Wi-Fi\n\
(Hardware Port: Wi-Fi, Device: en0)\n\
\n\
(2) USB 10/100/1000 LAN\n\
(Hardware Port: USB 10/100/1000 LAN, Device: en7)\n";
        assert_eq!(parse_macos_service_for_device(order, "en0").as_deref(), Some("Wi-Fi"));
        assert_eq!(parse_macos_service_for_device(order, "en7").as_deref(), Some("USB 10/100/1000 LAN"));
        assert_eq!(parse_macos_service_for_device(order, "en9"), None);

        assert_eq!(parse_macos_getdnsservers("There aren't any DNS Servers set on Wi-Fi.\n"), Vec::<String>::new());
        assert_eq!(parse_macos_getdnsservers("192.168.1.1\n8.8.8.8\n"), vec!["192.168.1.1", "8.8.8.8"]);

        let enc_empty = encode_macos_dns_backup("Wi-Fi", &[]);
        assert_eq!(parse_macos_dns_backup(&enc_empty), Some(("Wi-Fi".into(), Vec::new())));
        let enc_ips = encode_macos_dns_backup("Wi-Fi", &["192.168.1.1".into(), "8.8.8.8".into()]);
        assert_eq!(
            parse_macos_dns_backup(&enc_ips),
            Some(("Wi-Fi".into(), vec!["192.168.1.1".into(), "8.8.8.8".into()]))
        );

        assert_eq!(
            macos_exit_dns_servers(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53), &ExitDnsMode::FailClosed),
            vec!["127.0.0.1"]
        );
        assert_eq!(
            macos_exit_dns_servers(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353), &ExitDnsMode::FailClosed),
            vec!["192.0.2.1"]
        );
        assert_eq!(
            macos_exit_dns_servers(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353),
                &ExitDnsMode::Active(vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]),
            ),
            vec!["1.1.1.1", "9.9.9.9"]
        );

        // Failed restore_macos_exit_dns returns Err and preserves the backup file for retry!
        let macos_bak = dir.join("macos-dns-backup");
        fs::write(&macos_bak, &enc_ips).unwrap();
        let err = restore_macos_exit_dns_with(&macos_bak, |_| {
            Err(Error::io("networksetup")(io::Error::other("simulated failure")))
        });
        assert!(err.is_err());
        assert_eq!(fs::read_to_string(&macos_bak).unwrap(), enc_ips);

        let mut called_args = Vec::new();
        restore_macos_exit_dns_with(&macos_bak, |args| {
            called_args = args.iter().map(|s| (*s).to_string()).collect();
            Ok(())
        })
        .unwrap();
        assert_eq!(called_args, ["-setdnsservers", "Wi-Fi", "192.168.1.1", "8.8.8.8"]);
        assert!(!macos_bak.exists());
    }
}
