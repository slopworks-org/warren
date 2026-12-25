//! OS-specific split-DNS integration and residual cleanup.

use crate::error::{Error, Result};
use std::collections::BTreeSet;
#[cfg(any(target_os = "linux", test))]
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
#[cfg(any(target_os = "linux", test))]
use std::io::Read as _;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(any(target_os = "linux", test))]
use std::path::Component;
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", test))]
use warren_proto::DnsHost;
use warren_proto::dns::normalize_dns_domain;
use warren_proto::{DnsConfig, codec};

/// First line written to every Warren-managed resolver configuration file.
pub const MARKER: &str = "# Managed by warren — do not edit";

#[cfg(any(target_os = "linux", test))]
const HOSTS_BEGIN: &str = "# BEGIN WARREN MANAGED HOSTS";
#[cfg(any(target_os = "linux", test))]
const HOSTS_END: &str = "# END WARREN MANAGED HOSTS";
#[cfg(target_os = "macos")]
const MACOS_RESOLVER_DIR: &str = "/etc/resolver";
#[cfg(target_os = "linux")]
const LINUX_HOSTS_PATH: &str = "/etc/hosts";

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
        if let Some(conf_paths) = detect_openwrt_dnsmasq_paths() {
            return BackendKind::OpenWrtDnsmasq(conf_paths);
        }
        if resolvectl_available() {
            return BackendKind::SystemdResolved;
        }
        BackendKind::HostsFallback
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        BackendKind::HostsFallback
    }
}

/// Returns ordered local UDP bind addresses preferred for `backend`.
#[must_use]
pub fn preferred_listen_addrs(backend: &BackendKind) -> Vec<SocketAddrV4> {
    match backend {
        #[cfg(target_os = "macos")]
        BackendKind::MacosResolver => vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)],
        #[cfg(target_os = "linux")]
        BackendKind::OpenWrtDnsmasq(_) => vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)],
        #[cfg(target_os = "linux")]
        BackendKind::SystemdResolved | BackendKind::HostsFallback => {
            vec![SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 100), 53), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)]
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        BackendKind::HostsFallback => vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)],
        BackendKind::StubOnly => {
            vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5355), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)]
        }
    }
}

fn is_safe_zone(zone: &str) -> bool {
    !zone.contains('/') && !zone.contains("..") && normalize_dns_domain(zone).as_deref() == Some(zone)
}

fn collect_zones(cfg: &DnsConfig) -> Vec<String> {
    let mut zones = BTreeSet::new();
    if let Some(domain) = &cfg.domain
        && is_safe_zone(domain)
    {
        zones.insert(domain.clone());
    }
    for rule in &cfg.rules {
        if is_safe_zone(&rule.domain) {
            zones.insert(rule.domain.clone());
        }
    }
    zones.into_iter().collect()
}

fn has_warren_marker(content: &str) -> bool {
    content.lines().next() == Some(MARKER)
}

fn write_atomic_public(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("/"));
    let suffix = crate::state::random_bytes::<8>().map_or_else(|_| "0000".to_string(), |b| codec::hex_encode(&b));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("warren");
    let tmp = parent.join(format!(".{name}.tmp-{suffix}"));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(data)?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

#[cfg(any(target_os = "linux", test))]
fn write_hosts_file(path: &Path, data: &[u8]) -> io::Result<()> {
    match write_atomic_public(path, data) {
        Ok(()) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EBUSY | libc::EXDEV)) => {
            // Bind-mounted /etc/hosts (e.g., Docker containers or `ip netns exec`)
            // cannot be atomically replaced via rename; overwrite in place without following symlinks.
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
        Err(e) => Err(e),
    }
}

/// Manages active OS DNS hooks and tracks applied state to avoid redundant reloads.
#[derive(Debug)]
pub struct OsDns {
    backend: BackendKind,
    #[cfg(target_os = "linux")]
    last_resolved: Option<(String, SocketAddrV4, Vec<String>)>,
}

impl OsDns {
    /// Creates a new OS DNS controller for `backend`.
    #[must_use]
    pub const fn new(backend: BackendKind) -> Self {
        Self {
            backend,
            #[cfg(target_os = "linux")]
            last_resolved: None,
        }
    }

    /// Reconciles OS split-DNS configuration with `cfg` pointing at `listen`.
    pub fn apply(&mut self, iface: &str, listen: SocketAddrV4, cfg: &DnsConfig) -> Result<ApplyReport> {
        let zones = collect_zones(cfg);
        match &self.backend {
            #[cfg(target_os = "macos")]
            BackendKind::MacosResolver => {
                let _ = iface;
                let conflicted_zones = reconcile_macos_resolver_dir(Path::new(MACOS_RESOLVER_DIR), listen, &zones)?;
                Ok(ApplyReport { backend: "macos-resolver", conflicted_zones })
            }
            #[cfg(target_os = "linux")]
            BackendKind::OpenWrtDnsmasq(conf_paths) => {
                let _ = iface;
                let changed = reconcile_openwrt_files(conf_paths, listen, &zones)?;
                if changed {
                    reload_openwrt_dnsmasq();
                }
                Ok(ApplyReport { backend: "openwrt-dnsmasq", conflicted_zones: BTreeSet::new() })
            }
            #[cfg(target_os = "linux")]
            BackendKind::SystemdResolved => {
                let desired = (iface.to_string(), listen, zones);
                if self.last_resolved.as_ref() != Some(&desired) {
                    if let Err(err) = apply_systemd_resolved(iface, listen, &desired.2) {
                        self.last_resolved = None;
                        return Err(err);
                    }
                    self.last_resolved = Some(desired);
                }
                Ok(ApplyReport { backend: "systemd-resolved", conflicted_zones: BTreeSet::new() })
            }
            #[cfg(not(target_os = "macos"))]
            BackendKind::HostsFallback => {
                let _ = (iface, listen);
                #[cfg(target_os = "linux")]
                {
                    let has_hosts = cfg.domain.is_some() && !cfg.hosts.is_empty();
                    if let Err(e) = reconcile_hosts_file(Path::new(LINUX_HOSTS_PATH), cfg.domain.as_deref(), &cfg.hosts)
                    {
                        crate::log!(Warn, "cannot update /etc/hosts for internal DNS names", error = e);
                        return Ok(ApplyReport { backend: "stub-only", conflicted_zones: BTreeSet::new() });
                    }
                    let backend = if has_hosts { "hosts-only" } else { "stub-only" };
                    Ok(ApplyReport { backend, conflicted_zones: BTreeSet::new() })
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = cfg;
                    Ok(ApplyReport { backend: "stub-only", conflicted_zones: BTreeSet::new() })
                }
            }
            BackendKind::StubOnly => {
                let _ = (iface, listen, zones);
                Ok(ApplyReport { backend: "stub-only", conflicted_zones: BTreeSet::new() })
            }
        }
    }

    /// Removes all OS split-DNS hooks installed by this controller.
    pub fn teardown(&mut self, iface: Option<&str>) {
        match &self.backend {
            #[cfg(target_os = "macos")]
            BackendKind::MacosResolver => {
                let _ = iface;
                cleanup_macos_resolver_dir(Path::new(MACOS_RESOLVER_DIR));
            }
            #[cfg(target_os = "linux")]
            BackendKind::OpenWrtDnsmasq(conf_paths) => {
                let _ = iface;
                if remove_openwrt_files(conf_paths) {
                    reload_openwrt_dnsmasq();
                }
            }
            #[cfg(target_os = "linux")]
            BackendKind::SystemdResolved => {
                let target = self.last_resolved.take().map(|(i, _, _)| i).or_else(|| iface.map(str::to_string));
                if let Some(target_iface) = target {
                    revert_systemd_resolved(&target_iface);
                }
            }
            #[cfg(not(target_os = "macos"))]
            BackendKind::HostsFallback => {
                let _ = iface;
                #[cfg(target_os = "linux")]
                cleanup_hosts_file(Path::new(LINUX_HOSTS_PATH));
            }
            BackendKind::StubOnly => {
                let _ = iface;
            }
        }
    }
}

/// Removes any leftover Warren-managed OS DNS state after a crash or on `warren down`.
pub fn cleanup_residual(iface: Option<&str>) {
    #[cfg(target_os = "macos")]
    {
        let _ = iface;
        cleanup_macos_resolver_dir(Path::new(MACOS_RESOLVER_DIR));
    }
    #[cfg(target_os = "linux")]
    {
        if cleanup_openwrt_residual_under(Path::new("/")) {
            reload_openwrt_dnsmasq();
        }
        if let Some(iface) = iface
            && resolvectl_available()
        {
            revert_systemd_resolved(iface);
        }
        cleanup_hosts_file(Path::new(LINUX_HOSTS_PATH));
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = iface;
    }
}

// ---------------------------------------------------------------------------
// macOS `/etc/resolver` backend
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "macos", test))]
fn render_macos_resolver(listen: SocketAddrV4) -> String {
    format!("{MARKER}\nnameserver {}\nport {}\n", listen.ip(), listen.port())
}

#[cfg(any(target_os = "macos", test))]
fn reconcile_macos_resolver_dir(dir: &Path, listen: SocketAddrV4, zones: &[String]) -> Result<BTreeSet<String>> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(Error::io(format!("creating {}", dir.display())))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
            .map_err(Error::io(format!("setting permissions on {}", dir.display())))?;
    }
    let desired_content = render_macos_resolver(listen);
    let mut active = BTreeSet::new();
    let mut conflicts = BTreeSet::new();

    for zone in zones {
        if !is_safe_zone(zone) {
            continue;
        }
        active.insert(zone.as_str());
        let path = dir.join(zone);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.is_file() {
                    conflicts.insert(zone.clone());
                    continue;
                }
                let existing = fs::read_to_string(&path).unwrap_or_default();
                if !has_warren_marker(&existing) {
                    conflicts.insert(zone.clone());
                    continue;
                }
                if existing == desired_content {
                    continue;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io(format!("inspecting {}", path.display()))(e)),
        }
        write_atomic_public(&path, desired_content.as_bytes())
            .map_err(Error::io(format!("writing {}", path.display())))?;
    }

    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else { continue };
            if name.starts_with('.') || active.contains(name) {
                continue;
            }
            let path = entry.path();
            if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file())
                && fs::read_to_string(&path).is_ok_and(|c| has_warren_marker(&c))
            {
                let _ = fs::remove_file(&path);
            }
        }
    }

    Ok(conflicts)
}

#[cfg(any(target_os = "macos", test))]
fn cleanup_macos_resolver_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file())
            && fs::read_to_string(&path).is_ok_and(|c| has_warren_marker(&c))
        {
            let _ = fs::remove_file(&path);
        }
    }
}

// ---------------------------------------------------------------------------
// Linux OpenWrt `dnsmasq` backend
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
const MAX_OPENWRT_CONFIG_BYTES: u64 = 256 * 1024;

#[cfg(any(target_os = "linux", test))]
fn insert_unique_dir(dirs: &mut BTreeSet<PathBuf>, seen_canonical: &mut BTreeSet<PathBuf>, dir: PathBuf) {
    if let Ok(canon) = fs::canonicalize(&dir)
        && !seen_canonical.insert(canon)
    {
        return;
    }
    dirs.insert(dir);
}

#[cfg(any(target_os = "linux", test))]
fn parse_openwrt_conf_dirs(content: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else { continue };
        if key.trim() != "conf-dir" {
            continue;
        }
        let trimmed_value = value.trim();
        let raw_dir = trimmed_value.split_once(',').map_or(trimmed_value, |(dir, _)| dir.trim());
        if !raw_dir.is_empty() {
            dirs.push(raw_dir.to_string());
        }
    }
    dirs
}

#[cfg(any(target_os = "linux", test))]
fn resolve_openwrt_abs_dir(root: &Path, raw: &str) -> Option<PathBuf> {
    let rel = raw.strip_prefix('/')?;
    let rel = rel.strip_suffix('/').unwrap_or(rel);
    if rel.is_empty() {
        return None;
    }
    // Reject `.`, `..`, and empty segments explicitly because `Path::components`
    // silently drops non-leading `.` segments.
    if rel.split('/').any(|seg| matches!(seg, "" | "." | "..")) {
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
fn read_openwrt_config_nofollow(path: &Path) -> Option<String> {
    // Reject leaf symlinks (while still permitting intermediate directory symlinks
    // such as OpenWrt's `/var -> /tmp`) and cap reads to avoid unbounded input.
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).ok()?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return None;
    }
    let mut content = String::new();
    file.take(MAX_OPENWRT_CONFIG_BYTES).read_to_string(&mut content).ok()?;
    Some(content)
}

#[cfg(any(target_os = "linux", test))]
fn collect_openwrt_active_conf_dirs(root: &Path, dirs: &mut BTreeSet<PathBuf>, seen_canonical: &mut BTreeSet<PathBuf>) {
    for rel_etc in ["var/etc", "tmp/etc"] {
        let Ok(entries) = fs::read_dir(root.join(rel_etc)) else { continue };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else { continue };
            let Some(suffix) = name.strip_prefix("dnsmasq.conf.") else { continue };
            if suffix.is_empty() {
                continue;
            }
            let path = entry.path();
            if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let Some(content) = read_openwrt_config_nofollow(&path) else { continue };
            for raw_dir in parse_openwrt_conf_dirs(&content) {
                if let Some(dir) = resolve_openwrt_abs_dir(root, &raw_dir) {
                    insert_unique_dir(dirs, seen_canonical, dir);
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn collect_openwrt_instance_dirs(root: &Path, dirs: &mut BTreeSet<PathBuf>, seen_canonical: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(root.join("tmp")) else { return };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else { continue };
        let Some(instance) = name.strip_prefix("dnsmasq.").and_then(|s| s.strip_suffix(".d")) else {
            continue;
        };
        if instance.is_empty() {
            continue;
        }
        let path = entry.path();
        if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            insert_unique_dir(dirs, seen_canonical, path);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn detect_openwrt_dnsmasq_paths_under(root: &Path) -> Vec<PathBuf> {
    if !root.join("etc/openwrt_release").is_file() || !root.join("etc/init.d/dnsmasq").is_file() {
        return Vec::new();
    }
    let mut dirs = BTreeSet::new();
    let mut seen_canonical = BTreeSet::new();

    // Tier 1: active per-instance configs under /var/etc and /tmp/etc.
    collect_openwrt_active_conf_dirs(root, &mut dirs, &mut seen_canonical);
    // Tier 2: per-instance drop-in directories under /tmp/dnsmasq.<instance>.d.
    if dirs.is_empty() {
        collect_openwrt_instance_dirs(root, &mut dirs, &mut seen_canonical);
    }
    // Tier 3: legacy shared drop-in directory.
    if dirs.is_empty() {
        let tmp_dir = root.join("tmp/dnsmasq.d");
        let etc_dir = root.join("etc/dnsmasq.d");
        if tmp_dir.is_dir() {
            dirs.insert(tmp_dir);
        } else if etc_dir.is_dir() {
            dirs.insert(etc_dir);
        }
    }

    dirs.into_iter().map(|dir| dir.join("warren.conf")).collect()
}

#[cfg(target_os = "linux")]
fn detect_openwrt_dnsmasq_paths() -> Option<Vec<PathBuf>> {
    let paths = detect_openwrt_dnsmasq_paths_under(Path::new("/"));
    (!paths.is_empty()).then_some(paths)
}

#[cfg(any(target_os = "linux", test))]
fn render_openwrt_dnsmasq(listen: SocketAddrV4, zones: &[String]) -> String {
    let mut out = format!("{MARKER}\n");
    for zone in zones {
        if !is_safe_zone(zone) {
            continue;
        }
        let _ = writeln!(out, "server=/{zone}/{}#{}", listen.ip(), listen.port());
        let _ = writeln!(out, "rebind-domain-ok=/{zone}/");
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn validate_openwrt_target(conf_path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(conf_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(Error::InvalidConfig("existing dnsmasq config is not a regular file"));
            }
            let existing = fs::read_to_string(conf_path).unwrap_or_default();
            if !has_warren_marker(&existing) {
                return Err(Error::InvalidConfig("existing dnsmasq config is not managed by warren"));
            }
            Ok(Some(existing))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(format!("inspecting {}", conf_path.display()))(e)),
    }
}

#[cfg(any(target_os = "linux", test))]
fn reconcile_openwrt_file(conf_path: &Path, listen: SocketAddrV4, zones: &[String]) -> Result<bool> {
    if zones.is_empty() {
        return remove_openwrt_file(conf_path);
    }
    let desired = render_openwrt_dnsmasq(listen, zones);
    if let Some(existing) = validate_openwrt_target(conf_path)?
        && existing == desired
    {
        return Ok(false);
    }
    write_atomic_public(conf_path, desired.as_bytes())
        .map_err(Error::io(format!("writing {}", conf_path.display())))?;
    Ok(true)
}

#[cfg(any(target_os = "linux", test))]
fn reconcile_openwrt_files(conf_paths: &[PathBuf], listen: SocketAddrV4, zones: &[String]) -> Result<bool> {
    if zones.is_empty() {
        let mut changed = false;
        for conf_path in conf_paths {
            changed |= remove_openwrt_file(conf_path)?;
        }
        return Ok(changed);
    }
    // Pre-validate every target so an unmanaged conflict on one instance does not
    // leave other instance directories partially updated.
    for conf_path in conf_paths {
        validate_openwrt_target(conf_path)?;
    }
    let mut changed = false;
    for conf_path in conf_paths {
        changed |= reconcile_openwrt_file(conf_path, listen, zones)?;
    }
    Ok(changed)
}

#[cfg(any(target_os = "linux", test))]
fn remove_openwrt_file(conf_path: &Path) -> Result<bool> {
    let meta = match fs::symlink_metadata(conf_path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(Error::io(format!("inspecting {}", conf_path.display()))(e)),
    };
    if !meta.is_file() {
        return Ok(false);
    }
    let existing = fs::read_to_string(conf_path).unwrap_or_default();
    if !has_warren_marker(&existing) {
        return Ok(false);
    }
    fs::remove_file(conf_path).map_err(Error::io(format!("removing {}", conf_path.display())))?;
    Ok(true)
}

#[cfg(any(target_os = "linux", test))]
fn remove_openwrt_files(conf_paths: &[PathBuf]) -> bool {
    let mut removed = false;
    for conf_path in conf_paths {
        if matches!(remove_openwrt_file(conf_path), Ok(true)) {
            removed = true;
        }
    }
    removed
}

#[cfg(any(target_os = "linux", test))]
fn cleanup_openwrt_residual_under(root: &Path) -> bool {
    if !root.join("etc/openwrt_release").is_file() {
        return false;
    }
    let mut dirs = BTreeSet::new();
    let mut seen_canonical = BTreeSet::new();

    collect_openwrt_active_conf_dirs(root, &mut dirs, &mut seen_canonical);
    collect_openwrt_instance_dirs(root, &mut dirs, &mut seen_canonical);
    for legacy in ["tmp/dnsmasq.d", "etc/dnsmasq.d"] {
        let dir = root.join(legacy);
        if dir.is_dir() {
            insert_unique_dir(&mut dirs, &mut seen_canonical, dir);
        }
    }

    let paths: Vec<PathBuf> = dirs.into_iter().map(|dir| dir.join("warren.conf")).collect();
    remove_openwrt_files(&paths)
}

#[cfg(target_os = "linux")]
fn reload_openwrt_dnsmasq() {
    let init = Path::new("/etc/init.d/dnsmasq");
    if !init.is_file() {
        return;
    }
    // dnsmasq does not re-read conf-dir drop-ins on SIGHUP (procd `reload`),
    // so a full restart is required for additions, edits, and removals.
    match std::process::Command::new(init).arg("restart").output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            crate::log!(
                Warn,
                "dnsmasq restart failed",
                status = out.status,
                stderr = String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Err(e) => crate::log!(Warn, "cannot execute /etc/init.d/dnsmasq restart", error = e),
    }
}

// ---------------------------------------------------------------------------
// Linux `systemd-resolved` backend
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn find_resolvectl() -> Option<PathBuf> {
    for candidate in ["/usr/bin/resolvectl", "/bin/resolvectl"] {
        if Path::new(candidate).is_file() {
            return Some(PathBuf::from(candidate));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn resolvectl_available() -> bool {
    let Some(bin) = find_resolvectl() else { return false };
    std::process::Command::new(bin)
        .arg("status")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(target_os = "linux")]
fn run_resolvectl(args: &[String]) -> Result<()> {
    let bin = find_resolvectl()
        .ok_or_else(|| Error::io("finding resolvectl")(io::Error::new(io::ErrorKind::NotFound, "not found")))?;
    let out = std::process::Command::new(bin).args(args).output().map_err(Error::io("running resolvectl"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(Error::io("configuring systemd-resolved")(io::Error::other(stderr.trim())));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_systemd_resolved(iface: &str, listen: SocketAddrV4, zones: &[String]) -> Result<()> {
    crate::gateway::validate_iface(iface)?;
    if zones.is_empty() {
        revert_systemd_resolved(iface);
        return Ok(());
    }
    let dns_arg = if listen.port() == 53 { listen.ip().to_string() } else { listen.to_string() };
    run_resolvectl(&["dns".into(), iface.into(), dns_arg])?;
    let mut domain_args = Vec::with_capacity(zones.len() + 2);
    domain_args.push("domain".into());
    domain_args.push(iface.into());
    for zone in zones {
        if is_safe_zone(zone) {
            domain_args.push(format!("~{zone}"));
        }
    }
    if let Err(err) =
        run_resolvectl(&domain_args).and_then(|()| run_resolvectl(&["default-route".into(), iface.into(), "no".into()]))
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
    let Some(bin) = find_resolvectl() else { return };
    let _ = std::process::Command::new(bin)
        .args(["revert", iface])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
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
            if line == HOSTS_END {
                inside = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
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
        out.push_str(HOSTS_BEGIN);
        out.push('\n');
        for host in &sorted {
            let _ = writeln!(out, "{} {}.{domain}", host.address, host.name);
        }
        out.push_str(HOSTS_END);
        out.push('\n');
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
    if !existing.contains(HOSTS_BEGIN) {
        return;
    }
    if let Err(e) = reconcile_hosts_file(hosts_path, None, &[]) {
        crate::log!(Warn, "cannot clean managed entries from /etc/hosts", error = e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(prefix: &str) -> PathBuf {
        let suffix = codec::hex_encode(&crate::state::random_bytes::<6>().unwrap());
        let dir = std::env::temp_dir().join(format!("warren-dns-os-{prefix}-{suffix}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn macos_resolver_reconciles_protects_unmanaged_files_and_cleans_up() {
        let dir = temp_dir("macos");
        let unmanaged = dir.join("custom.local");
        fs::write(&unmanaged, "nameserver 9.9.9.9\n").unwrap();

        let listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353);
        let zones = vec!["corp1.local".into(), "custom.local".into(), "warren.internal".into()];
        let conflicts = reconcile_macos_resolver_dir(&dir, listen, &zones).unwrap();
        assert_eq!(conflicts, BTreeSet::from(["custom.local".to_string()]));
        assert_eq!(fs::read_to_string(&unmanaged).unwrap(), "nameserver 9.9.9.9\n");

        let expected = format!("{MARKER}\nnameserver 127.0.0.1\nport 5353\n");
        assert_eq!(fs::read_to_string(dir.join("warren.internal")).unwrap(), expected);
        assert_eq!(fs::read_to_string(dir.join("corp1.local")).unwrap(), expected);

        // Removing corp1.local from active zones unlinks only the stale managed file.
        let conflicts = reconcile_macos_resolver_dir(&dir, listen, &["warren.internal".into()]).unwrap();
        assert!(conflicts.is_empty());
        assert!(!dir.join("corp1.local").exists());
        assert!(dir.join("warren.internal").exists());
        assert!(unmanaged.exists());

        // Residual cleanup removes remaining warren-managed files while keeping unmanaged ones.
        cleanup_macos_resolver_dir(&dir);
        assert!(!dir.join("warren.internal").exists());
        assert_eq!(fs::read_to_string(&unmanaged).unwrap(), "nameserver 9.9.9.9\n");

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn openwrt_dnsmasq_generates_server_and_rebind_rules_and_cleans_up() {
        let dir = temp_dir("openwrt");
        let conf = dir.join("warren.conf");
        let listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54321);
        let zones = vec!["corp1.local".into(), "warren.internal".into()];

        assert!(reconcile_openwrt_file(&conf, listen, &zones).unwrap());
        // Second identical apply reports no change (avoids unnecessary dnsmasq reloads).
        assert!(!reconcile_openwrt_file(&conf, listen, &zones).unwrap());
        let content = fs::read_to_string(&conf).unwrap();
        assert_eq!(fs::metadata(&conf).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(
            content,
            format!(
                "{MARKER}\n\
                 server=/corp1.local/127.0.0.1#54321\n\
                 rebind-domain-ok=/corp1.local/\n\
                 server=/warren.internal/127.0.0.1#54321\n\
                 rebind-domain-ok=/warren.internal/\n"
            )
        );

        assert!(remove_openwrt_file(&conf).unwrap());
        assert!(!conf.exists());
        assert!(!remove_openwrt_file(&conf).unwrap());

        // Refuses to overwrite or delete an unmanaged file.
        fs::write(&conf, "server=/manual.local/1.1.1.1\n").unwrap();
        assert!(reconcile_openwrt_file(&conf, listen, &zones).is_err());
        assert!(!remove_openwrt_file(&conf).unwrap());
        assert_eq!(fs::read_to_string(&conf).unwrap(), "server=/manual.local/1.1.1.1\n");

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hosts_fenced_block_inserts_updates_and_removes_preserving_user_lines() {
        let dir = temp_dir("hosts");
        let hosts_file = dir.join("hosts");
        let original = "127.0.0.1 localhost\n::1 localhost\n10.0.0.5 custom.host\n";
        fs::write(&hosts_file, original).unwrap();

        let hosts_v1 = vec![
            DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 2) },
            DnsHost { name: "gw".into(), address: Ipv4Addr::new(10, 77, 0, 3) },
        ];
        assert!(reconcile_hosts_file(&hosts_file, Some("warren.internal"), &hosts_v1).unwrap());
        // Idempotent second write returns false.
        assert!(!reconcile_hosts_file(&hosts_file, Some("warren.internal"), &hosts_v1).unwrap());
        assert_eq!(
            fs::read_to_string(&hosts_file).unwrap(),
            format!(
                "{original}\
                 {HOSTS_BEGIN}\n\
                 10.77.0.3 gw.warren.internal\n\
                 10.77.0.2 nas.warren.internal\n\
                 {HOSTS_END}\n"
            )
        );

        // User appends a line below the fenced block; update preserves both above and below.
        let with_footer = format!("{}192.168.1.1 router.lan\n", fs::read_to_string(&hosts_file).unwrap());
        fs::write(&hosts_file, &with_footer).unwrap();

        let hosts_v2 = vec![DnsHost { name: "laptop".into(), address: Ipv4Addr::new(10, 77, 0, 9) }];
        assert!(reconcile_hosts_file(&hosts_file, Some("warren.internal"), &hosts_v2).unwrap());
        assert_eq!(
            fs::read_to_string(&hosts_file).unwrap(),
            format!(
                "{original}192.168.1.1 router.lan\n\
                 {HOSTS_BEGIN}\n\
                 10.77.0.9 laptop.warren.internal\n\
                 {HOSTS_END}\n"
            )
        );

        // Cleanup strips the fenced block and leaves all user content intact.
        cleanup_hosts_file(&hosts_file);
        assert_eq!(fs::read_to_string(&hosts_file).unwrap(), format!("{original}192.168.1.1 router.lan\n"));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn openwrt_detection_requires_openwrt_release_and_init_script() {
        let dir = temp_dir("openwrt-detect");
        fs::create_dir_all(dir.join("etc/init.d")).unwrap();
        fs::create_dir_all(dir.join("etc/dnsmasq.d")).unwrap();
        fs::write(dir.join("etc/init.d/dnsmasq"), "#!/bin/sh\n").unwrap();

        // Standard Debian/Ubuntu host with dnsmasq init + confdir but no /etc/openwrt_release.
        assert_eq!(detect_openwrt_dnsmasq_paths_under(&dir), Vec::<PathBuf>::new());

        // Adding /etc/openwrt_release enables legacy /etc/dnsmasq.d fallback.
        fs::write(dir.join("etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\n").unwrap();
        assert_eq!(detect_openwrt_dnsmasq_paths_under(&dir), vec![dir.join("etc/dnsmasq.d/warren.conf")]);

        // Removing /etc/init.d/dnsmasq disables detection again.
        fs::remove_file(dir.join("etc/init.d/dnsmasq")).unwrap();
        assert_eq!(detect_openwrt_dnsmasq_paths_under(&dir), Vec::<PathBuf>::new());
        fs::write(dir.join("etc/init.d/dnsmasq"), "#!/bin/sh\n").unwrap();

        // Prefers /tmp/dnsmasq.d over /etc/dnsmasq.d.
        fs::create_dir_all(dir.join("tmp/dnsmasq.d")).unwrap();
        assert_eq!(detect_openwrt_dnsmasq_paths_under(&dir), vec![dir.join("tmp/dnsmasq.d/warren.conf")]);

        // Tier 2: /tmp/dnsmasq.<instance>.d takes precedence over /tmp/dnsmasq.d.
        fs::create_dir_all(dir.join("tmp/dnsmasq.cfg01411c.d")).unwrap();
        fs::create_dir_all(dir.join("tmp/dnsmasq..d")).unwrap(); // empty instance ignored
        assert_eq!(detect_openwrt_dnsmasq_paths_under(&dir), vec![dir.join("tmp/dnsmasq.cfg01411c.d/warren.conf")]);

        // Tier 1: active config conf-dir takes precedence over directory scanning.
        fs::create_dir_all(dir.join("var/etc")).unwrap();
        fs::create_dir_all(dir.join("tmp/custom-instance.d")).unwrap();
        fs::write(dir.join("var/etc/dnsmasq.conf.cfg01411c"), "# comment\nconf-dir=/tmp/custom-instance.d,*.conf\n")
            .unwrap();
        assert_eq!(detect_openwrt_dnsmasq_paths_under(&dir), vec![dir.join("tmp/custom-instance.d/warren.conf")]);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn openwrt_conf_dir_parsing_filters_unsafe_and_missing_paths() {
        let dir = temp_dir("openwrt-parse");
        fs::create_dir_all(dir.join("etc/init.d")).unwrap();
        fs::create_dir_all(dir.join("var/etc")).unwrap();
        fs::create_dir_all(dir.join("tmp/etc")).unwrap();
        fs::create_dir_all(dir.join("tmp/dnsmasq.cfg01411c.d")).unwrap();
        fs::create_dir_all(dir.join("tmp/dnsmasq.second.d")).unwrap();
        // Distinct existing directories for every rejected directive so each assertion proves rejection.
        for rejected in [
            "tmp/ignored-comment.d",
            "tmp/ignored-relative.d",
            "etc/ignored-parent.d",
            "tmp/ignored-dot.d",
            "tmp/ignored-empty-seg.d",
            "tmp/ignored-empty-suffix.d",
        ] {
            fs::create_dir_all(dir.join(rejected)).unwrap();
        }
        fs::write(dir.join("etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\n").unwrap();
        fs::write(dir.join("etc/init.d/dnsmasq"), "#!/bin/sh\n").unwrap();

        fs::write(
            dir.join("var/etc/dnsmasq.conf.cfg01411c"),
            "\n\
             # conf-dir=/tmp/ignored-comment.d\n\
               conf-dir = /tmp/dnsmasq.cfg01411c.d , *.conf\n\
             conf-dir=/tmp/does-not-exist.d\n\
             conf-dir=tmp/ignored-relative.d\n\
             conf-dir=/tmp/../etc/ignored-parent.d\n\
             conf-dir=/tmp/./ignored-dot.d\n\
             conf-dir=/tmp//ignored-empty-seg.d\n\
             conf-dir=/\n",
        )
        .unwrap();
        // Empty suffix ignored; trailing slash normalized; duplicate entry deduplicated.
        fs::write(dir.join("tmp/etc/dnsmasq.conf."), "conf-dir=/tmp/ignored-empty-suffix.d\n").unwrap();
        fs::write(
            dir.join("tmp/etc/dnsmasq.conf.second"),
            "conf-dir=/tmp/dnsmasq.second.d/\nconf-dir=/tmp/dnsmasq.cfg01411c.d\n",
        )
        .unwrap();

        let paths = detect_openwrt_dnsmasq_paths_under(&dir);
        assert_eq!(
            paths,
            vec![dir.join("tmp/dnsmasq.cfg01411c.d/warren.conf"), dir.join("tmp/dnsmasq.second.d/warren.conf"),]
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn openwrt_symlinked_var_deduplicates_active_conf_dirs() {
        let dir = temp_dir("openwrt-var-symlink");
        fs::create_dir_all(dir.join("etc/init.d")).unwrap();
        fs::create_dir_all(dir.join("tmp/etc")).unwrap();
        fs::create_dir_all(dir.join("tmp/dnsmasq.cfg01411c.d")).unwrap();
        fs::write(dir.join("etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\n").unwrap();
        fs::write(dir.join("etc/init.d/dnsmasq"), "#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink(dir.join("tmp"), dir.join("var")).unwrap();

        fs::write(dir.join("tmp/etc/dnsmasq.conf.cfg01411c"), "conf-dir=/tmp/dnsmasq.cfg01411c.d\n").unwrap();
        fs::write(dir.join("tmp/etc/dnsmasq.conf.other"), "conf-dir=/var/dnsmasq.cfg01411c.d\n").unwrap();

        let paths = detect_openwrt_dnsmasq_paths_under(&dir);
        assert_eq!(paths.len(), 1);
        assert_eq!(
            fs::canonicalize(paths[0].parent().unwrap()).unwrap(),
            fs::canonicalize(dir.join("tmp/dnsmasq.cfg01411c.d")).unwrap()
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn openwrt_multi_instance_reconcile_prevalidates_and_tears_down() {
        let dir = temp_dir("openwrt-multi");
        let dir_a = dir.join("a");
        let dir_b = dir.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let conf_a = dir_a.join("warren.conf");
        let conf_b = dir_b.join("warren.conf");
        let paths = vec![conf_a.clone(), conf_b.clone()];
        let listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54321);
        let zones = vec!["warren.internal".into()];

        // Unmanaged conflict in B prevents modifying A.
        fs::write(&conf_b, "server=/manual.local/1.1.1.1\n").unwrap();
        assert!(reconcile_openwrt_files(&paths, listen, &zones).is_err());
        assert!(!conf_a.exists());
        assert_eq!(fs::read_to_string(&conf_b).unwrap(), "server=/manual.local/1.1.1.1\n");

        // Removing the conflict allows atomic reconcile of both instances.
        fs::remove_file(&conf_b).unwrap();
        assert!(reconcile_openwrt_files(&paths, listen, &zones).unwrap());
        assert!(!reconcile_openwrt_files(&paths, listen, &zones).unwrap());
        assert!(conf_a.is_file() && conf_b.is_file());
        assert_eq!(fs::metadata(&conf_a).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(fs::metadata(&conf_b).unwrap().permissions().mode() & 0o777, 0o644);

        // Removing all zones removes both managed files.
        assert!(reconcile_openwrt_files(&paths, listen, &[]).unwrap());
        assert!(!conf_a.exists() && !conf_b.exists());
        assert!(!reconcile_openwrt_files(&paths, listen, &[]).unwrap());

        // Teardown removes all managed files and ignores unmanaged/missing ones.
        assert!(reconcile_openwrt_files(&paths, listen, &zones).unwrap());
        assert!(remove_openwrt_files(&paths));
        assert!(!conf_a.exists() && !conf_b.exists());
        assert!(!remove_openwrt_files(&paths));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn openwrt_residual_cleanup_covers_union_and_preserves_unmanaged_and_symlinks() {
        let dir = temp_dir("openwrt-residual");
        let custom_dir = dir.join("tmp/custom-conf.d");
        let inst_dir = dir.join("tmp/dnsmasq.cfg01411c.d");
        let tmp_legacy = dir.join("tmp/dnsmasq.d");
        let etc_legacy = dir.join("etc/dnsmasq.d");
        for d in [&custom_dir, &inst_dir, &tmp_legacy, &etc_legacy, &dir.join("var/etc")] {
            fs::create_dir_all(d).unwrap();
        }
        // Only etc/openwrt_release is required (not etc/init.d/dnsmasq) for residual cleanup.
        fs::write(dir.join("etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\n").unwrap();
        fs::write(dir.join("var/etc/dnsmasq.conf.custom"), "conf-dir=/tmp/custom-conf.d\n").unwrap();

        let managed = format!("{MARKER}\nserver=/warren.internal/127.0.0.1#5353\n");
        let victim = dir.join("victim.conf");
        fs::write(&victim, &managed).unwrap();

        fs::write(custom_dir.join("warren.conf"), &managed).unwrap();
        fs::write(inst_dir.join("warren.conf"), &managed).unwrap();
        fs::write(tmp_legacy.join("warren.conf"), "server=/user.local/9.9.9.9\n").unwrap();
        std::os::unix::fs::symlink(&victim, etc_legacy.join("warren.conf")).unwrap();

        assert!(cleanup_openwrt_residual_under(&dir));
        assert!(!custom_dir.join("warren.conf").exists());
        assert!(!inst_dir.join("warren.conf").exists());
        assert_eq!(fs::read_to_string(tmp_legacy.join("warren.conf")).unwrap(), "server=/user.local/9.9.9.9\n");
        assert!(fs::symlink_metadata(etc_legacy.join("warren.conf")).unwrap().file_type().is_symlink());
        assert!(victim.exists());

        // Second pass finds nothing left to remove.
        assert!(!cleanup_openwrt_residual_under(&dir));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn openwrt_residual_cleanup_ignores_non_openwrt_hosts() {
        let dir = temp_dir("openwrt-residual-non-openwrt");
        let inst_dir = dir.join("tmp/dnsmasq.fake.d");
        let legacy_dir = dir.join("tmp/dnsmasq.d");
        let etc_dir = dir.join("tmp/etc");
        for d in [&inst_dir, &legacy_dir, &etc_dir] {
            fs::create_dir_all(d).unwrap();
        }
        let managed = format!("{MARKER}\nserver=/warren.internal/127.0.0.1#5353\n");
        let cfg = etc_dir.join("dnsmasq.conf.fake");
        fs::write(&cfg, "conf-dir=/tmp/dnsmasq.fake.d\n").unwrap();
        fs::write(inst_dir.join("warren.conf"), &managed).unwrap();
        fs::write(legacy_dir.join("warren.conf"), &managed).unwrap();

        assert!(!cleanup_openwrt_residual_under(&dir));
        assert!(cfg.exists());
        assert!(inst_dir.join("warren.conf").exists());
        assert!(legacy_dir.join("warren.conf").exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn openwrt_ignores_leaf_symlinks_for_configs_and_instance_dirs() {
        let dir = temp_dir("openwrt-leaf-symlinks");
        let real_cfg_target = dir.join("real-cfg-target.conf");
        let symlink_conf_dir = dir.join("tmp/symlink-target-conf.d");
        let symlink_inst_target = dir.join("real-instance-target");
        let valid_dir = dir.join("tmp/dnsmasq.valid.d");
        for d in [dir.join("etc/init.d"), dir.join("tmp/etc"), symlink_conf_dir.clone(), symlink_inst_target.clone()] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(&valid_dir).unwrap();
        fs::write(dir.join("etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\n").unwrap();
        fs::write(dir.join("etc/init.d/dnsmasq"), "#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink(dir.join("tmp"), dir.join("var")).unwrap();

        // Leaf symlink config pointing to a config referencing an existing directory.
        fs::write(&real_cfg_target, "conf-dir=/tmp/symlink-target-conf.d\n").unwrap();
        std::os::unix::fs::symlink(&real_cfg_target, dir.join("tmp/etc/dnsmasq.conf.link")).unwrap();
        // Leaf symlink instance directory in /tmp.
        std::os::unix::fs::symlink(&symlink_inst_target, dir.join("tmp/dnsmasq.link.d")).unwrap();

        let managed = format!("{MARKER}\nserver=/warren.internal/127.0.0.1#5353\n");
        fs::write(symlink_conf_dir.join("warren.conf"), &managed).unwrap();
        fs::write(symlink_inst_target.join("warren.conf"), &managed).unwrap();
        fs::write(valid_dir.join("warren.conf"), &managed).unwrap();

        // Detection ignores both leaf symlinks and finds only the real instance directory.
        assert_eq!(detect_openwrt_dnsmasq_paths_under(&dir), vec![valid_dir.join("warren.conf")]);

        // Even with a valid non-symlink config reached via intermediate `/var -> /tmp`,
        // leaf symlinks remain ignored during both detection and residual cleanup.
        fs::write(dir.join("tmp/etc/dnsmasq.conf.valid"), "conf-dir=/var/dnsmasq.valid.d\n").unwrap();
        let detected = detect_openwrt_dnsmasq_paths_under(&dir);
        assert_eq!(detected.len(), 1);
        assert_eq!(fs::canonicalize(detected[0].parent().unwrap()).unwrap(), fs::canonicalize(&valid_dir).unwrap());

        assert!(cleanup_openwrt_residual_under(&dir));
        assert!(!valid_dir.join("warren.conf").exists());
        assert!(symlink_conf_dir.join("warren.conf").exists());
        assert!(symlink_inst_target.join("warren.conf").exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unclosed_hosts_begin_marker_preserves_subsequent_user_lines() {
        let dir = temp_dir("hosts-unclosed");
        let hosts_file = dir.join("hosts");
        let corrupted = format!(
            "127.0.0.1 localhost\n{HOSTS_BEGIN}\n10.77.0.2 stale.warren.internal\n192.168.1.50 user.important\n"
        );
        fs::write(&hosts_file, &corrupted).unwrap();

        let hosts = vec![DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 2) }];
        assert!(reconcile_hosts_file(&hosts_file, Some("warren.internal"), &hosts).is_err());
        assert_eq!(fs::read_to_string(&hosts_file).unwrap(), corrupted);

        cleanup_hosts_file(&hosts_file);
        assert_eq!(fs::read_to_string(&hosts_file).unwrap(), corrupted);

        fs::remove_dir_all(dir).unwrap();
    }
}
