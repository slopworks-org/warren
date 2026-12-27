//! OS-specific split-DNS integration and residual cleanup.

use crate::error::{Error, Result};
use crate::state::write_file_atomic;
use std::collections::BTreeSet;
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
use std::os::unix::fs::OpenOptionsExt;
#[cfg(any(target_os = "macos", test))]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::{Component, PathBuf};
use warren_proto::DnsConfig;
#[cfg(any(target_os = "linux", test))]
use warren_proto::DnsHost;
use warren_proto::dns::normalize_dns_domain;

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
pub fn preferred_listen_addrs(backend: &BackendKind) -> Vec<SocketAddrV4> {
    let ephemeral = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    match backend {
        #[cfg(target_os = "linux")]
        BackendKind::SystemdResolved | BackendKind::HostsFallback => {
            vec![SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 100), 53), ephemeral]
        }
        BackendKind::StubOnly => vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5355), ephemeral],
        _ => vec![ephemeral],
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
                if reconcile_openwrt_files(conf_paths, listen, &zones)? {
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
                let backend = match reconcile_hosts_file(Path::new(LINUX_HOSTS_PATH), cfg.domain.as_deref(), &cfg.hosts)
                {
                    Ok(_) if cfg.domain.is_some() && !cfg.hosts.is_empty() => "hosts-only",
                    Ok(_) => "stub-only",
                    Err(e) => {
                        crate::log!(Warn, "cannot update /etc/hosts for internal DNS names", error = e);
                        "stub-only"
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
                let _ = (iface, listen, zones);
                Ok(ApplyReport { backend: "stub-only", conflicted_zones: BTreeSet::new() })
            }
        }
    }

    /// Removes all OS split-DNS hooks installed by this controller.
    pub fn teardown(&mut self, iface: Option<&str>) {
        match &self.backend {
            #[cfg(target_os = "macos")]
            BackendKind::MacosResolver => prune_macos_resolver_dir(Path::new(MACOS_RESOLVER_DIR), &BTreeSet::new()),
            #[cfg(target_os = "linux")]
            BackendKind::OpenWrtDnsmasq(conf_paths) => {
                if remove_openwrt_files(conf_paths) {
                    reload_openwrt_dnsmasq();
                }
            }
            #[cfg(target_os = "linux")]
            BackendKind::SystemdResolved => {
                if let Some(target) = self.last_resolved.take().map(|(i, _, _)| i).or_else(|| iface.map(str::to_string))
                {
                    revert_systemd_resolved(&target);
                }
            }
            #[cfg(not(target_os = "macos"))]
            BackendKind::HostsFallback => {
                #[cfg(target_os = "linux")]
                cleanup_hosts_file(Path::new(LINUX_HOSTS_PATH));
            }
            BackendKind::StubOnly => {}
        }
        let _ = iface;
    }
}

/// Removes any leftover Warren-managed OS DNS state after a crash or on `warren down`.
pub fn cleanup_residual(iface: Option<&str>) {
    #[cfg(target_os = "macos")]
    prune_macos_resolver_dir(Path::new(MACOS_RESOLVER_DIR), &BTreeSet::new());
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
    }
    let _ = iface;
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
fn reconcile_openwrt_files(conf_paths: &[PathBuf], listen: SocketAddrV4, zones: &[String]) -> Result<bool> {
    if zones.is_empty() {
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
fn apply_systemd_resolved(iface: &str, listen: SocketAddrV4, zones: &[String]) -> Result<()> {
    crate::gateway::validate_iface(iface)?;
    if zones.is_empty() {
        revert_systemd_resolved(iface);
        return Ok(());
    }
    let dns_arg = if listen.port() == 53 { listen.ip().to_string() } else { listen.to_string() };
    run_resolvectl(&["dns".into(), iface.into(), dns_arg])?;
    let mut domain_args = vec!["domain".into(), iface.into()];
    domain_args.extend(zones.iter().filter(|z| is_safe_zone(z)).map(|z| format!("~{z}")));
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
        assert!(reconcile_openwrt_files(&paths, listen, &zones).is_err());
        assert!(!conf_a.exists() && fs::read_to_string(&conf_b).unwrap() == "server=/manual.local/1.1.1.1\n");

        fs::remove_file(&conf_b).unwrap();
        assert!(reconcile_openwrt_files(&paths, listen, &zones).unwrap());
        assert!(!reconcile_openwrt_files(&paths, listen, &zones).unwrap());
        assert_eq!(
            fs::read_to_string(&conf_a).unwrap(),
            format!(
                "{MARKER}\nserver=/corp1.local/127.0.0.1#54321\nrebind-domain-ok=/corp1.local/\nserver=/warren.internal/127.0.0.1#54321\nrebind-domain-ok=/warren.internal/\n"
            )
        );
        assert_eq!(fs::metadata(&conf_a).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(fs::metadata(&conf_b).unwrap().permissions().mode() & 0o777, 0o644);

        assert!(reconcile_openwrt_files(&paths, listen, &[]).unwrap());
        assert!(!conf_a.exists() && !conf_b.exists() && !reconcile_openwrt_files(&paths, listen, &[]).unwrap());

        assert!(reconcile_openwrt_files(&paths, listen, &zones).unwrap());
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
}
