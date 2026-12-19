//! OS-specific split-DNS integration and residual cleanup.

use crate::error::{Error, Result};
use std::collections::BTreeSet;
#[cfg(any(target_os = "linux", test))]
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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
    /// OpenWrt `dnsmasq` drop-in file (`server=/<zone>/...` + `rebind-domain-ok`).
    #[cfg(target_os = "linux")]
    OpenWrtDnsmasq(PathBuf),
    /// Linux `systemd-resolved` per-link routing domains (`resolvectl`).
    #[cfg(target_os = "linux")]
    SystemdResolved,
    /// Minimal Linux/container fallback: local UDP stub + `/etc/hosts` fenced block.
    #[cfg(not(target_os = "macos"))]
    HostsFallback,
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
        if let Some(conf_path) = detect_openwrt_dnsmasq_path() {
            return BackendKind::OpenWrtDnsmasq(conf_path);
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
            BackendKind::OpenWrtDnsmasq(conf_path) => {
                let _ = iface;
                let changed = reconcile_openwrt_file(conf_path, listen, &zones)?;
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
            BackendKind::OpenWrtDnsmasq(conf_path) => {
                let _ = iface;
                if matches!(remove_openwrt_file(conf_path), Ok(true)) {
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
        let mut reload_dnsmasq = false;
        for path in ["/tmp/dnsmasq.d/warren.conf", "/etc/dnsmasq.d/warren.conf"] {
            if matches!(remove_openwrt_file(Path::new(path)), Ok(true)) {
                reload_dnsmasq = true;
            }
        }
        if reload_dnsmasq {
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
fn detect_openwrt_dnsmasq_path_under(root: &Path) -> Option<PathBuf> {
    if !root.join("etc/openwrt_release").is_file() || !root.join("etc/init.d/dnsmasq").is_file() {
        return None;
    }
    if root.join("tmp/dnsmasq.d").is_dir() {
        return Some(root.join("tmp/dnsmasq.d/warren.conf"));
    }
    if root.join("etc/dnsmasq.d").is_dir() {
        return Some(root.join("etc/dnsmasq.d/warren.conf"));
    }
    None
}

#[cfg(target_os = "linux")]
fn detect_openwrt_dnsmasq_path() -> Option<PathBuf> {
    detect_openwrt_dnsmasq_path_under(Path::new("/"))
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
fn reconcile_openwrt_file(conf_path: &Path, listen: SocketAddrV4, zones: &[String]) -> Result<bool> {
    if zones.is_empty() {
        return remove_openwrt_file(conf_path);
    }
    let desired = render_openwrt_dnsmasq(listen, zones);
    match fs::symlink_metadata(conf_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(Error::InvalidConfig("existing dnsmasq config is not a regular file"));
            }
            let existing = fs::read_to_string(conf_path).unwrap_or_default();
            if !has_warren_marker(&existing) {
                return Err(Error::InvalidConfig("existing dnsmasq config is not managed by warren"));
            }
            if existing == desired {
                return Ok(false);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::io(format!("inspecting {}", conf_path.display()))(e)),
    }
    write_atomic_public(conf_path, desired.as_bytes())
        .map_err(Error::io(format!("writing {}", conf_path.display())))?;
    Ok(true)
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

#[cfg(target_os = "linux")]
fn reload_openwrt_dnsmasq() {
    let init = Path::new("/etc/init.d/dnsmasq");
    if !init.is_file() {
        return;
    }
    match std::process::Command::new(init).arg("reload").output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            crate::log!(
                Warn,
                "dnsmasq reload failed",
                status = out.status,
                stderr = String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Err(e) => crate::log!(Warn, "cannot execute /etc/init.d/dnsmasq reload", error = e),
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
    fn openwrt_detection_requires_openwrt_release_file() {
        let dir = temp_dir("openwrt-detect");
        fs::create_dir_all(dir.join("etc/init.d")).unwrap();
        fs::create_dir_all(dir.join("etc/dnsmasq.d")).unwrap();
        fs::write(dir.join("etc/init.d/dnsmasq"), "#!/bin/sh\n").unwrap();

        // Standard Debian/Ubuntu host with dnsmasq init + confdir but no /etc/openwrt_release.
        assert_eq!(detect_openwrt_dnsmasq_path_under(&dir), None);

        // Adding /etc/openwrt_release enables OpenWrt detection.
        fs::write(dir.join("etc/openwrt_release"), "DISTRIB_ID='OpenWrt'\n").unwrap();
        assert_eq!(detect_openwrt_dnsmasq_path_under(&dir), Some(dir.join("etc/dnsmasq.d/warren.conf")));

        // Prefers /tmp/dnsmasq.d when present.
        fs::create_dir_all(dir.join("tmp/dnsmasq.d")).unwrap();
        assert_eq!(detect_openwrt_dnsmasq_path_under(&dir), Some(dir.join("tmp/dnsmasq.d/warren.conf")));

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
