//! OpenWrt update prerequisites and `luci-app-warren` synchronization.

use crate::error::{Error, Result};
use crate::{state, update_files};
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

const CURL_PATHS: [&str; 2] = ["/usr/bin/curl", "/bin/curl"];
const CA_BUNDLE_PATHS: [&str; 3] =
    ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem", "/etc/pki/tls/certs/ca-bundle.crt"];
const APK_PATHS: [&str; 4] = ["/usr/bin/apk", "/sbin/apk", "/bin/apk", "/usr/sbin/apk"];
const OPKG_PATHS: [&str; 4] = ["/bin/opkg", "/usr/bin/opkg", "/sbin/opkg", "/usr/sbin/opkg"];
const TAR_PATHS: [&str; 2] = ["/bin/tar", "/usr/bin/tar"];
const SAFE_PATH_ENV: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

fn err(what: &'static str, msg: impl Into<String>) -> Error {
    Error::io(what)(io::Error::other(msg.into()))
}

fn is_regular_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn find_trusted_executable(paths: &[&str]) -> Option<PathBuf> {
    // Keep the original path (not the symlink target) so BusyBox applets like `/bin/tar` keep their argv[0].
    paths
        .iter()
        .map(Path::new)
        .find(|p| update_files::protected_file(p).is_ok() && is_regular_executable(p))
        .map(Path::to_path_buf)
}

/// Availability of external prerequisites required to check and download updates over HTTPS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdatePrerequisites {
    pub curl: bool,
    pub ca_bundle: bool,
}

impl UpdatePrerequisites {
    /// Returns `true` when both `curl` and a non-empty system CA bundle are available.
    #[must_use]
    pub const fn ready(self) -> bool {
        self.curl && self.ca_bundle
    }

    /// Detects update prerequisites at the standard system locations.
    #[must_use]
    pub fn detect() -> Self {
        let curl_paths = CURL_PATHS.map(Path::new);
        let ca_paths = CA_BUNDLE_PATHS.map(Path::new);
        Self::detect_with_check(&curl_paths, &ca_paths, |p| {
            update_files::protected_file(p).is_ok() && is_regular_executable(p)
        })
    }

    /// Detects update prerequisites at caller-supplied locations (for tests).
    #[cfg(test)]
    #[must_use]
    pub fn detect_with(curl_paths: &[&Path], ca_paths: &[&Path]) -> Self {
        Self::detect_with_check(curl_paths, ca_paths, is_regular_executable)
    }

    fn detect_with_check(curl_paths: &[&Path], ca_paths: &[&Path], check_curl: impl Fn(&Path) -> bool) -> Self {
        let curl = curl_paths.iter().copied().any(check_curl);
        let ca_bundle = ca_paths.iter().any(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() > 0));
        Self { curl, ca_bundle }
    }
}

/// Returns `true` if `luci-app-warren` files are installed on the host.
#[must_use]
pub fn is_luci_installed() -> bool {
    is_luci_installed_in(Path::new("/"))
}

/// Returns `true` if `luci-app-warren` files exist under `root`.
#[must_use]
pub fn is_luci_installed_in(root: &Path) -> bool {
    root.join("usr/share/rpcd/ucode/luci.warren").is_file()
        || root.join("usr/share/luci/menu.d/luci-app-warren.json").is_file()
}

/// Validates a `luci-app-warren_<ver>_all.ipk` release asset filename.
#[must_use]
pub fn is_valid_luci_ipk_name(name: &str) -> bool {
    let Some(ver) = name.strip_prefix("luci-app-warren_").and_then(|s| s.strip_suffix("_all.ipk")) else {
        return false;
    };
    !ver.is_empty()
        && !ver.contains("..")
        && ver.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~' | b'-'))
}

/// Validates a 64-character ASCII hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Discovers the single `luci-app-warren` `.ipk` asset and its SHA-256 digest in `SHA256SUMS`.
pub fn find_luci_ipk(sums: &str) -> Result<Option<(String, String)>> {
    let mut found: Option<(String, String)> = None;
    for line in sums.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((hash, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let name = rest.trim_start().trim_start_matches('*');
        if !is_valid_luci_ipk_name(name) {
            continue;
        }
        if !is_valid_sha256(hash) {
            return Err(err("reading SHA256SUMS", format!("invalid SHA-256 checksum for {name}")));
        }
        if found.is_some() {
            return Err(err("reading SHA256SUMS", "multiple luci-app-warren packages in SHA256SUMS"));
        }
        found = Some((name.to_string(), hash.to_string()));
    }
    Ok(found)
}

/// Verifies `bytes` against an expected SHA-256 hex digest.
pub fn verify_luci_ipk(bytes: &[u8], expected_sha256: &str) -> Result<()> {
    if !is_valid_sha256(expected_sha256) {
        return Err(err("verifying luci-app-warren package", "invalid expected SHA-256 checksum"));
    }
    if !warren_proto::asset_sha256(bytes).eq_ignore_ascii_case(expected_sha256) {
        return Err(err("verifying luci-app-warren package", "LuCI package checksum mismatch"));
    }
    Ok(())
}

/// OpenWrt package manager detected on the router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageManager {
    Apk,
    Opkg,
}

/// Detects the OpenWrt package manager, preferring `apk` over `opkg`.
#[must_use]
pub fn detect_package_manager() -> Option<PackageManager> {
    let apk_paths = APK_PATHS.map(Path::new);
    let opkg_paths = OPKG_PATHS.map(Path::new);
    detect_package_manager_with(&apk_paths, &opkg_paths, |p| {
        update_files::protected_file(p).is_ok() && is_regular_executable(p)
    })
}

/// Detects the OpenWrt package manager using caller-supplied candidate binary paths.
#[cfg(test)]
#[must_use]
pub fn detect_package_manager_in(apk_paths: &[&Path], opkg_paths: &[&Path]) -> Option<PackageManager> {
    detect_package_manager_with(apk_paths, opkg_paths, is_regular_executable)
}

fn detect_package_manager_with(
    apk_paths: &[&Path],
    opkg_paths: &[&Path],
    check: impl Fn(&Path) -> bool,
) -> Option<PackageManager> {
    if apk_paths.iter().copied().any(&check) {
        Some(PackageManager::Apk)
    } else if opkg_paths.iter().copied().any(check) {
        Some(PackageManager::Opkg)
    } else {
        None
    }
}

/// Removes OpenWrt `LuCI` index and module caches under `tmp_dir`.
pub fn clear_luci_caches(tmp_dir: &Path) -> Result<()> {
    remove_if_exists(&tmp_dir.join("luci-indexcache"))?;
    match fs::read_dir(tmp_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(Error::io(format!("reading {}", tmp_dir.display())))?;
                if entry.file_name().as_encoded_bytes().starts_with(b"luci-indexcache.") {
                    remove_if_exists(&entry.path())?;
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::io(format!("reading {}", tmp_dir.display()))(e)),
    }
    let modulecache = tmp_dir.join("luci-modulecache");
    match fs::remove_dir_all(&modulecache) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::io(format!("removing {}", modulecache.display()))(e)),
    }
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::io(format!("removing {}", path.display()))(e)),
    }
}

/// Best-effort reload of OpenWrt's `rpcd` init script after installing `LuCI` files.
pub fn reload_rpcd(init_script: &Path) {
    if !is_regular_executable(init_script) {
        return;
    }
    match Command::new(init_script)
        .arg("reload")
        .env_clear()
        .env("PATH", SAFE_PATH_ENV)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let detail = String::from_utf8_lossy(&out.stderr);
            crate::log!(
                Warn,
                "rpcd reload returned non-zero status",
                script = init_script.display(),
                status = out.status,
                stderr = detail.trim(),
            );
        }
        Err(e) => {
            crate::log!(Warn, "failed to reload rpcd", script = init_script.display(), error = e);
        }
    }
}

/// Environment configuration for `install_verified_ipk_with`.
pub struct InstallEnv {
    pub package_manager: Option<PackageManager>,
    pub opkg_bin: Option<PathBuf>,
    pub tar_bin: Option<PathBuf>,
    pub root: PathBuf,
    pub tmp_dir: PathBuf,
    pub rpcd_init: PathBuf,
    pub work_parent: PathBuf,
    pub require_protected_ipk: bool,
}

impl InstallEnv {
    fn system() -> Self {
        let package_manager = detect_package_manager();
        let opkg_bin =
            (package_manager == Some(PackageManager::Opkg)).then(|| find_trusted_executable(&OPKG_PATHS)).flatten();
        Self {
            package_manager,
            opkg_bin,
            tar_bin: find_trusted_executable(&TAR_PATHS),
            root: PathBuf::from("/"),
            tmp_dir: PathBuf::from("/tmp"),
            rpcd_init: PathBuf::from("/etc/init.d/rpcd"),
            work_parent: PathBuf::from("/tmp"),
            require_protected_ipk: true,
        }
    }
}

struct PrivateTempDir(PathBuf);

impl PrivateTempDir {
    fn new(parent: &Path) -> Result<Self> {
        let suffix = warren_proto::codec::hex_encode(&state::random_bytes::<8>()?);
        let path = parent.join(format!("warren-luci-{suffix}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(Error::io(format!("creating temporary directory {}", path.display())))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Verifies and installs a staged `luci-app-warren` `.ipk` on OpenWrt.
pub fn install_verified_ipk(ipk_path: &Path, filename: &str, expected_sha256: &str) -> Result<()> {
    install_verified_ipk_with(&InstallEnv::system(), ipk_path, filename, expected_sha256)
}

/// Verifies and installs a staged `luci-app-warren` `.ipk` using the given environment.
pub fn install_verified_ipk_with(
    env: &InstallEnv,
    ipk_path: &Path,
    filename: &str,
    expected_sha256: &str,
) -> Result<()> {
    if !is_valid_luci_ipk_name(filename) {
        return Err(err("installing luci-app-warren", format!("invalid package filename {filename:?}")));
    }
    let read_path = if env.require_protected_ipk { update_files::protected_file(ipk_path)? } else { ipk_path.into() };
    let bytes = fs::read(&read_path).map_err(Error::io(format!("reading {}", read_path.display())))?;
    verify_luci_ipk(&bytes, expected_sha256)?;

    let Some(pm) = env.package_manager else {
        return Err(err("installing luci-app-warren", "no OpenWrt package manager (apk or opkg) found"));
    };
    match pm {
        PackageManager::Opkg => install_opkg(env, filename, &bytes)?,
        PackageManager::Apk => install_apk(env, filename, &bytes)?,
    }
    clear_luci_caches(&env.tmp_dir)?;
    reload_rpcd(&env.rpcd_init);
    Ok(())
}

fn write_private_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
        .map_err(Error::io(format!("creating {}", path.display())))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(Error::io(format!("writing {}", path.display())))
}

fn install_opkg(env: &InstallEnv, filename: &str, bytes: &[u8]) -> Result<()> {
    let opkg_bin =
        env.opkg_bin.as_deref().ok_or_else(|| err("installing luci-app-warren", "opkg binary was not found"))?;
    let work = PrivateTempDir::new(&env.work_parent)?;
    let staged_ipk = work.path().join(filename);
    write_private_new(&staged_ipk, bytes)?;

    let out = Command::new(opkg_bin)
        .args(["install", "--force-downgrade"])
        .arg(&staged_ipk)
        .env_clear()
        .env("PATH", SAFE_PATH_ENV)
        .stdin(Stdio::null())
        .output()
        .map_err(Error::io("running opkg install"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
        return Err(err("running opkg install", format!("opkg exited with {}: {detail}", out.status)));
    }
    Ok(())
}

fn run_tar(tar_bin: &Path, args: &[&std::ffi::OsStr], what: &'static str) -> Result<Vec<u8>> {
    let out = Command::new(tar_bin)
        .args(args)
        .env_clear()
        .env("PATH", SAFE_PATH_ENV)
        .stdin(Stdio::null())
        .output()
        .map_err(Error::io(what))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(err(what, format!("tar exited with {}: {}", out.status, stderr.trim())));
    }
    Ok(out.stdout)
}

fn validate_tar_verbose_types(listing: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(listing)
        .map_err(|_| err("inspecting luci-app-warren archive", "archive listing contains non-UTF-8 data"))?;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        match line.as_bytes().first() {
            Some(b'-' | b'd') => {}
            _ => {
                return Err(err(
                    "inspecting luci-app-warren archive",
                    format!("disallowed archive entry type: {line:?}"),
                ));
            }
        }
    }
    Ok(())
}

fn validate_tar_listing(listing: &[u8], require_luci_prefix: bool) -> Result<()> {
    let text = std::str::from_utf8(listing)
        .map_err(|_| err("inspecting luci-app-warren archive", "archive contains non-UTF-8 entry path"))?;
    for raw in text.lines() {
        let entry = raw.trim_end_matches('/');
        if entry.is_empty() || entry == "." {
            continue;
        }
        if entry.starts_with('/') {
            return Err(err("inspecting luci-app-warren archive", format!("absolute path in archive: {raw:?}")));
        }
        let mut normalized = PathBuf::new();
        for comp in Path::new(entry).components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(part) => normalized.push(part),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(err("inspecting luci-app-warren archive", format!("unsafe path in archive: {raw:?}")));
                }
            }
        }
        if normalized.as_os_str().is_empty() {
            continue;
        }
        if require_luci_prefix && !is_allowed_luci_rel_path(&normalized, true) {
            return Err(err(
                "inspecting luci-app-warren archive",
                format!("unexpected destination path in archive: {}", normalized.display()),
            ));
        }
    }
    Ok(())
}

fn is_allowed_luci_rel_path(rel: &Path, is_dir: bool) -> bool {
    let mut comps = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(part) => comps.push(part),
            _ => return false,
        }
    }
    match comps.as_slice() {
        [a, b, c, _, ..] if *a == "usr" && *b == "share" && (*c == "luci" || *c == "rpcd") => true,
        [a, b, _, ..] if *a == "www" && *b == "luci-static" => true,
        [a] if is_dir && (*a == "usr" || *a == "www") => true,
        [a, b] if is_dir && ((*a == "usr" && *b == "share") || (*a == "www" && *b == "luci-static")) => true,
        [a, b, c] if is_dir && *a == "usr" && *b == "share" && (*c == "luci" || *c == "rpcd") => true,
        _ => false,
    }
}

struct ExtractedFile {
    rel: PathBuf,
    src: PathBuf,
    mode: u32,
}

fn collect_extracted_files(base: &Path, rel_dir: &Path, out: &mut Vec<ExtractedFile>) -> Result<()> {
    let dir_path = if rel_dir.as_os_str().is_empty() { base.to_path_buf() } else { base.join(rel_dir) };
    let mut entries: Vec<_> = fs::read_dir(&dir_path)
        .map_err(Error::io(format!("reading {}", dir_path.display())))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Error::io(format!("reading {}", dir_path.display())))?;
    entries.sort_by_key(fs::DirEntry::file_name);

    for entry in entries {
        let name = entry.file_name();
        let rel = rel_dir.join(&name);
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(Error::io(format!("inspecting {}", path.display())))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(err("validating luci-app-warren files", format!("symlink not allowed: {}", rel.display())));
        }
        if !is_allowed_luci_rel_path(&rel, ft.is_dir()) {
            return Err(err(
                "validating luci-app-warren files",
                format!("unexpected path in package: {}", rel.display()),
            ));
        }
        if ft.is_dir() {
            collect_extracted_files(base, &rel, out)?;
        } else if ft.is_file() {
            if meta.nlink() > 1 {
                return Err(err(
                    "validating luci-app-warren files",
                    format!("hardlink not allowed: {}", rel.display()),
                ));
            }
            let mode = if meta.permissions().mode() & 0o111 != 0 { 0o755 } else { 0o644 };
            out.push(ExtractedFile { rel, src: path, mode });
        } else {
            return Err(err(
                "validating luci-app-warren files",
                format!("special file not allowed: {}", rel.display()),
            ));
        }
    }
    Ok(())
}

fn atomic_install_file(src: &Path, dest: &Path, mode: u32) -> Result<()> {
    let bytes = fs::read(src).map_err(Error::io(format!("reading {}", src.display())))?;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| err("installing luci-app-warren file", format!("missing parent for {}", dest.display())))?;
    fs::create_dir_all(parent).map_err(Error::io(format!("creating {}", parent.display())))?;

    let mut tmp_os = OsString::from(dest.as_os_str());
    tmp_os.push(".new");
    let tmp = PathBuf::from(tmp_os);
    remove_if_exists(&tmp)?;

    let write_res = (|| -> io::Result<()> {
        let mut file =
            OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_NOFOLLOW).mode(0o600).open(&tmp)?;
        file.write_all(&bytes)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, dest)?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res.map_err(Error::io(format!("installing {}", dest.display())))
}

fn install_apk(env: &InstallEnv, filename: &str, bytes: &[u8]) -> Result<()> {
    let tar_bin =
        env.tar_bin.as_deref().ok_or_else(|| err("installing luci-app-warren", "tar binary was not found"))?;
    let work = PrivateTempDir::new(&env.work_parent)?;
    let pkg_dir = work.path().join("pkg");
    let data_dir = work.path().join("data");
    for dir in [&pkg_dir, &data_dir] {
        DirBuilder::new().mode(0o700).create(dir).map_err(Error::io(format!("creating {}", dir.display())))?;
    }
    let staged_ipk = work.path().join(filename);
    write_private_new(&staged_ipk, bytes)?;

    let outer_list = run_tar(tar_bin, &["-tzf".as_ref(), staged_ipk.as_os_str()], "listing luci-app-warren package")?;
    validate_tar_listing(&outer_list, false)?;
    let outer_verbose =
        run_tar(tar_bin, &["-tvzf".as_ref(), staged_ipk.as_os_str()], "inspecting luci-app-warren package")?;
    validate_tar_verbose_types(&outer_verbose)?;
    run_tar(
        tar_bin,
        &["-xzf".as_ref(), staged_ipk.as_os_str(), "-C".as_ref(), pkg_dir.as_os_str()],
        "unpacking luci-app-warren package",
    )?;

    let data_tar = pkg_dir.join("data.tar.gz");
    let data_meta =
        fs::symlink_metadata(&data_tar).map_err(Error::io("checking data.tar.gz inside luci-app-warren package"))?;
    if !data_meta.file_type().is_file() {
        return Err(err("unpacking luci-app-warren package", "data.tar.gz is not a regular file"));
    }

    let data_list = run_tar(tar_bin, &["-tzf".as_ref(), data_tar.as_os_str()], "listing luci-app-warren data")?;
    validate_tar_listing(&data_list, true)?;
    let data_verbose = run_tar(tar_bin, &["-tvzf".as_ref(), data_tar.as_os_str()], "inspecting luci-app-warren data")?;
    validate_tar_verbose_types(&data_verbose)?;
    run_tar(
        tar_bin,
        &["-xzf".as_ref(), data_tar.as_os_str(), "-C".as_ref(), data_dir.as_os_str()],
        "unpacking luci-app-warren data",
    )?;

    let mut files = Vec::new();
    collect_extracted_files(&data_dir, Path::new(""), &mut files)?;
    if files.is_empty() {
        return Err(err("installing luci-app-warren", "empty luci-app-warren package"));
    }
    for file in &files {
        atomic_install_file(&file.src, &env.root.join(&file.rel), file.mode)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;

    fn sample_hash(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn system_tar() -> PathBuf {
        ["/usr/bin/tar", "/bin/tar"].into_iter().map(PathBuf::from).find(|p| is_regular_executable(p)).unwrap()
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut child =
            Command::new("gzip").args(["-n", "-c"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(raw).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        out.stdout
    }

    enum TarEntry<'a> {
        File { path: &'a str, mode: u32, data: &'a [u8] },
        Symlink { path: &'a str, target: &'a str },
        Hardlink { path: &'a str, target: &'a str },
    }

    fn write_octal(buf: &mut [u8], val: u64) {
        let s = format!("{val:0width$o}\0", width = buf.len() - 1);
        buf.copy_from_slice(&s.as_bytes()[..buf.len()]);
    }

    fn build_tar_gz(entries: &[TarEntry<'_>]) -> Vec<u8> {
        let mut tar = Vec::new();
        for entry in entries {
            let mut hdr = [0u8; 512];
            let (path, mode, size, typeflag, linkname, data): (&str, u32, usize, u8, &str, &[u8]) = match entry {
                TarEntry::File { path, mode, data } => (path, *mode, data.len(), b'0', "", data),
                TarEntry::Symlink { path, target } => (path, 0o777, 0, b'2', target, &[]),
                TarEntry::Hardlink { path, target } => (path, 0o644, 0, b'1', target, &[]),
            };
            let pb = path.as_bytes();
            hdr[..pb.len()].copy_from_slice(pb);
            write_octal(&mut hdr[100..108], u64::from(mode));
            write_octal(&mut hdr[108..116], 0);
            write_octal(&mut hdr[116..124], 0);
            write_octal(&mut hdr[124..136], size as u64);
            write_octal(&mut hdr[136..148], 0);
            hdr[148..156].fill(b' ');
            hdr[156] = typeflag;
            let lb = linkname.as_bytes();
            hdr[157..157 + lb.len()].copy_from_slice(lb);
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            let csum_str = format!("{csum:06o}\0 ");
            hdr[148..156].copy_from_slice(csum_str.as_bytes());
            tar.extend_from_slice(&hdr);
            tar.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            tar.extend(std::iter::repeat_n(0u8, pad));
        }
        tar.extend(std::iter::repeat_n(0u8, 1024));
        gzip_bytes(&tar)
    }

    fn build_ipk(data_entries: &[TarEntry<'_>]) -> Vec<u8> {
        let data_gz = build_tar_gz(data_entries);
        let control_gz = build_tar_gz(&[TarEntry::File {
            path: "./control",
            mode: 0o644,
            data: b"Package: luci-app-warren\nVersion: 0.5.0\nArchitecture: all\n",
        }]);
        build_tar_gz(&[
            TarEntry::File { path: "./debian-binary", mode: 0o644, data: b"2.0\n" },
            TarEntry::File { path: "./control.tar.gz", mode: 0o644, data: &control_gz },
            TarEntry::File { path: "./data.tar.gz", mode: 0o644, data: &data_gz },
        ])
    }

    #[test]
    fn validates_and_finds_luci_ipk_in_sha256sums() {
        let h1 = sample_hash('a');
        let h2 = sample_hash('B');

        assert!(is_valid_luci_ipk_name("luci-app-warren_0.5.0_all.ipk"));
        assert!(is_valid_luci_ipk_name("luci-app-warren_0.4.0-main.12.gabcdef1+1~rc_all.ipk"));
        for bad in [
            "",
            "luci-app-warren__all.ipk",
            "luci-app-warren_../evil_all.ipk",
            "luci-app-warren_1.0..2_all.ipk",
            "luci-app-warren_1.0/2_all.ipk",
            "luci-app-warren_1.0 2_all.ipk",
            "luci-app-warren_1.0.0_x86_64.ipk",
            "warren_0.5.0_all.ipk",
        ] {
            assert!(!is_valid_luci_ipk_name(bad), "expected invalid: {bad:?}");
        }

        // Release semver
        let sums = format!("{h1}  warren-linux-x86_64\n{h2}  luci-app-warren_0.5.0_all.ipk\n");
        assert_eq!(find_luci_ipk(&sums).unwrap(), Some(("luci-app-warren_0.5.0_all.ipk".into(), h2.clone())));

        // Main-channel version with `*` binary prefix
        let main_sums = format!("{h1} *luci-app-warren_0.4.0-main.42.g1234abc_all.ipk\n");
        assert_eq!(
            find_luci_ipk(&main_sums).unwrap(),
            Some(("luci-app-warren_0.4.0-main.42.g1234abc_all.ipk".into(), h1.clone()))
        );

        // Absent IPK
        assert_eq!(find_luci_ipk(&format!("{h1}  warren-linux-aarch64\n")).unwrap(), None);

        // Invalid filename ignored
        assert_eq!(find_luci_ipk(&format!("{h1}  luci-app-warren_../bad_all.ipk\n")).unwrap(), None);

        // Duplicate IPKs rejected
        let dup = format!("{h1}  luci-app-warren_0.5.0_all.ipk\n{h2}  luci-app-warren_0.5.1_all.ipk\n");
        assert!(find_luci_ipk(&dup).unwrap_err().to_string().contains("multiple luci-app-warren packages"));

        // Malformed checksum rejected
        assert!(find_luci_ipk("not-a-valid-sha  luci-app-warren_0.5.0_all.ipk\n").is_err());
        assert!(find_luci_ipk(&format!("{}z  luci-app-warren_0.5.0_all.ipk\n", "a".repeat(63))).is_err());
    }

    #[test]
    fn verifies_luci_ipk_sha256() {
        let data = b"verified-ipk-payload";
        let lower = warren_proto::asset_sha256(data);
        let upper = lower.to_uppercase();
        verify_luci_ipk(data, &lower).unwrap();
        verify_luci_ipk(data, &upper).unwrap();
        assert!(verify_luci_ipk(b"tampered", &lower).is_err());
        assert!(verify_luci_ipk(data, "short").is_err());
    }

    #[test]
    fn detects_luci_installation_and_package_manager() {
        let dir = TempDir::new("luci-detect");
        assert!(!is_luci_installed_in(dir.path()));

        let rpcd = dir.join("usr/share/rpcd/ucode/luci.warren");
        fs::create_dir_all(rpcd.parent().unwrap()).unwrap();
        fs::write(&rpcd, b"export default {};\n").unwrap();
        assert!(is_luci_installed_in(dir.path()));
        fs::remove_file(&rpcd).unwrap();
        assert!(!is_luci_installed_in(dir.path()));

        let menu = dir.join("usr/share/luci/menu.d/luci-app-warren.json");
        fs::create_dir_all(menu.parent().unwrap()).unwrap();
        fs::write(&menu, b"{}\n").unwrap();
        assert!(is_luci_installed_in(dir.path()));

        // Package manager detection
        let apk = dir.join("apk");
        let opkg = dir.join("opkg");
        assert_eq!(detect_package_manager_in(&[&apk], &[&opkg]), None);

        fs::write(&opkg, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&opkg, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(detect_package_manager_in(&[&apk], &[&opkg]), Some(PackageManager::Opkg));

        // Non-executable apk is ignored
        fs::write(&apk, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&apk, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(detect_package_manager_in(&[&apk], &[&opkg]), Some(PackageManager::Opkg));

        // Executable apk takes precedence over opkg
        fs::set_permissions(&apk, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(detect_package_manager_in(&[&apk], &[&opkg]), Some(PackageManager::Apk));
    }

    #[test]
    fn detects_update_prerequisites() {
        let dir = TempDir::new("prereqs");
        let curl = dir.join("curl");
        let ca = dir.join("ca-certificates.crt");

        // Both missing
        let p = UpdatePrerequisites::detect_with(&[&curl], &[&ca]);
        assert_eq!(p, UpdatePrerequisites { curl: false, ca_bundle: false });
        assert!(!p.ready());

        // Missing curl, valid CA
        fs::write(&ca, b"-----BEGIN CERTIFICATE-----\n").unwrap();
        let p = UpdatePrerequisites::detect_with(&[&curl], &[&ca]);
        assert_eq!(p, UpdatePrerequisites { curl: false, ca_bundle: true });
        assert!(!p.ready());

        // Non-executable curl treated as missing
        fs::write(&curl, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o644)).unwrap();
        let p = UpdatePrerequisites::detect_with(&[&curl], &[&ca]);
        assert_eq!(p, UpdatePrerequisites { curl: false, ca_bundle: true });
        assert!(!p.ready());

        // Empty CA bundle treated as missing
        fs::write(&ca, b"").unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();
        let p = UpdatePrerequisites::detect_with(&[&curl], &[&ca]);
        assert_eq!(p, UpdatePrerequisites { curl: true, ca_bundle: false });
        assert!(!p.ready());

        // Missing CA bundle
        fs::remove_file(&ca).unwrap();
        let p = UpdatePrerequisites::detect_with(&[&curl], &[&ca]);
        assert_eq!(p, UpdatePrerequisites { curl: true, ca_bundle: false });
        assert!(!p.ready());

        // Both ready (including via symlinked CA)
        let real_ca = dir.join("real.crt");
        fs::write(&real_ca, b"cert-data").unwrap();
        std::os::unix::fs::symlink(&real_ca, &ca).unwrap();
        let p = UpdatePrerequisites::detect_with(&[&curl], &[&ca]);
        assert_eq!(p, UpdatePrerequisites { curl: true, ca_bundle: true });
        assert!(p.ready());
    }

    #[test]
    fn installs_verified_ipk_in_apk_mode_and_clears_caches() {
        let dir = TempDir::new("luci-apk");
        let root = dir.join("root");
        let tmp_dir = dir.join("tmp");
        let work_parent = dir.join("work");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(tmp_dir.join("luci-modulecache/sub")).unwrap();
        fs::create_dir_all(&work_parent).unwrap();
        fs::write(tmp_dir.join("luci-indexcache"), b"stale").unwrap();
        fs::write(tmp_dir.join("luci-indexcache.en.json"), b"stale").unwrap();
        fs::write(tmp_dir.join("luci-modulecache/sub/mod.js"), b"stale").unwrap();
        fs::write(tmp_dir.join("unrelated"), b"keep").unwrap();

        let rpcd_log = dir.join("rpcd.log");
        let rpcd_init = dir.join("rpcd");
        fs::write(&rpcd_init, format!("#!/bin/sh\necho \"$@\" >> \"{}\"\n", rpcd_log.display())).unwrap();
        fs::set_permissions(&rpcd_init, fs::Permissions::from_mode(0o755)).unwrap();

        let ipk_bytes = build_ipk(&[
            TarEntry::File { path: "./usr/share/rpcd/ucode/luci.warren", mode: 0o644, data: b"ucode-body" },
            TarEntry::File { path: "./usr/share/rpcd/ucode/warren-helper", mode: 0o755, data: b"#!/bin/sh\n" },
            TarEntry::File { path: "./usr/share/luci/menu.d/luci-app-warren.json", mode: 0o644, data: b"{}" },
            TarEntry::File { path: "./www/luci-static/resources/view/warren/status.js", mode: 0o644, data: b"js-body" },
        ]);
        let ipk_path = dir.join("staged.ipk");
        fs::write(&ipk_path, &ipk_bytes).unwrap();
        let expected = warren_proto::asset_sha256(&ipk_bytes);

        let env = InstallEnv {
            package_manager: Some(PackageManager::Apk),
            opkg_bin: None,
            tar_bin: Some(system_tar()),
            root: root.clone(),
            tmp_dir: tmp_dir.clone(),
            rpcd_init,
            work_parent: work_parent.clone(),
            require_protected_ipk: false,
        };
        install_verified_ipk_with(&env, &ipk_path, "luci-app-warren_0.5.0_all.ipk", &expected).unwrap();

        let ucode = root.join("usr/share/rpcd/ucode/luci.warren");
        let helper = root.join("usr/share/rpcd/ucode/warren-helper");
        let menu = root.join("usr/share/luci/menu.d/luci-app-warren.json");
        let js = root.join("www/luci-static/resources/view/warren/status.js");
        assert_eq!(fs::read(&ucode).unwrap(), b"ucode-body");
        assert_eq!(fs::metadata(&ucode).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(fs::read(&helper).unwrap(), b"#!/bin/sh\n");
        assert_eq!(fs::metadata(&helper).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::read(&menu).unwrap(), b"{}");
        assert_eq!(fs::read(&js).unwrap(), b"js-body");
        assert_eq!(fs::metadata(&js).unwrap().permissions().mode() & 0o777, 0o644);

        assert!(!tmp_dir.join("luci-indexcache").exists());
        assert!(!tmp_dir.join("luci-indexcache.en.json").exists());
        assert!(!tmp_dir.join("luci-modulecache").exists());
        assert_eq!(fs::read(tmp_dir.join("unrelated")).unwrap(), b"keep");
        assert_eq!(fs::read_to_string(&rpcd_log).unwrap().trim(), "reload");
        assert_eq!(fs::read_dir(&work_parent).unwrap().count(), 0);
    }

    #[test]
    fn apk_mode_rejects_path_traversal_links_and_unexpected_paths() {
        let dir = TempDir::new("luci-apk-bad");
        let root = dir.join("root");
        let tmp_dir = dir.join("tmp");
        let work_parent = dir.join("work");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        fs::create_dir_all(&work_parent).unwrap();

        // Wrap real tar so we can verify `-xzf` is never called on rejected data.tar.gz archives.
        let extract_log = dir.join("data-extract.log");
        let tar_wrapper = dir.join("tar-wrapper");
        let real_tar = system_tar();
        fs::write(
            &tar_wrapper,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"-xzf\" ]; then\n  case \"$2\" in */data.tar.gz) echo \"$*\" >> \"{}\" ;; esac\nfi\nexec \"{}\" \"$@\"\n",
                extract_log.display(),
                real_tar.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&tar_wrapper, fs::Permissions::from_mode(0o755)).unwrap();

        let env = InstallEnv {
            package_manager: Some(PackageManager::Apk),
            opkg_bin: None,
            tar_bin: Some(tar_wrapper),
            root: root.clone(),
            tmp_dir,
            rpcd_init: dir.join("no-rpcd"),
            work_parent,
            require_protected_ipk: false,
        };

        let cases: [(&str, Vec<TarEntry<'_>>); 8] = [
            ("traversal", vec![TarEntry::File { path: "../escape", mode: 0o644, data: b"bad" }]),
            ("nested-traversal", vec![TarEntry::File { path: "usr/../../escape", mode: 0o644, data: b"bad" }]),
            ("outside-prefix", vec![TarEntry::File { path: "etc/shadow", mode: 0o644, data: b"bad" }]),
            ("usr-bin", vec![TarEntry::File { path: "usr/bin/evil", mode: 0o755, data: b"bad" }]),
            ("usr-sbin", vec![TarEntry::File { path: "usr/sbin/evil", mode: 0o755, data: b"bad" }]),
            ("www-cgi-bin", vec![TarEntry::File { path: "www/cgi-bin/evil", mode: 0o755, data: b"bad" }]),
            ("symlink", vec![TarEntry::Symlink { path: "usr/share/rpcd/ucode/luci.warren", target: "/etc/passwd" }]),
            (
                "hardlink",
                vec![
                    TarEntry::File { path: "usr/share/rpcd/ucode/luci.warren", mode: 0o644, data: b"ok" },
                    TarEntry::Hardlink {
                        path: "usr/share/rpcd/ucode/luci.warren.link",
                        target: "usr/share/rpcd/ucode/luci.warren",
                    },
                ],
            ),
        ];

        for (label, entries) in cases {
            let ipk = build_ipk(&entries);
            let path = dir.join(format!("{label}.ipk"));
            fs::write(&path, &ipk).unwrap();
            let sha = warren_proto::asset_sha256(&ipk);
            let err = install_verified_ipk_with(&env, &path, "luci-app-warren_0.5.0_all.ipk", &sha).unwrap_err();
            assert!(!extract_log.exists(), "case {label} should be rejected before extracting data.tar.gz");
            assert!(!root.join("etc/shadow").exists(), "case {label} wrote outside root");
            assert!(!root.join("usr/bin/evil").exists(), "case {label} wrote usr/bin/evil");
            assert!(!root.join("usr/sbin/evil").exists(), "case {label} wrote usr/sbin/evil");
            assert!(!root.join("www/cgi-bin/evil").exists(), "case {label} wrote www/cgi-bin/evil");
            assert!(!dir.join("escape").exists(), "case {label} escaped root");
            assert!(!err.to_string().is_empty(), "case {label}");
        }

        // Also reject outer .ipk containing a symlink before extracting pkg/.
        let outer_sym = build_tar_gz(&[
            TarEntry::File { path: "./debian-binary", mode: 0o644, data: b"2.0\n" },
            TarEntry::Symlink { path: "./data.tar.gz", target: "/etc/passwd" },
        ]);
        let outer_path = dir.join("outer-sym.ipk");
        fs::write(&outer_path, &outer_sym).unwrap();
        let outer_sha = warren_proto::asset_sha256(&outer_sym);
        let err =
            install_verified_ipk_with(&env, &outer_path, "luci-app-warren_0.5.0_all.ipk", &outer_sha).unwrap_err();
        assert!(err.to_string().contains("disallowed archive entry type"));

        // Direct defense-in-depth check: collect_extracted_files rejects hardlinked files (nlink > 1).
        let extracted = dir.join("extracted");
        let ucode_dir = extracted.join("usr/share/rpcd/ucode");
        fs::create_dir_all(&ucode_dir).unwrap();
        let orig = ucode_dir.join("a");
        fs::write(&orig, b"body").unwrap();
        fs::hard_link(&orig, ucode_dir.join("b")).unwrap();
        let mut collected = Vec::new();
        let err = collect_extracted_files(&extracted, Path::new(""), &mut collected).unwrap_err();
        assert!(err.to_string().contains("hardlink not allowed"));
    }

    #[test]
    fn installs_verified_ipk_in_opkg_mode_and_checks_hash_before_invoking_tools() {
        let dir = TempDir::new("luci-opkg");
        let tmp_dir = dir.join("tmp");
        let work_parent = dir.join("work");
        fs::create_dir_all(&tmp_dir).unwrap();
        fs::create_dir_all(&work_parent).unwrap();
        fs::write(tmp_dir.join("luci-indexcache"), b"stale").unwrap();
        fs::write(tmp_dir.join("luci-indexcache.ru"), b"stale").unwrap();
        fs::create_dir_all(tmp_dir.join("luci-modulecache")).unwrap();

        let opkg_log = dir.join("opkg.log");
        let fake_opkg = dir.join("opkg");
        fs::write(
            &fake_opkg,
            format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\ntest -f \"$3\"\n", opkg_log.display()),
        )
        .unwrap();
        fs::set_permissions(&fake_opkg, fs::Permissions::from_mode(0o755)).unwrap();

        let rpcd_log = dir.join("rpcd.log");
        let fake_rpcd = dir.join("rpcd");
        fs::write(&fake_rpcd, format!("#!/bin/sh\necho \"$@\" >> \"{}\"\n", rpcd_log.display())).unwrap();
        fs::set_permissions(&fake_rpcd, fs::Permissions::from_mode(0o755)).unwrap();

        let ipk_bytes = b"fake-opkg-ipk-bytes";
        let ipk_path = dir.join("staged.ipk");
        fs::write(&ipk_path, ipk_bytes).unwrap();
        let good_sha = warren_proto::asset_sha256(ipk_bytes);
        let bad_sha = sample_hash('0');

        let env = InstallEnv {
            package_manager: Some(PackageManager::Opkg),
            opkg_bin: Some(fake_opkg),
            tar_bin: Some(system_tar()),
            root: dir.join("root"),
            tmp_dir: tmp_dir.clone(),
            rpcd_init: fake_rpcd,
            work_parent: work_parent.clone(),
            require_protected_ipk: false,
        };

        // Checksum mismatch must fail BEFORE invoking opkg or clearing caches.
        assert!(install_verified_ipk_with(&env, &ipk_path, "luci-app-warren_0.5.0_all.ipk", &bad_sha).is_err());
        assert!(!opkg_log.exists());
        assert!(!rpcd_log.exists());
        assert!(tmp_dir.join("luci-indexcache").exists());

        // Valid checksum invokes opkg install --force-downgrade <temp>/<filename>, clears caches, reloads rpcd.
        install_verified_ipk_with(&env, &ipk_path, "luci-app-warren_0.5.0_all.ipk", &good_sha).unwrap();
        let logged = fs::read_to_string(&opkg_log).unwrap();
        assert!(logged.starts_with("install --force-downgrade "), "unexpected opkg args: {logged}");
        assert!(logged.trim().ends_with("/luci-app-warren_0.5.0_all.ipk"), "unexpected opkg path: {logged}");
        assert!(!tmp_dir.join("luci-indexcache").exists());
        assert!(!tmp_dir.join("luci-indexcache.ru").exists());
        assert!(!tmp_dir.join("luci-modulecache").exists());
        assert_eq!(fs::read_to_string(&rpcd_log).unwrap().trim(), "reload");
        assert_eq!(fs::read_dir(&work_parent).unwrap().count(), 0);

        // Missing package manager fails cleanly after verification.
        let no_pm = InstallEnv { package_manager: None, ..env };
        let err = install_verified_ipk_with(&no_pm, &ipk_path, "luci-app-warren_0.5.0_all.ipk", &good_sha).unwrap_err();
        assert!(err.to_string().contains("no OpenWrt package manager"));
    }
}
