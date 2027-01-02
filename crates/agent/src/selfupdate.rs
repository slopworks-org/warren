//! Installs official releases independently of the device's control server.

use crate::error::{Error, Result};
use crate::openwrt_luci::{self, UpdatePrerequisites};
use crate::state::{self, Paths, Saved};
use crate::update_files::{
    check_root_dir, check_root_file, lock, open_dir, protected_dir, protected_file, runtime_dir, try_lock,
};
use crate::update_service::{self, ActivationStatus, Binary, Installation, Request};
use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use warren_proto::{
    MAIN_CHANNEL_MANIFEST, MAIN_CHANNEL_TAG, RELEASE_REPO, UpdateChannel, VERSION, is_update_available,
};

pub const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const HTTPS_HELP: &str = "install curl and the system CA certificates (OpenWrt packages: curl and ca-bundle), then check HTTPS access to github.com";

fn err(what: &'static str, msg: impl Into<String>) -> Error {
    Error::io(what)(io::Error::other(msg.into()))
}

fn curl(timeout: Duration) -> Result<Command> {
    let bin = ["/usr/bin/curl", "/bin/curl"]
        .into_iter()
        .find_map(|path| protected_file(Path::new(path)).ok())
        .ok_or_else(|| err("finding a trusted HTTPS downloader", "system curl was not found in /usr/bin or /bin"))?;
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .args(["-q", "--proto", "=https", "--proto-redir", "=https", "--fail", "--silent", "--show-error"])
        .args(["--max-time", &timeout.as_secs().to_string()]);
    Ok(cmd)
}

fn lookup_curl(timeout: Duration) -> Result<Command> {
    let mut cmd = curl(timeout)?;
    // Informational lookups do not need privileged filesystem access.
    let sudo_id = |key| std::env::var(key).ok()?.parse::<u32>().ok();
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0
        && let (Some(uid), Some(gid)) = (sudo_id("SUDO_UID"), sudo_id("SUDO_GID"))
        && uid != 0
    {
        cmd.uid(uid).gid(gid);
    }
    Ok(cmd)
}

fn fetch(cmd: &mut Command, what: &str) -> Result<Vec<u8>> {
    let out = cmd.output().map_err(Error::io("starting the trusted HTTPS downloader"))?;
    if !out.status.success() {
        return Err(Error::io(what)(io::Error::other(String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(out.stdout)
}

fn release_tag(url: &str) -> Option<String> {
    let version = url.trim().strip_prefix(&format!("https://github.com/{RELEASE_REPO}/releases/tag/v"))?;
    let (major, minor, patch) = warren_proto::parse_version(version)?;
    (version == format!("{major}.{minor}.{patch}")).then(|| version.to_string())
}

pub struct Release {
    pub version: String,
    pub tag: String,
}

pub fn latest(channel: UpdateChannel, timeout: Duration) -> Result<Release> {
    release_version(channel, lookup_curl(timeout)?)
}

fn trusted_latest(channel: UpdateChannel) -> Result<Release> {
    release_version(channel, curl(CHECK_TIMEOUT)?)
}

fn release_version(channel: UpdateChannel, mut cmd: Command) -> Result<Release> {
    if channel == UpdateChannel::Main {
        let url = warren_proto::asset_url(MAIN_CHANNEL_TAG, MAIN_CHANNEL_MANIFEST);
        let body = fetch(
            cmd.args(["--location", "--max-redirs", "5", "--max-filesize", "4096", &url]),
            "checking the main channel",
        )?;
        let manifest = std::str::from_utf8(&body)
            .ok()
            .and_then(warren_proto::parse_main_manifest)
            .ok_or_else(|| err("checking the main channel", "invalid main channel manifest"))?;
        return Ok(Release { version: manifest.version, tag: manifest.tag });
    }
    let url = format!("https://github.com/{RELEASE_REPO}/releases/latest");
    let output = fetch(
        cmd.args(["--head", "--output", "/dev/null", "--write-out", "%{redirect_url}", &url]),
        "checking for an official release",
    )?;
    let version = release_tag(&String::from_utf8_lossy(&output))
        .ok_or_else(|| err("checking for an official release", "GitHub did not return a stable release tag"))?;
    Ok(Release { tag: format!("v{version}"), version })
}

fn asset(tag: &str, file: &str, max_bytes: &str) -> Result<Vec<u8>> {
    let url = warren_proto::asset_url(tag, file);
    fetch(
        curl(Duration::from_secs(60))?.args(["--location", "--max-redirs", "5", "--max-filesize", max_bytes, &url]),
        &format!("downloading {file}"),
    )
}

pub(crate) struct StagedLuci {
    pub filename: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

struct VerifiedRelease {
    binary: Vec<u8>,
    luci: Option<StagedLuci>,
    luci_warning: Option<String>,
}

fn resolve_luci_release(
    sums: &str,
    tag: &str,
    fetch_ipk: impl FnOnce(&str) -> Result<Vec<u8>>,
) -> (Option<StagedLuci>, Option<String>) {
    match openwrt_luci::find_luci_ipk(sums) {
        Ok(Some((filename, expected_sha256))) => {
            match fetch_ipk(&filename).and_then(|bytes| {
                openwrt_luci::verify_luci_ipk(&bytes, &expected_sha256)?;
                Ok(StagedLuci { filename, bytes, sha256: expected_sha256 })
            }) {
                Ok(staged) => (Some(staged), None),
                Err(e) => {
                    crate::log!(Warn, "skipping LuCI UI update", error = e);
                    (None, Some(e.to_string()))
                }
            }
        }
        Ok(None) => {
            crate::log!(Info, "release does not include luci-app-warren; skipping LuCI UI update", tag = tag);
            (None, None)
        }
        Err(e) => {
            crate::log!(Warn, "skipping LuCI UI update", error = e);
            (None, Some(e.to_string()))
        }
    }
}

fn verified_release(tag: &str) -> Result<VerifiedRelease> {
    let file = warren_proto::agent_asset().ok_or_else(|| err("finding an agent build", "unsupported platform"))?;
    // Both verification inputs come from trusted system curl running as the
    // updater. A sudo caller's account cannot trace these downloads.
    let sums = asset(tag, "SHA256SUMS", "65536")?;
    let binary = asset(tag, file, "16777216")?;
    let sums = String::from_utf8_lossy(&sums);
    if !warren_proto::asset_checksum(&sums, file)
        .is_some_and(|want| warren_proto::asset_sha256(&binary).eq_ignore_ascii_case(want))
    {
        return Err(err("verifying the download", "agent checksum mismatch"));
    }
    let (luci, luci_warning) = if state::is_openwrt() && openwrt_luci::is_luci_installed() {
        resolve_luci_release(&sums, tag, |filename| asset(tag, filename, "1048576"))
    } else {
        (None, None)
    };
    Ok(VerifiedRelease { binary, luci, luci_warning })
}

pub struct Policy {
    dir: File,
    _guard: File,
}

const POLICY_NAME: &CStr = c"remote-updates";

pub(crate) fn open_policy_dir(paths: &Paths, create: bool) -> Result<File> {
    let path = protected_dir(&paths.config_dir, create)?;
    let dir = open_dir(&path).map_err(Error::io("opening the registration directory"))?;
    check_root_dir(&dir).map_err(Error::io("checking the registration directory"))?;
    Ok(dir)
}

struct Consent {
    enabled: bool,
    generation: Option<Generation>,
}

struct Generation {
    epoch: String,
    counter: u64,
}

impl Generation {
    fn parse(value: &str) -> Option<Self> {
        let (epoch, counter) = value.split_once(':')?;
        if epoch.len() != 32 || !epoch.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(Self { epoch: epoch.into(), counter: counter.parse().ok()? })
    }

    fn encode(&self) -> String {
        format!("{}:{}", self.epoch, self.counter)
    }
}

fn read_consent(dir: &File) -> io::Result<Option<Consent>> {
    check_root_dir(dir)?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let file = match state::open_at(dir, POLICY_NAME, flags, 0) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(e) => return Err(e),
    };
    check_root_file(&file)?;
    let mut value = String::new();
    file.take(129).read_to_string(&mut value)?;
    if value.len() > 128 {
        return Ok(None);
    }
    let value = value.trim();
    let (mode, generation) = if let Some((mode, generation)) = value.split_once(' ') {
        let Some(generation) = Generation::parse(generation) else { return Ok(None) };
        (mode, Some(generation))
    } else {
        (value, None)
    };
    let enabled = match mode {
        "on" => true,
        "off" => false,
        _ => return Ok(None),
    };
    Ok(Some(Consent { enabled, generation }))
}

fn write_consent(dir: &File, enabled: bool) -> Result<String> {
    let failed = |e| Error::io("reading the remote update consent generation")(e);
    let previous = read_consent(dir).map_err(failed)?.and_then(|state| state.generation);
    let generation = if let Some(mut previous) = previous {
        previous.counter = previous
            .counter
            .checked_add(1)
            .ok_or_else(|| failed(io::Error::other("remote update consent generation exhausted")))?;
        previous
    } else {
        // A new policy must not authorize requests from a removed policy,
        // even if the same registration key is restored after forgetting it.
        Generation { epoch: warren_proto::codec::hex_encode(&state::random_bytes::<16>()?), counter: 1 }
    }
    .encode();
    let mode = if enabled { "on" } else { "off" };
    state::write_at(dir, POLICY_NAME, format!("{mode} {generation}\n").as_bytes(), 0o600)?;
    Ok(generation)
}

pub fn remote_enabled(paths: &Paths) -> bool {
    open_policy_dir(paths, false)
        .is_ok_and(|dir| read_consent(&dir).is_ok_and(|state| state.is_some_and(|s| s.enabled)))
}

pub fn remote_generation(paths: &Paths) -> Option<String> {
    let dir = open_policy_dir(paths, false).ok()?;
    let consent = read_consent(&dir).ok().flatten().filter(|consent| consent.enabled)?;
    if let Some(generation) = consent.generation {
        return Some(generation.encode());
    }
    // Upgrade an existing opt-in under the policy lock before reporting it.
    Policy::lock(paths, false).ok()?.generation_for_poll().ok().flatten()
}

impl Policy {
    pub fn lock(paths: &Paths, create: bool) -> Result<Self> {
        let dir = open_policy_dir(paths, create)?;
        let guard = lock(&policy_lock_path(&dir)?)?;
        Ok(Self { dir, _guard: guard })
    }

    pub fn authorizes(&self, generation: Option<&str>) -> bool {
        generation.is_some_and(|generation| {
            self.active_consent()
                .and_then(|state| state.generation)
                .is_some_and(|current| current.encode() == generation)
        })
    }

    fn active_consent(&self) -> Option<Consent> {
        read_consent(&self.dir).ok().flatten().filter(|state| state.enabled)
    }

    fn generation_for_poll(&self) -> Result<Option<String>> {
        match self.active_consent() {
            Some(Consent { generation: Some(generation), .. }) => Ok(Some(generation.encode())),
            Some(_) => write_consent(&self.dir, true).map(Some),
            None => Ok(None),
        }
    }

    fn set_enabled(&self, enabled: bool) -> Result<()> {
        write_consent(&self.dir, enabled).map(drop)
    }
}

pub fn policy_lock_path(dir: &File) -> Result<PathBuf> {
    let meta = dir.metadata().map_err(Error::io("identifying the registration directory"))?;
    Ok(runtime_dir()?.join(format!("{}-{}.policy", meta.dev(), meta.ino())))
}

const CHANNEL_NAME: &CStr = c"update-channel";

fn read_channel(dir: &File) -> Option<UpdateChannel> {
    let text = state::read_policy_at(dir, CHANNEL_NAME, 8, true)?;
    UpdateChannel::parse(text.strip_suffix('\n').unwrap_or(&text))
}

pub fn update_channel(paths: &Paths) -> UpdateChannel {
    open_policy_dir(paths, false).ok().and_then(|dir| read_channel(&dir)).unwrap_or_default()
}

pub fn set_channel(paths: &Paths, channel: UpdateChannel) -> Result<()> {
    let policy = Policy::lock(paths, true)?;
    // Rotate before publishing the channel so an interrupted write still revokes old requests.
    if read_consent(&policy.dir).map_err(Error::io("reading remote update consent"))?.is_some_and(|c| c.enabled) {
        write_consent(&policy.dir, true)?;
    }
    state::write_at(&policy.dir, CHANNEL_NAME, format!("{channel}\n").as_bytes(), 0o644)
}

pub fn set_remote(paths: &Paths, enabled: bool) -> Result<()> {
    let policy = Policy::lock(paths, true)?;
    if enabled {
        let config_dir = protected_dir(&paths.config_dir, true)?;
        let installation = Installation::current(&config_dir)?;
        drop(try_lock(&installation.update_lock)?);
        trusted_latest(read_channel(&policy.dir).unwrap_or_default())
            .map_err(|e| Error::io("enabling remote updates")(io::Error::other(format!("{e}; {HTTPS_HELP}"))))?;
    }
    policy.set_enabled(enabled)
}

pub struct Forget<'a> {
    paths: &'a Paths,
    dir: File,
    _policy: File,
}

impl<'a> Forget<'a> {
    pub fn open(paths: &'a Paths) -> Result<Option<Self>> {
        let failed = |e| Self::error(paths, e);
        // Follow aliases while opening the directory. All other operations
        // then use its descriptor, even if the alias is redirected.
        let dir = match OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(&paths.config_dir) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(failed(e)),
        };
        let policy = lock(&policy_lock_path(&dir)?)?;
        Ok(Some(Self { paths, dir, _policy: policy }))
    }

    pub fn load_config(&self) -> Result<Saved> {
        Saved::load_at(&self.dir, &self.paths.config())
    }

    pub fn public_key(&self) -> io::Result<[u8; 32]> {
        let key = state::open_at(&self.dir, c"private.key", libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0)?;
        state::parse_key(&key).map(|key| state::public_key(&key))
    }

    pub fn revoke(self) -> Result<()> {
        let failed = |e| Self::error(self.paths, e);
        if read_consent(&self.dir).is_ok_and(|state| state.is_some_and(|s| s.generation.is_some())) {
            write_consent(&self.dir, false)?;
        } else if state::unlink_at(&self.dir, POLICY_NAME).map_err(failed)? {
            self.dir.sync_all().map_err(failed)?;
        }
        for name in [
            c"agent.conf",
            c"private.key",
            CHANNEL_NAME,
            crate::routing::GATEWAY_NAME,
            crate::routing::ACCEPT_ROUTES_NAME,
            crate::routing::MANAGE_FIREWALL_NAME,
            crate::routing::FWMARK_NAME,
            crate::routing::EXIT_NODE_NAME,
            crate::routing::USE_EXIT_NAME,
            crate::dns::ACCEPT_DNS_NAME,
            crate::dns::DNS_MANAGE_OS_NAME,
            crate::dns::DNS_LISTEN_NAME,
        ] {
            let path = self.paths.config_dir.join(name.to_string_lossy().as_ref());
            if state::unlink_at(&self.dir, name).map_err(Error::io(format!("deleting {}", path.display())))? {
                println!("Deleted {}.", path.display());
            }
        }
        self.dir.sync_all().map_err(failed)
    }

    fn error(paths: &Paths, error: io::Error) -> Error {
        Error::io(format!("forgetting the registration in {}", paths.config_dir.display()))(error)
    }
}

enum Install {
    Unchanged,
    Staged { current: String, luci_warning: Option<String> },
    Live { current: String, candidate: Binary, luci_warning: Option<String> },
}

fn stage_luci_candidate(path: &Path, luci: &StagedLuci) -> Result<()> {
    let mut staged = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(Error::io("creating the staged LuCI package"))?;
    staged.write_all(&luci.bytes).and_then(|()| staged.sync_all()).map_err(Error::io("writing the staged LuCI package"))
}

/// Publish a handoff for a tunnel trial by the supervisor, on its next start
/// if the service is stopped.
fn install(
    install: &Installation,
    paths: &Paths,
    channel: UpdateChannel,
    version: &str,
    consent: Option<&str>,
    download: impl FnOnce() -> Result<VerifiedRelease>,
) -> Result<Install> {
    install.require_registration(&paths.config_dir)?;
    let Some(_guard) = try_lock(&install.update_lock)? else {
        return Err(err("installing the update", "another update is in progress"));
    };
    if install.pending_handoff().is_some() || install.replacement_pending()? {
        return Err(err("installing the update", "another update is pending"));
    }
    let current = reported_version(&install.exe)?;
    if !is_update_available(channel, version, &current) {
        return Ok(Install::Unchanged);
    }
    if !install.service_state()? && consent.is_some() {
        return Ok(Install::Unchanged);
    }
    if consent.is_some() && !Policy::lock(paths, false)?.authorizes(consent) {
        return Ok(Install::Unchanged);
    }
    let installed = Binary::record(&install.exe, None)?;
    let release = download()?;
    let policy = consent.map(|_| Policy::lock(paths, false)).transpose()?;
    if crate::stopping() || policy.as_ref().is_some_and(|policy| !policy.authorizes(consent)) {
        return Ok(Install::Unchanged);
    }
    install.require_registration(&paths.config_dir)?;
    let service = install.service_state()?;
    if !service && consent.is_some() {
        return Ok(Install::Unchanged);
    }
    install.clear_request()?;
    let stage = || -> Result<Install> {
        let mut staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&install.candidate)
            .map_err(Error::io("creating the staged agent"))?;
        staged
            .write_all(&release.binary)
            .and_then(|()| staged.set_permissions(fs::Permissions::from_mode(0o755)))
            .and_then(|()| staged.sync_all())
            .map_err(Error::io("writing the staged agent"))?;
        drop(staged);
        let candidate = Binary::record(&install.candidate, Some(&release.binary))?;
        let mut request = Request::new(installed, candidate, version, consent.map(str::to_string));
        if let Some(luci) = &release.luci {
            stage_luci_candidate(&install.luci_candidate, luci)?;
            request = request.with_luci(luci.filename.clone(), luci.sha256.clone());
        }
        request.stage(install)?;
        Ok(if service {
            Install::Live { current, candidate: request.candidate, luci_warning: release.luci_warning }
        } else {
            Install::Staged { current, luci_warning: release.luci_warning }
        })
    };
    let result = stage();
    if result.is_err() {
        install.clear_request()?;
    }
    result
}

fn reported_version(bin: &Path) -> Result<String> {
    let failed = || Error::io(format!("checking {}", bin.display()));
    let (mut output, writer) = UnixStream::pair().map_err(failed())?;
    output.set_nonblocking(true).map_err(failed())?;
    let mut child = Command::new(bin)
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .spawn()
        .map_err(failed())?;
    let deadline = Instant::now() + CHECK_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(failed())? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(failed()(io::Error::new(io::ErrorKind::TimedOut, "agent version command timed out")));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut bytes = [0; 256];
    let read = output.read(&mut bytes).map_err(failed())?;
    String::from_utf8_lossy(&bytes[..read])
        .trim()
        .strip_prefix("warren ")
        .filter(|_| status.success())
        .map(str::to_string)
        .ok_or_else(|| failed()(io::Error::other("agent did not report its version")))
}

pub fn check_version(bin: &Path, expected: &str) -> Result<()> {
    if reported_version(bin)? != expected {
        return Err(err("checking the staged agent", "unexpected binary version"));
    }
    Ok(())
}

fn render_check_json(
    channel: UpdateChannel,
    current_version: &str,
    release: &Release,
    update_available: bool,
    prereqs: UpdatePrerequisites,
) -> String {
    let mut j = crate::status::Json::new(256);
    j.obj(|j| {
        j.kv("channel", channel.as_str());
        j.kv("current_version", current_version);
        j.kv("latest_version", release.version.as_str());
        j.kv("latest_tag", release.tag.as_str());
        j.kv("update_available", update_available);
        j.obj_field("prerequisites", |j| {
            j.kv("curl", prereqs.curl);
            j.kv("ca_bundle", prereqs.ca_bundle);
            j.kv("ready", prereqs.ready());
        });
    });
    j.into_string()
}

pub fn run(paths: &Paths, check: bool, json: bool, remote: Option<bool>, channel: Option<UpdateChannel>) -> Result<()> {
    if !check && let Some(channel) = channel {
        set_channel(paths, channel)?;
        println!("Update channel: {channel}");
        if remote.is_none() {
            return Ok(());
        }
    }
    if let Some(enabled) = remote {
        set_remote(paths, enabled)?;
        println!("Automatic and dashboard updates: {}", if enabled { "on" } else { "off" });
        return Ok(());
    }
    let channel = channel.unwrap_or_else(|| update_channel(paths));
    if check {
        let prereqs = UpdatePrerequisites::detect();
        if !json {
            println!("Checking for Warren updates (channel: {channel})...");
        }
        let release = latest(channel, CHECK_TIMEOUT).map_err(|e| {
            if prereqs.ready() {
                e
            } else {
                Error::io("checking for Warren updates")(io::Error::other(format!("{e}; {HTTPS_HELP}")))
            }
        })?;
        let available = is_update_available(channel, &release.version, VERSION);
        if json {
            println!("{}", render_check_json(channel, VERSION, &release, available, prereqs));
        } else if available {
            println!("v{VERSION} (v{} available)", release.version);
        } else {
            println!("v{VERSION}, already up to date");
        }
        return Ok(());
    }

    println!("Checking for Warren updates (channel: {channel})...");
    let Release { version, tag } = trusted_latest(channel)?;
    if is_update_available(channel, &version, VERSION) {
        let config_dir = protected_dir(&paths.config_dir, true)?;
        let installation = Installation::current(&config_dir)?;
        println!("Downloading and verifying Warren v{version}...");
        match install(&installation, paths, channel, &version, None, || verified_release(&tag))? {
            Install::Unchanged => {
                println!("v{}, already up to date", reported_version(&installation.exe)?);
                return Ok(());
            }
            Install::Staged { current, luci_warning } => {
                println!("{current} -> {version}, staged (will activate on next service start)");
                if let Some(reason) = luci_warning {
                    println!("Warning: LuCI UI update skipped ({reason})");
                }
            }
            Install::Live { current, candidate, luci_warning } => {
                println!("Restarting the Warren service and checking the tunnel...");
                let outcome = update_service::wait_for_install(&installation, &candidate)?;
                match outcome.status {
                    ActivationStatus::Updated => println!("{current} -> {version}, updated"),
                    ActivationStatus::UpdatedWithWarning(reason) => {
                        println!("{current} -> {version}, updated (tunnel not ready: {reason})");
                    }
                }
                if let Some(filename) = outcome.luci_updated {
                    println!("LuCI UI updated ({filename})");
                } else if let Some(reason) = outcome.luci_warning.or(luci_warning) {
                    println!("Warning: LuCI UI update skipped ({reason})");
                }
            }
        }
    } else {
        println!("v{VERSION}, already up to date");
    }
    Ok(())
}

pub fn auto_update(installation: &Installation, paths: &Paths, generation: &str) -> Result<()> {
    let channel = {
        let policy = Policy::lock(paths, false)?;
        if !policy.authorizes(Some(generation)) {
            return Ok(());
        }
        read_channel(&policy.dir).unwrap_or_default()
    };
    let Release { version, tag } = trusted_latest(channel)?;
    if is_update_available(channel, &version, VERSION) {
        crate::log!(Info, "downloading the official agent release", version = version);
        install(installation, paths, channel, &version, Some(generation), || verified_release(&tag))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_the_official_release_tag() {
        let base = format!("https://github.com/{RELEASE_REPO}/releases/tag/");
        assert_eq!(release_tag(&format!("{base}v9.8.7")).as_deref(), Some("9.8.7"));
        assert_eq!(release_tag(&format!("{base}v9.8.7-rc.1")), None);
        assert_eq!(release_tag(&format!("{base}v9.8.7?other")), None);
        assert_eq!(release_tag("https://example.com/releases/tag/v9.8.7"), None);
    }

    #[test]
    fn renders_check_json_schema() {
        let release = Release { version: "0.5.0".into(), tag: "v0.5.0".into() };
        let rendered = render_check_json(
            UpdateChannel::Release,
            "0.4.0",
            &release,
            true,
            UpdatePrerequisites { curl: true, ca_bundle: true },
        );
        assert_eq!(
            rendered,
            "{\"channel\":\"release\",\"current_version\":\"0.4.0\",\"latest_version\":\"0.5.0\",\"latest_tag\":\"v0.5.0\",\"update_available\":true,\"prerequisites\":{\"curl\":true,\"ca_bundle\":true,\"ready\":true}}"
        );

        let main_release = Release { version: "0.4.0-main.12.gabcdef1".into(), tag: "main-12-gabcdef1".into() };
        let main_rendered = render_check_json(
            UpdateChannel::Main,
            "0.4.0-main.12.gabcdef1",
            &main_release,
            false,
            UpdatePrerequisites { curl: true, ca_bundle: false },
        );
        assert_eq!(
            main_rendered,
            "{\"channel\":\"main\",\"current_version\":\"0.4.0-main.12.gabcdef1\",\"latest_version\":\"0.4.0-main.12.gabcdef1\",\"latest_tag\":\"main-12-gabcdef1\",\"update_available\":false,\"prerequisites\":{\"curl\":true,\"ca_bundle\":false,\"ready\":false}}"
        );
    }

    #[test]
    fn resolves_and_stages_luci_candidate_with_graceful_degradation() {
        let dir = crate::test_util::TempDir::new("luci-stage");
        let payload = b"verified-luci-ipk-bytes";
        let sha = warren_proto::asset_sha256(payload);
        let sums = format!("{sha}  luci-app-warren_0.5.0_all.ipk\n");

        // Valid discovery + download + verify
        let (staged, warn) = resolve_luci_release(&sums, "v0.5.0", |name| {
            assert_eq!(name, "luci-app-warren_0.5.0_all.ipk");
            Ok(payload.to_vec())
        });
        assert!(warn.is_none());
        let staged = staged.unwrap();
        assert_eq!(staged.filename, "luci-app-warren_0.5.0_all.ipk");
        assert_eq!(staged.sha256, sha);

        // Staging writes mode 0600 and rejects pre-existing file
        let candidate_path = dir.join(".reg.update-luci.ipk");
        stage_luci_candidate(&candidate_path, &staged).unwrap();
        assert_eq!(fs::read(&candidate_path).unwrap(), payload);
        assert_eq!(fs::metadata(&candidate_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(stage_luci_candidate(&candidate_path, &staged).is_err());

        // Checksum mismatch degrades cleanly with warning and never stages
        let (staged_bad, warn_bad) = resolve_luci_release(&sums, "v0.5.0", |_| Ok(b"tampered".to_vec()));
        assert!(staged_bad.is_none());
        assert!(warn_bad.unwrap().contains("checksum mismatch"));

        // Download failure degrades cleanly with warning
        let (staged_dl, warn_dl) = resolve_luci_release(&sums, "v0.5.0", |_| Err(err("downloading", "timeout")));
        assert!(staged_dl.is_none());
        assert!(warn_dl.unwrap().contains("timeout"));

        // Missing LuCI asset in SHA256SUMS skips silently with no warning
        let (staged_none, warn_none) =
            resolve_luci_release(&format!("{sha}  warren-linux-x86_64\n"), "v0.5.0", |_| panic!("should not fetch"));
        assert!(staged_none.is_none() && warn_none.is_none());

        // Duplicate LuCI assets degrade cleanly with warning
        let dup_sums = format!("{sha}  luci-app-warren_0.5.0_all.ipk\n{sha}  luci-app-warren_0.5.1_all.ipk\n");
        let (staged_dup, warn_dup) = resolve_luci_release(&dup_sums, "v0.5.0", |_| panic!("should not fetch"));
        assert!(staged_dup.is_none());
        assert!(warn_dup.unwrap().contains("multiple luci-app-warren"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root-owned update fixtures"]
    fn consent_revocation_channel_persistence_and_staging_guards() {
        use update_service::tests::Fixture;

        // Revoking consent during download never invokes candidate; old generation cannot download.
        let fixture = Fixture::new();
        let (paths, inst) = (fixture.paths(), &fixture.install);
        state::write_private(&paths.update_policy(), b"on\n").unwrap();
        let _service = fixture.claim();
        assert!(remote_enabled(&paths));
        let generation = remote_generation(&paths).unwrap();
        let res = install(inst, &paths, UpdateChannel::Release, "9.0.0", Some(&generation), || {
            set_remote(&paths, false)?;
            Policy::lock(&paths, false)?.set_enabled(true)?;
            Ok(VerifiedRelease {
                binary: b"#!/bin/sh\n: > \"$0.invoked\"\necho warren 9.0.0\n".to_vec(),
                luci: None,
                luci_warning: None,
            })
        });
        assert!(matches!(res, Ok(Install::Unchanged)));
        assert!(
            !inst.candidate.with_extension("update-candidate.invoked").exists()
                && !inst.request.exists()
                && !inst.candidate.exists()
                && !inst.luci_candidate.exists()
        );
        assert!(matches!(
            install(inst, &paths, UpdateChannel::Release, "9.0.0", Some(&generation), || panic!("revoked generation")),
            Ok(Install::Unchanged)
        ));

        // Channel changes persist and rotate consent generation; Forget cleans channel and revokes numbered consent.
        let file = paths.config_dir.join("update-channel");
        assert_eq!(update_channel(&paths), UpdateChannel::Release);
        let prev = write_consent(&open_policy_dir(&paths, false).unwrap(), true).unwrap();
        set_channel(&paths, UpdateChannel::Main).unwrap();
        assert_eq!(
            (fs::read(&file).unwrap(), fs::metadata(&file).unwrap().mode() & 0o777, update_channel(&paths)),
            (b"main\n".to_vec(), 0o644, UpdateChannel::Main)
        );
        let cur = remote_generation(&paths).unwrap();
        assert_ne!(cur, prev);
        Forget::open(&paths).unwrap().unwrap().revoke().unwrap();
        assert!(!file.exists() && update_channel(&paths) == UpdateChannel::Release);
        let policy = Policy::lock(&paths, false).unwrap();
        assert!(!policy.authorizes(Some(&cur)));
        policy.set_enabled(true).unwrap();
        assert!(!policy.authorizes(Some(&cur)));
        let next = policy.generation_for_poll().unwrap().unwrap();
        assert!(policy.authorizes(Some(&next)) && !policy.authorizes(None) && next != cur);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root-owned update fixtures"]
    fn stopped_service_key_revalidation_and_registration_isolation() {
        use update_service::tests::Fixture;

        // Stopped service keeps installed exe until startup trial and stages luci_candidate.
        let fixture = Fixture::new();
        let (paths, inst) = (fixture.paths(), &fixture.install);
        let previous = Binary::record(&inst.exe, None).unwrap();
        let luci_bytes = b"staged-luci-ipk".to_vec();
        let luci_sha = warren_proto::asset_sha256(&luci_bytes);
        let res = install(inst, &paths, UpdateChannel::Release, "9.0.0", None, || {
            Ok(VerifiedRelease {
                binary:
                    b"#!/bin/sh\ncase \"$1\" in version) : > \"$0.checked\"; echo warren 9.0.0;; run) exit 1;; esac\n"
                        .to_vec(),
                luci: Some(StagedLuci {
                    filename: "luci-app-warren_9.0.0_all.ipk".into(),
                    bytes: luci_bytes.clone(),
                    sha256: luci_sha,
                }),
                luci_warning: None,
            })
        });
        assert!(matches!(res, Ok(Install::Staged { current, luci_warning: None }) if current == "1.0.0"));
        assert!(Binary::record(&inst.exe, None).unwrap() == previous && inst.request.exists());
        assert!(!inst.candidate.with_extension("update-candidate.checked").exists());
        assert_eq!(fs::metadata(&inst.candidate).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::read(&inst.luci_candidate).unwrap(), luci_bytes);
        assert_eq!(fs::metadata(&inst.luci_candidate).unwrap().permissions().mode() & 0o777, 0o600);
        inst.clear_request().unwrap();
        assert!(!inst.luci_candidate.exists());

        // A second registration cannot stage an update for a running executable.
        let config_dir = fixture.dir.join("second");
        state::store_key(&config_dir.join("private.key"), &[2; 32]).unwrap();
        let paths2 = Paths { config_dir, run_dir: fixture.dir.clone() };
        let second = Installation::open(&inst.exe, &paths2.config_dir).unwrap();
        let service = fixture.claim();
        let err = install(&second, &paths2, UpdateChannel::Release, "9.0.0", None, || panic!("cannot download"))
            .err()
            .unwrap();
        assert!(err.to_string().contains("in use by another Warren registration"));
        assert!(
            !second.request.exists()
                && !second.candidate.exists()
                && !second.luci_candidate.exists()
                && reported_version(&inst.exe).unwrap() == "1.0.0"
        );
        drop(service);

        // Staging revalidates the key if it changes during download.
        let res = install(inst, &paths, UpdateChannel::Release, "9.0.0", None, || {
            state::store_key(&paths.key(), &[0; 32])?;
            Ok(VerifiedRelease { binary: b"candidate".to_vec(), luci: None, luci_warning: None })
        });
        assert!(res.is_err() && !inst.request.exists() && !inst.candidate.exists() && !inst.luci_candidate.exists());
        assert!(install(inst, &paths, UpdateChannel::Release, "9.0.0", None, || panic!("invalid key")).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root-owned update fixtures"]
    fn forget_handles_untrusted_dirs_aliases_and_substituted_policy_dirs() {
        use std::os::unix::fs::symlink;
        use update_service::tests::Fixture;

        // Untrusted directory & symlinked marker still revoke cleanly without touching target.
        let fixture = Fixture::new();
        let paths = fixture.paths();
        let marker = paths.update_policy();
        state::write_private(&marker, b"on\n").unwrap();
        assert!(remote_enabled(&paths));
        fs::set_permissions(&fixture.dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(protected_dir(&fixture.dir, false).is_err());
        Forget::open(&paths).unwrap().unwrap().revoke().unwrap();
        assert!(!marker.exists());
        let target = fixture.dir.join("untouched");
        fs::write(&target, b"on\n").unwrap();
        symlink(&target, &marker).unwrap();
        Forget::open(&paths).unwrap().unwrap().revoke().unwrap();
        assert!(fs::symlink_metadata(&marker).is_err() && fs::read(&target).unwrap() == b"on\n");
        fs::set_permissions(&fixture.dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(protected_dir(&fixture.dir, false).is_ok() && !remote_enabled(&paths));

        // Forget pins lookup and revocation to the opened registration across symlink retargeting.
        let (first, second) = (fixture.dir.join("first"), fixture.dir.join("second"));
        for (dir, iface) in [(&first, "warrenA"), (&second, "warrenB")] {
            fs::create_dir(dir).unwrap();
            fs::write(dir.join("remote-updates"), b"on\n").unwrap();
            fs::write(dir.join("private.key"), b"key").unwrap();
            fs::write(dir.join("agent.conf"), format!("interface={iface}\nserver=https://warren.test\nversion=1\ndevice_id=1\nname=agent\naddress=10.0.0.2/24\ncontrol=10.0.0.1:80\n")).unwrap();
        }
        let alias = fixture.dir.join("alias");
        symlink(&first, &alias).unwrap();
        let alias_paths = Paths { config_dir: alias.clone(), run_dir: fixture.dir.clone() };
        let reg = Forget::open(&alias_paths).unwrap().unwrap();
        fs::remove_file(&alias).unwrap();
        symlink(&second, &alias).unwrap();
        let lp = |p| policy_lock_path(&open_dir(p).unwrap()).unwrap();
        assert!(try_lock(&lp(&first)).unwrap().is_none() && try_lock(&lp(&second)).unwrap().is_some());
        assert_eq!(reg.load_config().unwrap().interface, "warrenA");
        reg.revoke().unwrap();
        for name in ["agent.conf", "private.key", "remote-updates"] {
            assert!(!first.join(name).exists() && second.join(name).exists());
        }

        // Policy reads and writes stay pinned to the locked dirfd after directory substitution.
        let (dir, original) = (fixture.dir.join("registration"), fixture.dir.join("original"));
        let p = Paths { config_dir: dir.clone(), run_dir: fixture.dir.clone() };
        let policy = Policy::lock(&p, true).unwrap();
        policy.set_enabled(true).unwrap();
        fs::rename(&dir, &original).unwrap();
        state::write_private(&p.update_policy(), b"off\n").unwrap();
        assert!(policy.active_consent().is_some());
        policy.set_enabled(false).unwrap();
        let off = read_consent(&open_dir(&original).unwrap()).unwrap().unwrap();
        assert!(!off.enabled && off.generation.unwrap().counter == 2);
        policy.set_enabled(true).unwrap();
        assert!(fs::read(p.update_policy()).unwrap() == b"off\n" && policy.active_consent().is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a privileged bind mount"]
    fn forget_through_a_bind_alias_waits_for_the_active_policy_lock() {
        use std::sync::mpsc::{RecvTimeoutError, channel};

        let fixture = update_service::tests::Fixture::new();
        let (source, untrusted) = (fixture.dir.join("registration"), fixture.dir.join("untrusted"));
        let alias = untrusted.join("alias");
        fs::create_dir(&source).unwrap();
        let _bind = crate::test_util::BindMount::mount(&source, alias.clone());
        fs::set_permissions(&untrusted, fs::Permissions::from_mode(0o777)).unwrap();
        let original = Paths { config_dir: source, run_dir: fixture.dir.clone() };
        let aliased = Paths { config_dir: alias, run_dir: fixture.dir.clone() };
        state::write_private(&original.update_policy(), b"on\n").unwrap();
        let policy = Policy::lock(&original, false).unwrap();
        assert!(policy.active_consent().is_some() && protected_dir(&aliased.config_dir, false).is_err());
        fs::set_permissions(&original.config_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let local_lock = original.config_dir.join("remote-updates.lock");
        drop(File::create(&local_lock).unwrap());
        fs::remove_file(&local_lock).unwrap();
        drop(File::create(&local_lock).unwrap());

        let ((ready, started), (done, finished)) = (channel(), channel());
        let forget = std::thread::spawn(move || {
            ready.send(()).unwrap();
            done.send(Forget::open(&aliased).and_then(|e| e.unwrap().revoke())).unwrap();
        });
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        let while_locked = finished.recv_timeout(Duration::from_millis(300));
        let present = original.update_policy().exists();
        drop(policy);
        assert!(matches!(while_locked, Err(RecvTimeoutError::Timeout)) && present);
        finished.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        forget.join().unwrap();
        assert!(!original.update_policy().exists());
    }
}
