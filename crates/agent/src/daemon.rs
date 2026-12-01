//! `warren run`: keep the tunnel matching the server's desired state.
//!
//! The loop blocks in a long-poll on the control channel (inside the tunnel),
//! so an idle agent wakes up roughly once per [`LONG_POLL_SECS`].

use crate::cli::Args;
use crate::error::{Error, Result};
use crate::relay::{CONTROL_LEASE, Lease, Proxy};
use crate::state::{self, Paths, Saved, StatusFile};
use crate::up::{hostname, os_tag};
use crate::update_service::{self, Installation};
use crate::{http, lan, log, selfupdate, stopping, tunnel};
use std::fmt::Write as _;
use std::time::{Duration, Instant};
use warren_proto::{AgentConfig, CONFIG_PATH, Kv, LONG_POLL_SECS, UpdateChannel};
use warren_wgctl as wg;

/// After this long without a handshake the server's address is re-resolved.
const STALE_HANDSHAKE: Duration = Duration::from_secs(180);
const MAX_BACKOFF: u64 = 60;
/// A long-poll that returns sooner than this was not held by the server
/// (e.g. a misbehaving proxy); pausing keeps the loop from spinning.
const MIN_POLL_INTERVAL: Duration = Duration::from_secs(2);
const AUTO_CHECK_INTERVAL: Duration = Duration::from_hours(24);
const MAIN_AUTO_CHECK_INTERVAL: Duration = Duration::from_hours(1);
const UPDATE_RETRY: Duration = Duration::from_hours(1);

/// Sleeps in one-second steps so a stop signal is noticed promptly.
fn sleep(secs: u64) {
    for _ in 0..secs {
        if stopping() {
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Reports where devices on the same LAN can reach this one directly.
fn lan_query(saved: &Saved) -> String {
    let port = wg::get_device(&lan::interface(&saved.interface)).map_or(0, |d| d.listen_port);
    let addrs: Vec<String> = lan::addresses(&saved.interface).iter().map(ToString::to_string).collect();
    if port == 0 || addrs.is_empty() {
        return String::new();
    }
    format!("&lan={}&port={port}&mesh=2", percent_encode(&addrs.join(",")))
}

fn poll(
    saved: &Saved,
    wait: u64,
    channel: UpdateChannel,
    generation: Option<&str>,
    proxy: &Proxy,
) -> Result<(Lease, Option<AgentConfig>)> {
    let consent = generation.map_or_else(String::new, |g| format!("&update_generation={}", percent_encode(g)));
    let path = format!(
        "{CONFIG_PATH}?v={}&wait={wait}&agent={}&os={}&hostname={}&update_channel={channel}&remote_updates={}{consent}&e2ee=1&session={}&direct_port={}{}",
        saved.tunnel.version,
        warren_proto::VERSION,
        percent_encode(&os_tag()),
        percent_encode(&hostname()),
        u8::from(generation.is_some()),
        proxy.session,
        proxy.port,
        lan_query(saved),
    );
    fetch_config(saved, &path, wait)
}

fn fetch_config(saved: &Saved, path: &str, wait: u64) -> Result<(Lease, Option<AgentConfig>)> {
    let control = &saved.tunnel.control;
    let lease = Lease::from_poll_start();
    let resp = http::request(control, control, "GET", path, None, Duration::from_secs(wait + 15))
        .map_err(Error::io(format!("polling {control}")))?;
    match resp.status {
        200 => {
            let kv = Kv::parse(&resp.body).map_err(|source| Error::Format { what: "config", source })?;
            let cfg = AgentConfig::from_kv(&kv).map_err(|source| Error::Format { what: "config", source })?;
            if saved.e2ee_required && cfg.relay.is_none() {
                return Err(Error::BadReply("server omitted negotiated peer encryption"));
            }
            Ok((lease, Some(cfg)))
        }
        204 | 304 if saved.e2ee_required && saved.tunnel.relay.is_none() => {
            Err(Error::BadReply("no live peer encryption policy to renew"))
        }
        304 => Ok((lease, None)),
        // Legacy hubs may signal an idle poll with 204. It carries no lease.
        204 if !saved.e2ee_required => Ok((Lease::default(), None)),
        status => Err(Error::Server { status, message: resp.body.trim().chars().take(200).collect() }),
    }
}

struct Status {
    state: &'static str,
    last_contact: u64,
    last_error: String,
}

fn write_status(status: Option<&mut StatusFile>, saved: &Saved, st: &Status, proxy: &Proxy) {
    let Some(status) = status else { return };
    let mut kv = Kv::new();
    kv.push("updated", log::now().to_string());
    kv.push("state", st.state);
    kv.push("last_contact", st.last_contact.to_string());
    kv.push("config_version", saved.tunnel.version.to_string());
    kv.push("pid", std::process::id().to_string());
    kv.push("agent_version", warren_proto::VERSION);
    kv.push("boot_id", status.boot_id());
    kv.push("last_error", &st.last_error);
    proxy.record_paths(&mut kv);
    if let Err(e) = status.write_public(kv.encode().as_bytes()) {
        log!(Debug, "cannot write status file", error = e);
    }
}

struct TunnelPolicy {
    desired: Saved,
    bootstrap: Saved,
    interfaces: tunnel::Interfaces,
    lease: Lease,
    applied: bool,
    pending_store: bool,
    durable_required: bool,
}

impl TunnelPolicy {
    fn new(previous: &Saved) -> Result<Self> {
        let bootstrap = previous.bootstrap()?;
        Ok(Self {
            desired: bootstrap.clone(),
            pending_store: *previous != bootstrap,
            durable_required: previous.e2ee_required || previous.tunnel.relay.is_some(),
            bootstrap,
            interfaces: tunnel::Interfaces::default(),
            lease: Lease::default(),
            applied: false,
        })
    }

    fn intact(&self, proxy: &Proxy) -> bool {
        self.applied && self.interfaces.intact(&self.desired, proxy)
    }

    fn apply(&mut self, key: &[u8; 32], proxy: &Proxy) -> Result<()> {
        self.applied = false;
        let retained = if let Some(relay) = &self.desired.tunnel.relay {
            proxy.retain(relay)?
        } else {
            proxy.clear()?;
            std::collections::BTreeSet::new()
        };
        if let Some(mesh) = self.interfaces.apply(&self.desired, key, &retained)? {
            proxy.commit(mesh, self.lease)?;
        }
        self.applied = true;
        Ok(())
    }

    fn verify_trial(&mut self, paths: &Paths, key: &[u8; 32], proxy: &Proxy, generation: Option<&str>) -> Result<()> {
        self.apply(key, proxy)?;
        if !self.desired.e2ee_required {
            // Advertising E2EE would permanently exclude the rollback binary, even if the reply is lost.
            let path = format!("{CONFIG_PATH}?v={}", self.desired.tunnel.version);
            match fetch_config(&self.desired, &path, 0) {
                // A previous worker may have lost its encrypted reply after the hub recorded the requirement.
                Err(Error::Server { status: 426, .. }) => self.desired.e2ee_required = true,
                result => {
                    let (lease, config) = result?;
                    let config = config
                        .filter(|c| c.relay.is_none())
                        .ok_or(Error::BadReply("trial did not receive a live legacy policy"))?;
                    return self.accept(Some(config), lease, paths, key, proxy);
                }
            }
        }
        let (lease, config) = poll(&self.desired, 0, selfupdate::update_channel(paths), generation, proxy)?;
        let config = config.ok_or(Error::BadReply("trial did not receive a live peer policy"))?;
        if !self.durable_required {
            state::pin_trial_encryption(&paths.config())?;
            self.durable_required = true;
        }
        self.accept(Some(config), lease, paths, key, proxy)
    }

    fn accept(
        &mut self,
        cfg: Option<AgentConfig>,
        lease: Lease,
        paths: &Paths,
        key: &[u8; 32],
        proxy: &Proxy,
    ) -> Result<()> {
        let Some(cfg) = cfg else {
            self.lease = lease;
            if !self.intact(proxy) {
                return self.apply(key, proxy);
            }
            return if self.desired.tunnel.relay.is_some() { proxy.renew(lease) } else { Ok(()) };
        };
        log!(Info, "config changed", version = cfg.version);
        let mut desired = Saved { tunnel: cfg, ..self.bootstrap.clone() };
        let bootstrap = desired.bootstrap()?;
        desired.e2ee_required = bootstrap.e2ee_required;
        if bootstrap.e2ee_required && !self.durable_required {
            // Remember the negotiation in memory even if this first durable write fails.
            self.bootstrap = bootstrap.clone();
            self.pending_store = true;
            self.store(paths)?;
        }
        self.desired = desired;
        self.lease = lease;
        self.apply(key, proxy)?;
        self.pending_store |= bootstrap != self.bootstrap;
        self.bootstrap = bootstrap;
        Ok(())
    }

    fn store(&mut self, paths: &Paths) -> Result<()> {
        self.bootstrap.store(&paths.config())?;
        self.durable_required = self.bootstrap.e2ee_required;
        self.pending_store = false;
        Ok(())
    }

    fn persist(&mut self, paths: &Paths) {
        if self.pending_store
            && let Err(error) = self.store(paths)
        {
            log!(Warn, "cannot save bootstrap config", error = error);
        }
    }

    fn restrict(&mut self, key: &[u8; 32], proxy: &Proxy) {
        self.desired = self.bootstrap.clone();
        self.lease = Lease::default();
        self.applied = false;
        let result = proxy.clear().and_then(|()| {
            self.interfaces.check_ownership(&self.desired.interface)?;
            self.apply(key, proxy)
        });
        if let Err(error) = result {
            log!(Error, "cannot restrict tunnel to control", error = error);
            if let Err(error) = self.interfaces.remove() {
                log!(Error, "cannot remove agent interfaces", error = error);
            }
        }
    }
}

struct UpdateSchedule {
    last_check: Option<(Instant, Duration)>,
    last_request: String,
}

impl UpdateSchedule {
    fn new(cooldown: Option<String>) -> Self {
        Self {
            last_check: cooldown.as_ref().map(|_| (Instant::now(), UPDATE_RETRY)),
            last_request: cooldown.unwrap_or_default(),
        }
    }

    fn due(&self, channel: UpdateChannel, target: &str, now: Instant) -> bool {
        let requested =
            target != self.last_request && warren_proto::is_update_available(channel, target, warren_proto::VERSION);
        let interval = match channel {
            UpdateChannel::Release => AUTO_CHECK_INTERVAL,
            UpdateChannel::Main => MAIN_AUTO_CHECK_INTERVAL,
        };
        let interval = if requested { UPDATE_RETRY } else { interval };
        self.last_check.is_none_or(|(at, limit)| now.duration_since(at) >= interval.min(limit))
    }

    fn check(
        &mut self,
        install: &Installation,
        paths: &Paths,
        channel: UpdateChannel,
        generation: &str,
        config: &AgentConfig,
    ) -> Result<()> {
        let target = update_hint(config, generation);
        if !self.due(channel, target, Instant::now()) {
            return Ok(());
        }
        self.last_request = target.to_string();
        let result = selfupdate::auto_update(install, paths, generation);
        let interval = if result.is_ok() { AUTO_CHECK_INTERVAL } else { UPDATE_RETRY };
        self.last_check = Some((Instant::now(), interval));
        result
    }
}

fn update_hint<'a>(config: &'a AgentConfig, generation: &str) -> &'a str {
    if config.update_generation.as_deref() == Some(generation) { &config.update } else { "" }
}

fn poll_wait(config: &AgentConfig, immediate: bool) -> u64 {
    if immediate {
        0
    } else if config.relay.as_ref().is_some_and(|r| r.peers.iter().any(|p| !p.endpoint.is_empty())) {
        5
    } else if config.relay.is_some() {
        // The current deadline starts at the beginning of the previous poll.
        // Leave time for both long polls and their network round trips.
        LONG_POLL_SECS.min(CONTROL_LEASE.as_secs() / 3)
    } else {
        LONG_POLL_SECS
    }
}

fn refresh_hub(policy: &TunnelPolicy, last_refresh: &mut Option<Instant>, proxy: &Proxy) {
    if let Some(hub) = policy.interfaces.hub()
        && hub.attached()
        && let Ok(Some(dev)) = hub.device()
    {
        let stale = tunnel::handshake_age(&dev).is_none_or(|age| age > STALE_HANDSHAKE);
        let due = last_refresh.is_none_or(|t| t.elapsed() > Duration::from_secs(60));
        if stale && due {
            *last_refresh = Some(Instant::now());
            if let Err(e) = tunnel::refresh_endpoints(&policy.desired, hub, &dev, proxy) {
                log!(Warn, "cannot refresh endpoints", error = e);
            }
        }
    }
}

fn initial_status(paths: &Paths, saved: &Saved, proxy: &Proxy) -> (Option<StatusFile>, Status) {
    let mut status = StatusFile::open(&paths.run_dir)
        .inspect_err(|e| log!(Debug, "cannot open the status directory", error = e))
        .ok();
    let st = Status { state: "starting", last_contact: 0, last_error: String::new() };
    write_status(status.as_mut(), saved, &st, proxy);
    (status, st)
}

pub fn run(args: &Args, install: Option<&Installation>, trial: bool, cooldown: Option<String>) -> Result<()> {
    let mut policy = TunnelPolicy::new(&Saved::load(&args.paths.config())?)?;
    let proxy = Proxy::start()?;
    let key = state::load_key(&args.paths.key())?;
    let saved = &policy.desired;
    log!(Info, "starting", version = warren_proto::VERSION, iface = saved.interface, device = saved.tunnel.name);

    tunnel::remove_owned(&lan::interface(&saved.interface), state::public_key(&key))?;
    let _watcher = lan::spawn_watcher().map_err(Error::io("starting LAN watcher"))?;
    let result = if trial {
        let generation = install.and_then(|_| selfupdate::remote_generation(&args.paths));
        policy
            .verify_trial(&args.paths, &key, &proxy, generation.as_deref())
            .and_then(|()| update_service::acknowledge_ready())
    } else {
        run_loop(args, install, cooldown, &mut policy, &key, &proxy);
        Ok(())
    };
    log!(Info, "stopping; removing interface", iface = policy.desired.interface);
    let cleared = proxy.clear();
    policy.interfaces.remove().and(cleared).and(result)
}

fn run_loop(
    args: &Args,
    install: Option<&Installation>,
    cooldown: Option<String>,
    policy: &mut TunnelPolicy,
    key: &[u8; 32],
    proxy: &Proxy,
) {
    let (mut status, mut st) = initial_status(&args.paths, &policy.desired, proxy);
    let mut backoff = 0;
    let mut last_refresh: Option<Instant> = None;
    let mut updates = UpdateSchedule::new(cooldown);
    // The first poll returns at once, so `warren status` shows the
    // connection right after start instead of after the first long-poll.
    let mut first = true;
    while !stopping() {
        policy.persist(&args.paths);
        if !policy.intact(proxy) {
            match policy.apply(key, proxy) {
                Ok(()) => {
                    log!(Info, "tunnel configured", address = policy.desired.tunnel.address);
                }
                Err(e) => {
                    log!(Error, "cannot configure tunnel", error = e);
                    st.state = "error";
                    st.last_error = e.to_string();
                    write_status(status.as_mut(), &policy.desired, &st, proxy);
                    sleep(30);
                    continue;
                }
            }
        }

        let saved = &policy.desired;
        let wait = poll_wait(&saved.tunnel, first || backoff != 0);
        first = false;
        let started = Instant::now();
        let generation = install.and_then(|_| selfupdate::remote_generation(&args.paths));
        let channel = selfupdate::update_channel(&args.paths);
        match poll(saved, wait, channel, generation.as_deref(), proxy) {
            Ok((lease, result)) => {
                let unchanged = result.is_none();
                backoff = 0;
                st.state = "connected";
                st.last_contact = log::now();
                st.last_error.clear();
                if let Err(e) = policy.accept(result, lease, &args.paths, key, proxy) {
                    log!(Error, "cannot apply peer policy; restricting tunnel to control", error = e);
                    st.last_error = e.to_string();
                    st.state = "error";
                    policy.restrict(key, proxy);
                    backoff = 2;
                } else if unchanged && wait > 0 && started.elapsed() < MIN_POLL_INTERVAL {
                    sleep(MIN_POLL_INTERVAL.as_secs());
                }
                policy.persist(&args.paths);
            }
            Err(_) if stopping() => break,
            Err(e) => {
                if matches!(e, Error::Server { status: 403, .. }) {
                    policy.restrict(key, proxy);
                }
                backoff = (backoff * 2).clamp(2, MAX_BACKOFF);
                st.state = "disconnected";
                st.last_error = e.to_string();
                log!(Warn, "control channel unavailable", error = e, retry_in = backoff);
            }
        }

        if let Some(install) = install
            && !stopping()
            && let Some(generation) = generation.as_deref()
            && let Err(e) = updates.check(install, &args.paths, channel, generation, &policy.desired.tunnel)
        {
            log!(Warn, "cannot update the agent", error = e);
            st.last_error = format!("cannot update the agent: {e}");
        }

        refresh_hub(policy, &mut last_refresh, proxy);
        write_status(status.as_mut(), &policy.desired, &st, proxy);
        sleep(backoff);
    }
}

#[cfg(test)]
mod tests {
    use super::UpdateChannel::{Main, Release};

    #[test]
    fn enrolled_bootstrap_rejects_plaintext_and_unchanged_first_poll() {
        use super::{AgentConfig, Error, Proxy, Saved, poll};
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let config = AgentConfig { control: listener.local_addr().unwrap().to_string(), ..AgentConfig::default() };
        let saved =
            Saved { interface: "test".into(), server: "test".into(), mtu: 1420, tunnel: config, e2ee_required: true }
                .bootstrap()
                .unwrap();
        let body = saved.tunnel.to_kv().encode();
        let server = std::thread::spawn(move || {
            for (status, body) in [("200 OK", body.as_str()), ("304 Not Modified", "")] {
                let (mut socket, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(&socket).lines().map(std::result::Result::unwrap);
                assert!(lines.next().unwrap().contains("&e2ee=1&session="));
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                }
                write!(socket, "HTTP/1.0 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let proxy = Proxy::start().unwrap();
        for _ in 0..2 {
            assert!(matches!(poll(&saved, 0, Release, None, &proxy), Err(Error::BadReply(_))));
        }
        server.join().unwrap();
    }

    #[test]
    fn dashboard_hints_require_the_current_consent_generation() {
        let mut config = super::AgentConfig { update: "9.0.0".into(), ..Default::default() };
        assert_eq!(super::update_hint(&config, "epoch:1"), "");
        config.update_generation = Some("epoch:1".into());
        assert_eq!(super::update_hint(&config, "epoch:1"), "9.0.0");
        assert_eq!(super::update_hint(&config, "epoch:3"), "");
    }

    #[test]
    fn percent_encoding() {
        assert_eq!(super::percent_encode("a b/ü"), "a%20b%2F%C3%BC");
        assert_eq!(super::percent_encode("linux-aarch64"), "linux-aarch64");
    }
    #[test]
    fn changing_server_hints_cannot_skip_the_minimum_update_interval() {
        use super::{AUTO_CHECK_INTERVAL, Duration, Instant, UPDATE_RETRY, UpdateSchedule};

        let last = Instant::now();
        let schedule = UpdateSchedule { last_check: Some((last, AUTO_CHECK_INTERVAL)), last_request: "9.0.0".into() };
        assert!(!schedule.due(Release, "9.0.1", last + Duration::from_secs(1)));
        assert!(!schedule.due(Release, "9.0.2", last + Duration::from_secs(UPDATE_RETRY.as_secs() - 1)));
        assert!(schedule.due(Release, "9.0.2", last + UPDATE_RETRY));
        assert!(!schedule.due(Release, "9.0.0", last + UPDATE_RETRY));
        assert!(schedule.due(Release, "9.0.0", last + AUTO_CHECK_INTERVAL));
        assert!(!schedule.due(Main, "", last + Duration::from_secs(3599)));
        assert!(schedule.due(Main, "", last + Duration::from_hours(1)));
    }

    #[test]
    fn interrupted_release_waits_for_the_retry_interval() {
        use super::{Duration, UPDATE_RETRY, UpdateSchedule};

        let schedule = UpdateSchedule::new(Some("9.0.0".into()));
        let (last, _) = schedule.last_check.unwrap();
        assert_eq!(schedule.last_request, "9.0.0");
        for target in ["", "9.0.0", "9.0.1"] {
            assert!(!schedule.due(Release, target, last + Duration::from_secs(UPDATE_RETRY.as_secs() - 1)));
            assert!(schedule.due(Release, target, last + UPDATE_RETRY));
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod kernel_tests;
