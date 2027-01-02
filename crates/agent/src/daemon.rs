//! `warren run`: keep the tunnel matching the server's desired state.
//!
//! The loop blocks in a long-poll on the control channel (inside the tunnel),
//! so an idle agent wakes up roughly once per [`LONG_POLL_SECS`].

use crate::cli::Args;
use crate::dns::{DnsManager, DnsPolicy, ExitDnsMode};
use crate::error::{Error, Result};
use crate::relay::{CONTROL_LEASE, Lease, Proxy};
use crate::routing::{self, EffectiveRoutes, ExternalRouteState, RoutingPolicy};
use crate::state::{self, Paths, Saved, StatusFile};
use crate::tunnel::ExitRouteMode;
use crate::up::{hostname, os_tag};
use crate::update_service::{self, Installation};
use crate::{http, lan, log, reloading, selfupdate, stopping, take_reload, tunnel};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use warren_proto::{AgentConfig, CONFIG_PATH, Ipv4Cidr, Kv, LONG_POLL_SECS, UpdateChannel};

/// After this long without a handshake the server's address is re-resolved.
const STALE_HANDSHAKE: Duration = Duration::from_secs(180);
const MAX_BACKOFF: u64 = 60;
/// A long-poll that returns sooner than this was not held by the server
/// (e.g. a misbehaving proxy); pausing keeps the loop from spinning.
const MIN_POLL_INTERVAL: Duration = Duration::from_secs(2);
const AUTO_CHECK_INTERVAL: Duration = Duration::from_hours(24);
const MAIN_AUTO_CHECK_INTERVAL: Duration = Duration::from_hours(1);
const UPDATE_RETRY: Duration = Duration::from_hours(1);

/// Sleeps in one-second steps so a stop or reload signal is noticed promptly.
fn sleep(secs: u64) {
    for _ in 0..secs {
        if stopping() || reloading() {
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
    let addrs: Vec<String> = lan::addresses(&saved.interface).iter().map(ToString::to_string).collect();
    if addrs.is_empty() {
        return String::new();
    }
    format!("&lan={}", percent_encode(&addrs.join(",")))
}

fn poll(
    saved: &Saved,
    wait: u64,
    channel: UpdateChannel,
    generation: Option<&str>,
    gateway: bool,
    exit_node: bool,
    proxy: &Proxy,
) -> Result<(Lease, Option<AgentConfig>)> {
    let consent = generation.map_or_else(String::new, |g| format!("&update_generation={}", percent_encode(g)));
    let advertise_exit = u8::from(cfg!(target_os = "linux") && exit_node);
    let path = format!(
        "{CONFIG_PATH}?v={}&wait={wait}&agent={}&os={}&hostname={}&update_channel={channel}&remote_updates={}{consent}&session={}&direct_port={}&gateway={}&exit_node={advertise_exit}{}",
        saved.tunnel.version,
        warren_proto::VERSION,
        percent_encode(&os_tag()),
        percent_encode(&hostname()),
        u8::from(generation.is_some()),
        proxy.session,
        proxy.port,
        u8::from(gateway),
        lan_query(saved),
    );
    fetch_config(saved, &path, wait)
}

fn fetch_config(saved: &Saved, path: &str, wait: u64) -> Result<(Lease, Option<AgentConfig>)> {
    let control = &saved.tunnel.control;
    let lease = Lease::from_poll_start();
    let resp = http::request_poll(control, control, "GET", path, Duration::from_secs(wait + 15))
        .map_err(Error::io(format!("polling {control}")))?;
    match resp.status {
        200 => {
            let kv = Kv::parse(&resp.body).map_err(|source| Error::Format { what: "config", source })?;
            let cfg = AgentConfig::from_kv(&kv).map_err(|source| Error::Format { what: "config", source })?;
            if cfg.relay.is_none() {
                return Err(Error::BadReply("server omitted negotiated peer encryption"));
            }
            Ok((lease, Some(cfg)))
        }
        204 | 304 if saved.tunnel.relay.is_none() => Err(Error::BadReply("no live peer encryption policy to renew")),
        304 => Ok((lease, None)),
        status => Err(Error::Server { status, message: resp.body.trim().chars().take(200).collect() }),
    }
}

struct Status {
    state: &'static str,
    last_contact: u64,
    last_error: String,
}

struct TunnelPolicy {
    desired: Saved,
    bootstrap: Saved,
    interfaces: tunnel::Interfaces,
    lease: Lease,
    routing: RoutingPolicy,
    effective: EffectiveRoutes,
    server_ip: Option<IpAddr>,
    applied: bool,
    restricted: bool,
    pending_store: bool,
}

impl TunnelPolicy {
    fn new(previous: &Saved) -> Result<Self> {
        let bootstrap = previous.bootstrap()?;
        Ok(Self {
            desired: bootstrap.clone(),
            pending_store: *previous != bootstrap,
            bootstrap,
            interfaces: tunnel::Interfaces::default(),
            lease: Lease::default(),
            routing: RoutingPolicy::default(),
            effective: EffectiveRoutes::default(),
            server_ip: None,
            applied: false,
            restricted: false,
        })
    }

    fn exit_route_mode_for(&self, effective: &EffectiveRoutes) -> ExitRouteMode {
        if self.restricted || self.desired.tunnel.relay.is_none() || self.routing.use_exit.is_none() {
            ExitRouteMode::Off
        } else if effective.active_exit.is_some() {
            ExitRouteMode::Active
        } else {
            ExitRouteMode::FailClosed
        }
    }

    fn exit_route_mode(&self) -> ExitRouteMode {
        self.exit_route_mode_for(&self.effective)
    }

    fn exit_dns_mode(&self) -> ExitDnsMode {
        match self.exit_route_mode() {
            ExitRouteMode::Off => ExitDnsMode::Off,
            ExitRouteMode::Active => {
                let upstreams = if self.desired.tunnel.exit_dns.is_empty() {
                    warren_proto::DEFAULT_EXIT_DNS.to_vec()
                } else {
                    self.desired.tunnel.exit_dns.clone()
                };
                ExitDnsMode::Active(upstreams)
            }
            ExitRouteMode::FailClosed => ExitDnsMode::FailClosed,
        }
    }

    fn write_status(&self, status: Option<&mut StatusFile>, st: &Status, dns: &DnsManager, proxy: &Proxy) {
        let Some(status) = status else { return };
        let mut kv = Kv::new();
        kv.push("updated", log::now().to_string());
        kv.push("state", st.state);
        kv.push("last_contact", st.last_contact.to_string());
        kv.push("config_version", self.desired.tunnel.version.to_string());
        kv.push("pid", std::process::id().to_string());
        kv.push("agent_version", warren_proto::VERSION);
        kv.push("boot_id", status.boot_id());
        for (k, on) in [
            ("gateway", self.routing.gateway),
            ("accept_routes", self.routing.accept_routes),
            ("manage_firewall", self.routing.manage_firewall),
            ("exit_node_advertise", self.routing.exit_node),
            ("exit_node_approved", self.desired.tunnel.exit_self),
        ] {
            kv.push(k, if on { "on" } else { "off" });
        }
        kv.push("fwmark", if self.routing.fwmark == 0 { "0".into() } else { format!("0x{:x}", self.routing.fwmark) });
        if let Some(selected) = &self.routing.use_exit {
            kv.push("exit_node_selected", selected);
        }
        if self.applied
            && let Some(active) = &self.effective.active_exit
        {
            kv.push("exit_node_active", active.overlay_ip.to_string());
            if !active.name.is_empty() {
                kv.push("exit_node_active_name", &active.name);
            }
        }
        for node in &self.desired.tunnel.exit_nodes {
            kv.push(
                "exit_node_available",
                if node.name.is_empty() {
                    node.overlay_ip.to_string()
                } else {
                    format!("{} {}", node.overlay_ip, node.name)
                },
            );
        }
        kv.push("last_error", &st.last_error);
        for r in &self.effective.gateway_routes {
            kv.push(
                "gateway_route",
                if r.label.is_empty() { r.cidr.to_string() } else { format!("{} {}", r.cidr, r.label) },
            );
        }
        for r in &self.effective.external_routes {
            let mut v = format!("{} {} {}", r.state.as_str(), r.gateway, r.cidr);
            if !r.label.is_empty() {
                let _ = write!(v, " {}", r.label);
            }
            kv.push("ext_route", v);
        }
        dns.status().record(&mut kv, dns.policy());
        proxy.record_paths(&mut kv);
        if let Err(e) = status.write_public(kv.encode().as_bytes()) {
            log!(Debug, "cannot write status file", error = e);
        }
    }

    fn reconcile_dns(&self, dns: &mut DnsManager) {
        let tunnel_active = self.desired.tunnel.relay.is_some() && !self.restricted;
        dns.reconcile(
            &self.desired.interface,
            &self.desired.tunnel.dns,
            &self.effective,
            tunnel_active,
            &self.exit_dns_mode(),
        );
    }

    fn set_routing(&mut self, routing: RoutingPolicy) -> bool {
        let changed = self.routing != routing;
        self.routing = routing;
        changed
    }

    fn compute_effective(&self, server_ip: Option<Ipv4Addr>) -> Result<EffectiveRoutes> {
        let local_subnets = lan::local_ipv4_subnets(&self.desired.interface);
        routing::effective_routes(&self.desired.tunnel, &self.routing, &local_subnets, server_ip)
    }

    fn intact(&self, proxy: &Proxy) -> bool {
        if !self.applied {
            return false;
        }
        let server_v4 = self.server_ip.and_then(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        });
        let Ok(current) = self.compute_effective(server_v4) else { return false };
        let exit_mode = self.exit_route_mode_for(&current);
        current == self.effective
            && self.interfaces.intact(&self.desired, &self.effective, &self.routing, exit_mode, self.server_ip, proxy)
    }

    fn apply(&mut self, key: &[u8; 32], proxy: &Proxy) -> Result<()> {
        self.applied = false;
        let fwmark = self.routing.effective_fwmark();
        if self.restricted || self.desired.tunnel.relay.is_none() || self.routing.use_exit.is_none() {
            self.interfaces.clear_exit_routing();
        }
        proxy.set_fwmark(fwmark)?;
        let initial_server_ip = self.interfaces.hub_ip(&self.desired).or(self.server_ip);
        let initial_server_v4 = initial_server_ip.and_then(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        });
        let desired = &self.desired;
        let routing = &self.routing;
        let interfaces = &mut self.interfaces;
        let (effective, mesh, server_v4) = apply_with_server_ip_recheck(
            initial_server_v4,
            |ip| {
                let local_subnets = lan::local_ipv4_subnets(&desired.interface);
                routing::effective_routes(&desired.tunnel, routing, &local_subnets, ip)
            },
            |effective| {
                let retained = if let Some(relay) = &desired.tunnel.relay {
                    proxy.retain(relay, effective)?
                } else {
                    proxy.clear()?;
                    std::collections::BTreeSet::new()
                };
                let mesh = interfaces.apply(desired, effective, key, &retained, fwmark)?;
                Ok(mesh.map(|m| {
                    let ip = match m.server.ip() {
                        IpAddr::V4(v4) => Some(v4),
                        IpAddr::V6(_) => None,
                    };
                    (m, ip)
                }))
            },
        )?;
        for route in &effective.external_routes {
            if route.state == ExternalRouteState::LocalConflict {
                log!(
                    Warn,
                    "skipping external subnet route that conflicts with local network or server endpoint",
                    cidr = route.cidr,
                    gateway = route.gateway,
                );
            }
        }
        let exit_mode = self.exit_route_mode_for(&effective);
        let allow_wan = allow_wan_direct(exit_mode);
        proxy.set_allow_wan_roaming(allow_wan);
        if let Some(mut mesh) = mesh {
            if !allow_wan {
                strip_wan_targets(&mut mesh.targets);
            }
            self.server_ip = Some(mesh.server.ip());
            if let Err(error) = proxy.commit(mesh, self.lease) {
                self.interfaces.clear_exit_routing();
                self.interfaces.clear_gateway(Some(&self.desired.interface));
                return Err(error);
            }
        } else {
            self.server_ip = self.interfaces.hub_ip(&self.desired).or(server_v4.map(IpAddr::V4)).or(self.server_ip);
        }
        let gateway_cidrs = effective.gateway_cidrs();
        let overlay = Ipv4Cidr::parse_overlay_network(&self.desired.tunnel.address)
            .ok_or(Error::InvalidConfig("invalid tunnel address"))?;
        self.interfaces.apply_gateway(
            &self.desired.interface,
            overlay,
            &gateway_cidrs,
            effective.exit_self,
            self.routing.manage_firewall,
        )?;
        if exit_mode == ExitRouteMode::FailClosed
            && let Some(selected) = self.routing.use_exit.as_deref()
        {
            log!(Warn, "selected exit node is unavailable; blocking unmarked default traffic", target = selected);
        }
        if let Err(error) = self.interfaces.apply_exit_routing(&self.desired, exit_mode, fwmark, self.server_ip) {
            self.interfaces.clear_exit_routing();
            return Err(error);
        }
        self.effective = effective;
        self.applied = true;
        Ok(())
    }

    fn poll(
        &self,
        wait: u64,
        channel: UpdateChannel,
        generation: Option<&str>,
        proxy: &Proxy,
    ) -> Result<(Lease, Option<AgentConfig>)> {
        poll(&self.desired, wait, channel, generation, self.routing.gateway, self.routing.exit_node, proxy)
    }

    fn verify_trial(&mut self, paths: &Paths, key: &[u8; 32], proxy: &Proxy, generation: Option<&str>) -> Result<()> {
        self.set_routing(RoutingPolicy::load(paths));
        self.apply(key, proxy)?;
        let (lease, config) = self.poll(0, selfupdate::update_channel(paths), generation, proxy)?;
        let config = config.ok_or(Error::BadReply("trial did not receive a live peer policy"))?;
        self.accept(Some(config), lease, key, proxy)
    }

    fn accept(&mut self, cfg: Option<AgentConfig>, lease: Lease, key: &[u8; 32], proxy: &Proxy) -> Result<()> {
        let Some(cfg) = cfg else {
            self.lease = lease;
            if !self.intact(proxy) {
                return self.apply(key, proxy);
            }
            return if self.desired.tunnel.relay.is_some() { proxy.renew(lease) } else { Ok(()) };
        };
        log!(Info, "config changed", version = cfg.version);
        self.restricted = false;
        let desired = Saved { tunnel: cfg, ..self.bootstrap.clone() };
        let bootstrap = desired.bootstrap()?;
        self.desired = desired;
        self.lease = lease;
        self.apply(key, proxy)?;
        self.pending_store |= bootstrap != self.bootstrap;
        self.bootstrap = bootstrap;
        Ok(())
    }

    fn store(&mut self, paths: &Paths) -> Result<()> {
        self.bootstrap.store(&paths.config())?;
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
        self.effective = EffectiveRoutes::default();
        self.lease = Lease::default();
        self.applied = false;
        self.restricted = true;
        self.interfaces.clear_exit_routing();
        self.interfaces.clear_gateway(Some(&self.desired.interface));
        let result = proxy.clear().and_then(|()| {
            self.interfaces.check_ownership(&self.desired.interface)?;
            self.apply(key, proxy)
        });
        if let Err(error) = result {
            log!(Error, "cannot restrict tunnel to control", error = error);
            if let Err(error) = self.interfaces.remove() {
                log!(Error, "cannot remove agent interface", error = error);
            }
        }
    }
}

fn apply_with_server_ip_recheck<M>(
    initial_server_ip: Option<Ipv4Addr>,
    mut compute: impl FnMut(Option<Ipv4Addr>) -> Result<EffectiveRoutes>,
    mut apply_once: impl FnMut(&EffectiveRoutes) -> Result<Option<(M, Option<Ipv4Addr>)>>,
) -> Result<(EffectiveRoutes, Option<M>, Option<Ipv4Addr>)> {
    let mut effective = compute(initial_server_ip)?;
    let Some((mut mesh, mut applied_server_ip)) = apply_once(&effective)? else {
        return Ok((effective, None, initial_server_ip));
    };
    if applied_server_ip != initial_server_ip {
        let recomputed = compute(applied_server_ip)?;
        if recomputed != effective {
            effective = recomputed;
            let (reapplied, next_ip) =
                apply_once(&effective)?.ok_or(Error::InvalidConfig("relay config vanished during re-apply"))?;
            mesh = reapplied;
            applied_server_ip = next_ip;
        }
    }
    Ok((effective, Some(mesh), applied_server_ip))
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

fn allow_wan_direct(exit_mode: ExitRouteMode) -> bool {
    allow_wan_direct_for(cfg!(target_os = "linux"), exit_mode)
}

const fn allow_wan_direct_for(is_linux: bool, exit_mode: ExitRouteMode) -> bool {
    is_linux || matches!(exit_mode, ExitRouteMode::Off)
}

fn strip_wan_targets(targets: &mut [crate::relay::Target]) {
    for target in targets {
        if target.direct.is_some_and(|ep| !warren_proto::relay::is_lan_endpoint(ep)) {
            target.direct = None;
        }
    }
}

fn poll_wait(config: &AgentConfig, immediate: bool) -> u64 {
    if immediate {
        0
    } else if config.relay.is_some() {
        // The lease deadline starts when the previous poll begins. Keeping the
        // wait at CONTROL_LEASE / 3 leaves room for two consecutive long polls
        // plus network RTTs, while the server wakes long polls immediately on
        // config, ACL, revocation, or endpoint changes.
        LONG_POLL_SECS.min(CONTROL_LEASE.as_secs() / 3)
    } else {
        LONG_POLL_SECS
    }
}

fn refresh_hub(policy: &mut TunnelPolicy, last_refresh: &mut Option<Instant>, proxy: &Proxy) {
    if let Some(hub) = policy.interfaces.hub()
        && hub.attached()
        && let Ok(Some(dev)) = hub.device()
    {
        let stale = tunnel::handshake_age(&policy.desired, &dev).is_none_or(|age| age > STALE_HANDSHAKE);
        let due = last_refresh.is_none_or(|t| t.elapsed() > Duration::from_secs(60));
        if stale && due {
            *last_refresh = Some(Instant::now());
            match tunnel::refresh_endpoints(&policy.desired, hub, &dev, proxy) {
                Ok(n) if n > 0 => {
                    policy.server_ip = policy
                        .desired
                        .tunnel
                        .peers
                        .first()
                        .and_then(|p| tunnel::resolve(&p.endpoint))
                        .map(|addr| addr.ip())
                        .or(policy.server_ip);
                    let exit_mode = policy.exit_route_mode();
                    if exit_mode != ExitRouteMode::Off {
                        let fwmark = policy.routing.effective_fwmark();
                        if let Err(e) =
                            policy.interfaces.apply_exit_routing(&policy.desired, exit_mode, fwmark, policy.server_ip)
                        {
                            log!(Warn, "cannot refresh exit-node bypass route", error = e);
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => log!(Warn, "cannot refresh endpoints", error = e),
            }
        }
    }
}

pub fn run(args: &Args, install: Option<&Installation>, trial: bool, cooldown: Option<String>) -> Result<()> {
    let mut policy = TunnelPolicy::new(&Saved::load(&args.paths.config())?)?;
    policy.set_routing(RoutingPolicy::load(&args.paths));
    if let Err(e) = warren_wgctl::clear_exit_routing() {
        log!(Debug, "cannot clear residual exit-node routing on startup", error = e);
    }
    let proxy = Proxy::start_with_fwmark(policy.routing.effective_fwmark())?;
    let key = state::load_key(&args.paths.key())?;
    let saved = &policy.desired;
    log!(Info, "starting", version = warren_proto::VERSION, iface = saved.interface, device = saved.tunnel.name);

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
    policy.interfaces.clear_exit_routing();
    policy.interfaces.clear_gateway(Some(&policy.desired.interface));
    let cleared = proxy.clear();
    policy.interfaces.remove().and(cleared).and(result)
}

fn reload_local_policies(paths: &Paths, policy: &mut TunnelPolicy, dns: &mut DnsManager) -> (bool, bool, bool) {
    let reloaded = take_reload();
    let policy_changed = policy.set_routing(RoutingPolicy::load(paths));
    let dns_changed = dns.set_policy(DnsPolicy::load(paths));
    if reloaded || policy_changed || dns_changed {
        log!(
            Info,
            "reloaded local policy",
            gateway = policy.routing.gateway,
            accept_routes = policy.routing.accept_routes,
            manage_firewall = policy.routing.manage_firewall,
            fwmark = policy.routing.fwmark,
            exit_node = policy.routing.exit_node,
            use_exit = policy.routing.use_exit.as_deref().unwrap_or("off"),
            accept_dns = dns.policy().accept_dns,
            dns_manage_os = dns.policy().manage_os,
        );
    }
    (reloaded, policy_changed, dns_changed)
}

fn run_loop(
    args: &Args,
    install: Option<&Installation>,
    cooldown: Option<String>,
    policy: &mut TunnelPolicy,
    key: &[u8; 32],
    proxy: &Proxy,
) {
    crate::dns::os::cleanup_residual(Some(&policy.desired.interface), &args.paths.config_dir);
    let mut dns = DnsManager::new(DnsPolicy::load(&args.paths), args.paths.config_dir.clone());
    let mut status = StatusFile::open(&args.paths.run_dir)
        .inspect_err(|e| log!(Debug, "cannot open the status directory", error = e))
        .ok();
    let mut st = Status { state: "starting", last_contact: 0, last_error: String::new() };
    policy.write_status(status.as_mut(), &st, &dns, proxy);
    let mut backoff = 0;
    let mut last_refresh: Option<Instant> = None;
    let mut updates = UpdateSchedule::new(cooldown);
    // The first poll returns at once, so `warren status` shows the connection right after start.
    let mut first = true;
    while !stopping() {
        let (reloaded, policy_changed, dns_changed) = reload_local_policies(&args.paths, policy, &mut dns);
        policy.persist(&args.paths);
        if policy_changed || !policy.intact(proxy) {
            match policy.apply(key, proxy) {
                Ok(()) => {
                    log!(Info, "tunnel configured", address = policy.desired.tunnel.address);
                    policy.reconcile_dns(&mut dns);
                    if policy_changed || dns_changed {
                        policy.write_status(status.as_mut(), &st, &dns, proxy);
                    }
                }
                Err(e) => {
                    log!(Error, "cannot configure tunnel", error = e);
                    dns.teardown(Some(&policy.desired.interface));
                    st.state = "error";
                    st.last_error = e.to_string();
                    policy.write_status(status.as_mut(), &st, &dns, proxy);
                    sleep(30);
                    continue;
                }
            }
        } else if dns_changed {
            policy.reconcile_dns(&mut dns);
            policy.write_status(status.as_mut(), &st, &dns, proxy);
        }

        let wait =
            poll_wait(&policy.desired.tunnel, first || backoff != 0 || reloaded || policy_changed || dns_changed);
        first = false;
        let started = Instant::now();
        let generation = install.and_then(|_| selfupdate::remote_generation(&args.paths));
        let channel = selfupdate::update_channel(&args.paths);
        match policy.poll(wait, channel, generation.as_deref(), proxy) {
            Ok((lease, result)) => {
                let unchanged = result.is_none();
                backoff = 0;
                st.state = "connected";
                st.last_contact = log::now();
                st.last_error.clear();
                if let Err(e) = policy.accept(result, lease, key, proxy) {
                    log!(Error, "cannot apply peer policy; restricting tunnel to control", error = e);
                    st.last_error = e.to_string();
                    st.state = "error";
                    policy.restrict(key, proxy);
                    dns.teardown(Some(&policy.desired.interface));
                    backoff = 2;
                } else {
                    policy.reconcile_dns(&mut dns);
                    if unchanged && wait > 0 && started.elapsed() < MIN_POLL_INTERVAL {
                        sleep(MIN_POLL_INTERVAL.as_secs());
                    }
                }
                policy.persist(&args.paths);
            }
            Err(_) if stopping() => break,
            Err(_) if reloading() => {
                backoff = 0;
                continue;
            }
            Err(e) => {
                if matches!(e, Error::Server { status: 403, .. }) {
                    policy.restrict(key, proxy);
                    dns.teardown(Some(&policy.desired.interface));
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
        policy.write_status(status.as_mut(), &st, &dns, proxy);
        sleep(backoff);
    }
    dns.teardown(Some(&policy.desired.interface));
}

#[cfg(test)]
mod tests {
    use super::UpdateChannel::{Main, Release};
    use super::*;

    #[test]
    fn enrolled_bootstrap_rejects_plaintext_and_unchanged_first_poll() {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let config = AgentConfig { control: listener.local_addr().unwrap().to_string(), ..AgentConfig::default() };
        let saved =
            Saved { interface: "test".into(), server: "test".into(), mtu: 1420, tunnel: config }.bootstrap().unwrap();
        let body = saved.tunnel.to_kv().encode();
        let server = std::thread::spawn(move || {
            for (status, body) in [("200 OK", body.as_str()), ("304 Not Modified", "")] {
                let (mut socket, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(&socket).lines().map(std::result::Result::unwrap);
                let first = lines.next().unwrap();
                assert!(
                    first.contains("&session=")
                        && first.contains("&gateway=0&exit_node=0")
                        && !first.contains("e2ee=")
                        && !first.contains("wan=")
                        && !first.contains("subnets=")
                        && !first.contains("dns=")
                        && !first.contains("exit_nodes=")
                );
                while !lines.next().unwrap().is_empty() {}
                write!(socket, "HTTP/1.0 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let proxy = Proxy::start().unwrap();
        for _ in 0..2 {
            assert!(matches!(poll(&saved, 0, Release, None, false, false, &proxy), Err(Error::BadReply(_))));
        }
        server.join().unwrap();
    }

    #[test]
    fn update_schedule_hints_and_percent_encoding() {
        assert_eq!(
            (percent_encode("a b/ü"), percent_encode("linux-aarch64")),
            ("a%20b%2F%C3%BC".into(), "linux-aarch64".into())
        );
        let mut config = AgentConfig { update: "9.0.0".into(), ..Default::default() };
        assert_eq!(update_hint(&config, "epoch:1"), "");
        config.update_generation = Some("epoch:1".into());
        assert_eq!((update_hint(&config, "epoch:1"), update_hint(&config, "epoch:3")), ("9.0.0", ""));

        let last = Instant::now();
        let sched = UpdateSchedule { last_check: Some((last, AUTO_CHECK_INTERVAL)), last_request: "9.0.0".into() };
        assert!(!sched.due(Release, "9.0.1", last + Duration::from_secs(1)));
        assert!(!sched.due(Release, "9.0.2", last + Duration::from_secs(UPDATE_RETRY.as_secs() - 1)));
        assert!(sched.due(Release, "9.0.2", last + UPDATE_RETRY));
        assert!(
            !sched.due(Release, "9.0.0", last + UPDATE_RETRY)
                && sched.due(Release, "9.0.0", last + AUTO_CHECK_INTERVAL)
        );
        assert!(
            !sched.due(Main, "", last + Duration::from_secs(3599))
                && sched.due(Main, "", last + Duration::from_hours(1))
        );

        let sched2 = UpdateSchedule::new(Some("9.0.0".into()));
        let (last2, _) = sched2.last_check.unwrap();
        assert_eq!(sched2.last_request, "9.0.0");
        for target in ["", "9.0.0", "9.0.1"] {
            assert!(!sched2.due(Release, target, last2 + Duration::from_secs(UPDATE_RETRY.as_secs() - 1)));
            assert!(sched2.due(Release, target, last2 + UPDATE_RETRY));
        }
    }

    #[test]
    fn server_ip_recheck_reapplies_only_when_endpoint_conflicts() {
        use warren_proto::{PeerConfig, RelayConfig, codec};

        let gw = Ipv4Addr::new(10, 77, 0, 10);
        let cfg = AgentConfig {
            relay: Some(RelayConfig {
                port: 51821,
                secret: [1; 32],
                peers: vec![PeerConfig {
                    public_key: codec::encode_key(&[2; 32]),
                    endpoint: String::new(),
                    allowed_ips: vec!["10.77.0.10/32".into(), "203.0.113.0/24".into(), "192.168.10.0/24".into()],
                    keepalive: 0,
                }],
                routes: Vec::new(),
            }),
            ..Default::default()
        };
        let policy = RoutingPolicy {
            gateway: false,
            accept_routes: true,
            manage_firewall: false,
            fwmark: 0,
            exit_node: false,
            use_exit: None,
        };
        let compute = |ip| routing::effective_routes(&cfg, &policy, &[], ip);

        let mut applied = Vec::new();
        let (eff, mesh, ip) = apply_with_server_ip_recheck(None, compute, |e| {
            applied.push(e.active_external_cidrs().collect::<Vec<_>>());
            Ok(Some((applied.len(), Some(Ipv4Addr::new(203, 0, 113, 5)))))
        })
        .unwrap();
        assert_eq!(
            applied,
            [
                vec!["192.168.10.0/24".parse().unwrap(), "203.0.113.0/24".parse().unwrap()],
                vec!["192.168.10.0/24".parse().unwrap()]
            ]
        );
        assert_eq!(
            (mesh, ip, eff.peer_subnets[&gw].as_slice()),
            (Some(2), Some(Ipv4Addr::new(203, 0, 113, 5)), &["192.168.10.0/24".parse().unwrap()][..])
        );
        assert!(
            eff.external_routes
                .iter()
                .any(|r| r.cidr == "203.0.113.0/24".parse().unwrap() && r.state == ExternalRouteState::LocalConflict)
        );

        for (init, applied_ip, want_len) in [
            (Some(Ipv4Addr::new(198, 51, 100, 1)), Ipv4Addr::new(198, 51, 100, 2), 2),
            (Some(Ipv4Addr::new(203, 0, 113, 5)), Ipv4Addr::new(203, 0, 113, 5), 1),
        ] {
            let mut calls = 0;
            let (eff, mesh, ip) = apply_with_server_ip_recheck(init, compute, |_| {
                calls += 1;
                Ok(Some((calls, Some(applied_ip))))
            })
            .unwrap();
            assert_eq!((calls, mesh, ip, eff.peer_subnets[&gw].len()), (1, Some(1), Some(applied_ip), want_len));
        }
    }

    #[test]
    fn poll_wait_keeps_steady_relay_interval_for_lan_and_wan_peers() {
        use warren_proto::{PeerConfig, RelayConfig, codec};

        let make_cfg = |endpoint: &str| AgentConfig {
            relay: Some(RelayConfig {
                port: 51821,
                secret: [1; 32],
                peers: vec![PeerConfig {
                    public_key: codec::encode_key(&[2; 32]),
                    endpoint: endpoint.into(),
                    allowed_ips: vec!["10.77.0.10/32".into()],
                    keepalive: 0,
                }],
                routes: Vec::new(),
            }),
            ..Default::default()
        };
        let steady = LONG_POLL_SECS.min(CONTROL_LEASE.as_secs() / 3);
        assert_eq!(steady, 23);
        assert!(steady * 2 < CONTROL_LEASE.as_secs());

        for ep in
            ["192.168.1.10:41000", "10.0.0.5:41000", "172.16.0.5:41000", "203.0.113.5:51821", "[2001:db8::1]:51821", ""]
        {
            assert_eq!(poll_wait(&make_cfg(ep), false), steady, "endpoint {ep:?}");
        }
        assert_eq!(poll_wait(&AgentConfig::default(), false), LONG_POLL_SECS);
        assert_eq!(poll_wait(&make_cfg("192.168.1.10:41000"), true), 0);
        assert_eq!(poll_wait(&make_cfg("203.0.113.5:51821"), true), 0);
        assert_eq!(poll_wait(&AgentConfig::default(), true), 0);
    }

    #[test]
    fn exit_node_wan_suppression_policy_and_target_stripping() {
        assert!(allow_wan_direct_for(true, ExitRouteMode::Off));
        assert!(allow_wan_direct_for(true, ExitRouteMode::Active));
        assert!(allow_wan_direct_for(true, ExitRouteMode::FailClosed));
        assert!(allow_wan_direct_for(false, ExitRouteMode::Off));
        assert!(!allow_wan_direct_for(false, ExitRouteMode::Active));
        assert!(!allow_wan_direct_for(false, ExitRouteMode::FailClosed));

        let mut targets = vec![
            crate::relay::Target {
                ip: Ipv4Addr::new(10, 77, 0, 2),
                public: [1; 32],
                shared: [2; 32],
                keepalive: 0,
                direct: Some("192.168.1.10:41000".parse().unwrap()),
                allowed_ips: Vec::new(),
            },
            crate::relay::Target {
                ip: Ipv4Addr::new(10, 77, 0, 3),
                public: [3; 32],
                shared: [4; 32],
                keepalive: 0,
                direct: Some("203.0.113.5:51821".parse().unwrap()),
                allowed_ips: Vec::new(),
            },
            crate::relay::Target {
                ip: Ipv4Addr::new(10, 77, 0, 4),
                public: [5; 32],
                shared: [6; 32],
                keepalive: 0,
                direct: Some("[2001:db8::1]:51821".parse().unwrap()),
                allowed_ips: Vec::new(),
            },
        ];
        strip_wan_targets(&mut targets);
        assert_eq!(targets[0].direct, Some("192.168.1.10:41000".parse().unwrap()));
        assert_eq!(targets[1].direct, None);
        assert_eq!(targets[2].direct, None);
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod kernel_tests;
