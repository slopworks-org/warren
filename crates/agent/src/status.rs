//! `warren status` and `warren down`.

use crate::cli::Args;
use crate::dns::{DnsPolicy, DnsRuleState};
use crate::error::{Error, Result};
use crate::openwrt_luci::UpdatePrerequisites;
use crate::routing::{ExternalRouteState, RoutingPolicy};
use crate::state::Saved;
use crate::{log, tunnel};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::{Duration, SystemTime};
use warren_proto::{ExitNode, Ipv4Cidr, Kv, UpdateChannel, codec};
use warren_wgctl as wg;

/// "12s", "5m", "3h", "2d".
fn ago(d: Duration) -> String {
    match d.as_secs() {
        s @ 0..60 => format!("{s}s"),
        s @ 60..3600 => format!("{}m", s / 60),
        s @ 3600..86_400 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

/// "1.5 MiB".
fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let (mut unit, mut whole, mut tenths) = (0, n, 0);
    while whole >= 1024 && unit < UNITS.len() - 1 {
        tenths = (whole % 1024) * 10 / 1024;
        whole /= 1024;
        unit += 1;
    }
    if unit == 0 { format!("{n} B") } else { format!("{whole}.{tenths} {}", UNITS[unit]) }
}

fn load_saved(path: &Path) -> Result<Option<Saved>> {
    match Saved::load(path) {
        Ok(saved) => Ok(Some(saved)),
        Err(Error::NotRegistered) => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn status(args: &Args, json: bool) -> Result<()> {
    let saved = load_saved(&args.paths.config())?;
    let routing = RoutingPolicy::load(&args.paths);
    let dns_policy = DnsPolicy::load(&args.paths);
    let channel = crate::selfupdate::update_channel(&args.paths);
    let remote_updates = crate::selfupdate::remote_enabled(&args.paths);
    if json {
        let live_kv = saved.as_ref().and_then(|_| load_running_status(&args.paths.status()));
        let live_dev = saved.as_ref().and_then(|s| wg::get_device(&s.interface).ok());
        println!(
            "{}",
            render_json(&StatusSnapshot {
                saved: saved.as_ref(),
                default_interface: &args.interface,
                live_kv: live_kv.as_ref(),
                live_dev: live_dev.as_ref(),
                routing,
                dns_policy,
                update_channel: channel,
                remote_updates,
                update_prerequisites: UpdatePrerequisites::detect(),
                platform_openwrt: crate::state::is_openwrt(),
                now: SystemTime::now(),
            })
        );
        return Ok(());
    }
    let available = crate::selfupdate::latest(channel, Duration::from_secs(3))
        .ok()
        .filter(|r| warren_proto::is_update_available(channel, &r.version, warren_proto::VERSION))
        .map_or_else(String::new, |r| format!(" (v{} available)", r.version));
    println!("Version:    v{}{available}", warren_proto::VERSION);
    println!("Channel:    {channel}");
    println!("Automatic and dashboard updates: {}", if remote_updates { "on" } else { "off" });
    match saved {
        Some(saved) => tunnel_status(&saved),
        None => println!("Device:     not registered"),
    }
    control_status(&args.paths.status(), &routing, dns_policy);
    Ok(())
}

fn pid_is_alive(pid: libc::pid_t) -> bool {
    if pid <= 1 {
        return false;
    }
    // SAFETY: signal 0 only probes process existence without sending a signal.
    (unsafe { libc::kill(pid, 0) == 0 }) || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn kv_pid_is_alive(kv: &Kv) -> bool {
    kv.get("pid").and_then(|p| p.parse::<libc::pid_t>().ok()).is_some_and(pid_is_alive)
}

fn load_running_status(path: &Path) -> Option<Kv> {
    load_live_status(path).ok().flatten().filter(kv_pid_is_alive)
}

fn peer_paths(kv: &Kv) -> BTreeMap<Ipv4Addr, &str> {
    crate::relay::status_paths(kv)
        .filter_map(|e| e.split_once(' ').and_then(|(ip, p)| Some((ip.parse().ok()?, p))))
        .collect()
}

struct StatusSnapshot<'a> {
    saved: Option<&'a Saved>,
    default_interface: &'a str,
    live_kv: Option<&'a Kv>,
    live_dev: Option<&'a wg::DeviceInfo>,
    routing: RoutingPolicy,
    dns_policy: DnsPolicy,
    update_channel: UpdateChannel,
    remote_updates: bool,
    update_prerequisites: UpdatePrerequisites,
    platform_openwrt: bool,
    now: SystemTime,
}

/// Compact RFC 8259 JSON builder with automatic comma insertion.
pub(crate) struct Json(String);

pub(crate) trait JsonVal {
    fn write_to(self, j: &mut Json);
}

macro_rules! json_val {
    (disp: $($t:ty),*) => { $(impl JsonVal for $t { fn write_to(self, j: &mut Json) { let _ = write!(j.0, "{self}"); } })* };
    (str: $($t:ty),*) => { $(impl JsonVal for $t { fn write_to(self, j: &mut Json) { j.str(self.as_ref()); } })* };
}
json_val!(disp: bool, u32, u64);
json_val!(str: &str, String);

impl<T: JsonVal> JsonVal for Option<T> {
    fn write_to(self, j: &mut Json) {
        match self {
            Some(v) => v.write_to(j),
            None => j.0.push_str("null"),
        }
    }
}

impl Json {
    pub(crate) fn new(capacity: usize) -> Self {
        Self(String::with_capacity(capacity))
    }

    pub(crate) fn into_string(self) -> String {
        self.0
    }

    fn sep(&mut self) {
        if !matches!(self.0.as_bytes().last(), None | Some(b'{' | b'[')) {
            self.0.push(',');
        }
    }

    fn str(&mut self, s: &str) {
        self.0.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.0.push_str("\\\""),
                '\\' => self.0.push_str("\\\\"),
                '\x08' => self.0.push_str("\\b"),
                '\x0c' => self.0.push_str("\\f"),
                '\n' => self.0.push_str("\\n"),
                '\r' => self.0.push_str("\\r"),
                '\t' => self.0.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.0, "\\u{:04x}", c as u32);
                }
                c => self.0.push(c),
            }
        }
        self.0.push('"');
    }

    fn key(&mut self, k: &str) {
        self.sep();
        self.str(k);
        self.0.push(':');
    }

    pub(crate) fn kv(&mut self, k: &str, v: impl JsonVal) -> &mut Self {
        self.key(k);
        v.write_to(self);
        self
    }

    pub(crate) fn obj(&mut self, f: impl FnOnce(&mut Self)) {
        self.0.push('{');
        f(self);
        self.0.push('}');
    }

    pub(crate) fn obj_field(&mut self, k: &str, f: impl FnOnce(&mut Self)) {
        self.key(k);
        self.obj(f);
    }

    fn arr_field(&mut self, k: &str, f: impl FnOnce(&mut Self)) {
        self.key(k);
        self.0.push('[');
        f(self);
        self.0.push(']');
    }

    fn elem(&mut self, v: impl JsonVal) {
        self.sep();
        v.write_to(self);
    }

    fn elem_obj(&mut self, f: impl FnOnce(&mut Self)) {
        self.sep();
        self.obj(f);
    }
}

fn write_json_peers(j: &mut Json, snap: &StatusSnapshot<'_>) {
    let (Some(saved), Some(dev)) = (snap.saved, snap.live_dev) else { return };
    let hub_keys: BTreeSet<wg::Key> =
        saved.tunnel.peers.iter().filter_map(|p| codec::decode_key(&p.public_key)).collect();
    let paths = snap.live_kv.map_or_default(peer_paths);
    for peer in &dev.peers {
        let is_hub = hub_keys.contains(&peer.public_key);
        let overlay_ip = peer.allowed_ips.iter().find_map(|a| match a {
            wg::AllowedIp { addr: IpAddr::V4(ip), cidr: 32 } => Some(*ip),
            _ => None,
        });
        let path = overlay_ip.and_then(|ip| paths.get(&ip).copied()).or(is_hub.then_some("hub"));
        let hs_age = peer.last_handshake.and_then(|t| snap.now.duration_since(t).ok()).map(|d| d.as_secs());
        j.elem_obj(|j| {
            j.kv("public_key", codec::encode_key(&peer.public_key))
                .kv("overlay_ip", overlay_ip.map(|ip| ip.to_string()))
                .kv("endpoint", peer.endpoint.map(|e| e.to_string()))
                .kv("path", path)
                .kv("handshake_age_secs", hs_age)
                .kv("rx_bytes", peer.rx_bytes)
                .kv("tx_bytes", peer.tx_bytes);
            j.arr_field("allowed_ips", |j| peer.allowed_ips.iter().for_each(|a| j.elem(a.to_string())));
            j.kv("is_hub", is_hub);
        });
    }
}

fn write_json_dns(j: &mut Json, live_kv: Option<&Kv>, dns_policy: DnsPolicy) {
    let default_backend = if dns_policy.accept_dns { "disabled" } else { "opted_out" };
    j.obj_field("dns", |j| {
        j.kv("backend", live_kv.and_then(|k| k.get("dns_backend")).unwrap_or(default_backend));
        j.kv("listen", live_kv.and_then(|k| k.get("dns_listen")));
        j.kv("domain", live_kv.and_then(|k| k.get("dns_domain")));
        j.arr_field("hosts", |j| {
            for (name, addr) in
                live_kv.into_iter().flat_map(|k| k.get_all("dns_host")).filter_map(|h| h.split_once(' '))
            {
                j.elem_obj(|j| {
                    j.kv("name", name);
                    j.kv("address", addr);
                });
            }
        });
        j.arr_field("rules", |j| {
            for (st, domain, ns_raw, label) in
                live_kv.into_iter().flat_map(|k| k.get_all("dns_rule")).filter_map(parse_dns_rule)
            {
                j.elem_obj(|j| {
                    j.kv("state", st.as_str());
                    j.kv("domain", domain);
                    j.arr_field("nameservers", |j| {
                        for part in ns_raw.split(',').filter(|p| !p.is_empty()) {
                            j.elem(
                                warren_proto::dns::parse_nameserver(part)
                                    .map_or_else(|| part.to_string(), |a| a.to_string()),
                            );
                        }
                    });
                    j.kv("label", label);
                });
            }
        });
    });
}

fn render_json(snap: &StatusSnapshot<'_>) -> String {
    let registered = snap.saved.is_some();
    let live_kv = registered.then_some(snap.live_kv).flatten();
    let state = if registered {
        live_kv.map_or("stopped", |kv| kv.get("state").unwrap_or("unknown"))
    } else {
        "not_registered"
    };
    let live_dev = registered.then_some(snap.live_dev).flatten();
    let handshake_age_secs = snap.saved.zip(live_dev).and_then(|(s, dev)| {
        let latest = tunnel::hub_peers(s, dev).into_iter().filter_map(|p| p.last_handshake).max()?;
        snap.now.duration_since(latest).ok().map(|d| d.as_secs())
    });
    let (rx_bytes, tx_bytes) =
        live_dev.map_or((0, 0), |d| d.peers.iter().fold((0u64, 0u64), |(r, t), p| (r + p.rx_bytes, t + p.tx_bytes)));
    let last_contact =
        live_kv.and_then(|kv| kv.get("last_contact")).and_then(|v| v.parse::<u64>().ok()).filter(|&v| v > 0);

    let mut j = Json(String::with_capacity(512));
    j.obj(|j| {
        j.kv("registered", registered);
        j.kv("running", live_kv.is_some());
        j.kv("state", state);
        j.kv("agent_version", warren_proto::VERSION);
        j.kv("platform_openwrt", snap.platform_openwrt);
        j.kv("server", snap.saved.map(|s| s.server.as_str()));
        j.kv("device_name", snap.saved.map(|s| s.tunnel.name.as_str()));
        j.kv("interface", snap.saved.map_or(snap.default_interface, |s| s.interface.as_str()));
        j.kv("address", snap.saved.map(|s| s.tunnel.address.as_str()));
        j.kv("mtu", snap.saved.map(|s| u64::from(s.mtu)));
        j.kv("listen_port", live_dev.map(|d| u64::from(d.listen_port)));
        j.kv("live_fwmark", live_dev.map(|d| u64::from(d.fwmark)));
        j.kv("handshake_age_secs", handshake_age_secs);
        j.kv("rx_bytes", rx_bytes);
        j.kv("tx_bytes", tx_bytes);
        j.kv("last_contact", last_contact);
        j.kv("last_error", live_kv.and_then(|kv| kv.get("last_error")).unwrap_or(""));
        j.arr_field("peers", |j| write_json_peers(j, snap));
        j.obj_field("policy", |j| {
            j.kv("gateway", snap.routing.gateway);
            j.kv("accept_routes", snap.routing.accept_routes);
            j.kv("manage_firewall", snap.routing.manage_firewall);
            j.kv("fwmark", snap.routing.fwmark);
            j.kv("exit_node", snap.routing.exit_node);
            j.kv("use_exit", snap.routing.use_exit.as_deref());
            j.kv("accept_dns", snap.dns_policy.accept_dns);
            j.kv("dns_manage_os", snap.dns_policy.manage_os);
            j.kv("dns_listen", snap.dns_policy.listen.map(|a| a.to_string()));
            j.kv("update_channel", snap.update_channel.to_string());
            j.kv("remote_updates", snap.remote_updates);
        });
        j.obj_field("update_prerequisites", |j| {
            j.kv("curl", snap.update_prerequisites.curl);
            j.kv("ca_bundle", snap.update_prerequisites.ca_bundle);
            j.kv("ready", snap.update_prerequisites.ready());
        });
        j.kv("exit_node_advertise", snap.routing.exit_node);
        j.kv("exit_node_approved", live_kv.is_some_and(|kv| kv.get("exit_node_approved") == Some("on")));
        j.kv("exit_node_selected", snap.routing.use_exit.as_deref());
        j.kv("exit_node_active", live_kv.and_then(|kv| kv.get("exit_node_active")));
        j.kv("exit_node_active_name", live_kv.and_then(|kv| kv.get("exit_node_active_name")));
        j.arr_field("available_exit_nodes", |j| {
            for node in live_kv.into_iter().flat_map(|k| k.get_all("exit_node_available")).filter_map(parse_exit_node) {
                j.elem_obj(|j| {
                    j.kv("ip", node.overlay_ip.to_string());
                    j.kv("name", node.name);
                });
            }
        });
        j.arr_field("gateway_routes", |j| {
            for (cidr, label) in
                live_kv.into_iter().flat_map(|k| k.get_all("gateway_route")).filter_map(parse_gateway_route)
            {
                j.elem_obj(|j| {
                    j.kv("cidr", cidr.to_string());
                    j.kv("label", label);
                });
            }
        });
        j.arr_field("external_routes", |j| {
            for (st, gw, cidr, label) in
                live_kv.into_iter().flat_map(|k| k.get_all("ext_route")).filter_map(parse_ext_route)
            {
                j.elem_obj(|j| {
                    j.kv("state", st.as_str());
                    j.kv("gateway", gw.to_string());
                    j.kv("cidr", cidr.to_string());
                    j.kv("label", label);
                });
            }
        });
        write_json_dns(j, live_kv, snap.dns_policy);
    });
    j.0
}

fn tunnel_status(saved: &Saved) {
    let t = &saved.tunnel;
    println!("Device:     {} (#{})", t.name, t.device_id);
    println!("Address:    {}", t.address);
    println!("Interface:  {}", saved.interface);
    for p in &t.peers {
        let resolved = tunnel::resolve(&p.endpoint).map_or_default(|a| format!(" ({a})"));
        println!("Server:     {}{resolved}", p.endpoint);
    }
    match wg::get_device(&saved.interface) {
        Ok(dev) => {
            let hs = tunnel::handshake_age(saved, &dev).map_or_else(|| "never".into(), |a| format!("{} ago", ago(a)));
            let (rx, tx) =
                tunnel::hub_peers(saved, &dev).iter().fold((0, 0), |(r, t), p| (r + p.rx_bytes, t + p.tx_bytes));
            println!("Handshake:  {hs}");
            println!("Traffic:    received {}, sent {}", bytes(rx), bytes(tx));
        }
        Err(e) if wg::link_index(&saved.interface).is_none() => println!("Tunnel:     down ({e})"),
        Err(e) => println!("Tunnel:     unknown ({e})"),
    }
}

fn parse_gateway_route(line: &str) -> Option<(Ipv4Cidr, &str)> {
    let (cidr_str, label) = line.split_once(' ').map_or((line, ""), |(c, l)| (c, l.trim()));
    Some((Ipv4Cidr::parse_cidr(cidr_str).ok()?, label))
}

fn parse_ext_route(line: &str) -> Option<(ExternalRouteState, Ipv4Addr, Ipv4Cidr, &str)> {
    let (state_str, rest) = line.split_once(' ')?;
    let (gw_str, rest) = rest.split_once(' ')?;
    let (cidr_str, label) = rest.split_once(' ').map_or((rest, ""), |(c, l)| (c, l.trim()));
    Some((ExternalRouteState::parse(state_str)?, gw_str.parse().ok()?, Ipv4Cidr::parse_cidr(cidr_str).ok()?, label))
}

fn format_gateway_route(cidr: Ipv4Cidr, label: &str) -> String {
    if label.is_empty() { cidr.to_string() } else { format!("{cidr} ({label})") }
}

fn format_external_route_lines(kv: &Kv) -> Vec<String> {
    let paths = peer_paths(kv);
    kv.get_all("ext_route")
        .filter_map(parse_ext_route)
        .map(|(state, gw, cidr, label)| {
            let lbl = if label.is_empty() { String::new() } else { format!(" ({label})") };
            match state {
                ExternalRouteState::Active => {
                    let detail = match (label.is_empty(), paths.get(&gw).copied()) {
                        (false, Some(p)) => format!(" ({label}, {p})"),
                        (true, Some(p)) => format!(" ({p})"),
                        (_, None) => lbl,
                    };
                    format!("Route:      {cidr} via {gw}{detail}")
                }
                ExternalRouteState::OptedOut => format!("Route:      {cidr} via {gw}{lbl} [opted out locally]"),
                ExternalRouteState::LocalConflict => {
                    format!("Route:      {cidr} via {gw}{lbl} [skipped: local conflict]")
                }
            }
        })
        .collect()
}

fn parse_exit_node(line: &str) -> Option<ExitNode> {
    let (ip_str, name) = line.split_once(' ').map_or((line, ""), |(ip, n)| (ip, n.trim()));
    Some(ExitNode { overlay_ip: ip_str.parse().ok()?, name: name.to_string() })
}

/// Returns the list of currently available exit nodes reported by the running daemon.
pub fn live_exit_nodes(path: &Path) -> Vec<ExitNode> {
    load_running_status(path)
        .into_iter()
        .flat_map(|kv| kv.get_all("exit_node_available").filter_map(parse_exit_node).collect::<Vec<_>>())
        .collect()
}

/// Prints exit-node advertise state, selected target, active state, and available exit nodes for `warren exit`.
pub fn print_exit_status(path: &Path, policy: &RoutingPolicy) {
    let live = load_running_status(path);
    if cfg!(target_os = "linux") {
        let approved = live.as_ref().map(|kv| kv.get("exit_node_approved") == Some("on"));
        let adv = match (policy.exit_node, approved) {
            (false, _) => "off",
            (true, Some(true)) => "on (approved by server)",
            (true, Some(false)) => "on (awaiting admin approval)",
            (true, None) => "on (agent not running)",
        };
        println!("Advertise exit node:    {adv}");
    } else {
        println!("Advertise exit node:    off (Linux and OpenWrt only)");
    }
    match &policy.use_exit {
        None => println!("Selected exit node:     none (direct internet)"),
        Some(target) => {
            let active_ip = live.as_ref().and_then(|kv| kv.get("exit_node_active"));
            let active_name = live.as_ref().and_then(|kv| kv.get("exit_node_active_name"));
            println!("Selected exit node:     {target}");
            match (live.is_some(), active_ip, active_name) {
                (true, Some(ip), Some(name)) => println!("Active exit node:       {name} ({ip})"),
                (true, Some(ip), None) => println!("Active exit node:       {ip}"),
                (true, None, _) => println!("Active exit node:       none (unavailable — internet traffic blocked)"),
                (false, _, _) => println!("Active exit node:       none (agent not running)"),
            }
        }
    }
    if let Some(kv) = &live {
        let nodes: Vec<ExitNode> = kv.get_all("exit_node_available").filter_map(parse_exit_node).collect();
        let active_ip = kv.get("exit_node_active");
        if nodes.is_empty() {
            println!("Available exit nodes:   none");
        } else {
            println!("Available exit nodes:");
            for node in nodes {
                let ip = node.overlay_ip.to_string();
                let mark = if active_ip == Some(ip.as_str()) { " [active]" } else { "" };
                if node.name.is_empty() {
                    println!("  {ip}{mark}");
                } else {
                    println!("  {} ({ip}){mark}", node.name);
                }
            }
        }
    } else {
        println!("Available exit nodes:   unknown (agent not running)");
    }
}

/// Prints available exit nodes from the running daemon for `warren exit list`.
pub fn print_exit_list(path: &Path, _policy: &RoutingPolicy) {
    let Some(kv) = load_running_status(path) else {
        println!("Agent is not running.");
        return;
    };
    let nodes: Vec<ExitNode> = kv.get_all("exit_node_available").filter_map(parse_exit_node).collect();
    let active_ip = kv.get("exit_node_active");
    if nodes.is_empty() {
        println!("No exit nodes available.");
        return;
    }
    for node in nodes {
        let ip = node.overlay_ip.to_string();
        let marker = if active_ip == Some(ip.as_str()) { "* " } else { "  " };
        if node.name.is_empty() {
            println!("{marker}{ip}");
        } else {
            println!("{marker}{:<24} {ip}", node.name);
        }
    }
}

fn format_routing_lines(kv: Option<&Kv>, policy: &RoutingPolicy, gateway_supported: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if gateway_supported {
        let active_gw: Vec<String> = kv
            .into_iter()
            .flat_map(|k| k.get_all("gateway_route"))
            .filter_map(parse_gateway_route)
            .map(|(cidr, label)| format_gateway_route(cidr, label))
            .collect();
        lines.push(if !policy.gateway {
            "Gateway:    disabled".into()
        } else if active_gw.is_empty() {
            "Gateway:    enabled (no active subnets)".into()
        } else {
            format!("Gateway:    enabled — serving {}", active_gw.join(", "))
        });
        if policy.exit_node {
            let approved = kv.is_some_and(|k| k.get("exit_node_approved") == Some("on"));
            lines.push(if approved {
                "Exit node:  advertising (approved)".into()
            } else {
                "Exit node:  advertising (pending approval)".into()
            });
        }
    }
    if let Some(selected) = &policy.use_exit {
        let active_ip = kv.and_then(|k| k.get("exit_node_active"));
        let active_name = kv.and_then(|k| k.get("exit_node_active_name"));
        lines.push(match (active_ip, active_name) {
            (Some(ip), Some(name)) => format!("Exit route: {name} ({ip}) [active]"),
            (Some(ip), None) => format!("Exit route: {ip} [active]"),
            (None, _) => format!("Exit route: {selected} [unavailable — traffic blocked]"),
        });
    } else if let Some(kv) = kv {
        let avail = kv.get_all("exit_node_available").count();
        if avail > 0 {
            let noun = if avail == 1 { "node" } else { "nodes" };
            lines.push(format!("Exit route: direct ({avail} exit {noun} available)"));
        }
    }
    lines.push(format!("External routes: {}", if policy.accept_routes { "accepting" } else { "opted out locally" }));
    if let Some(kv) = kv {
        lines.extend(format_external_route_lines(kv));
    }
    lines
}

fn load_live_status(path: &Path) -> std::result::Result<Option<Kv>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("status unavailable ({e})")),
    };
    let Ok(kv) = Kv::parse(&text) else { return Err("status unavailable".into()) };
    if !status_is_current(&kv) {
        return Ok(None);
    }
    Ok(Some(kv))
}

fn with_live_status(path: &Path, show: impl FnOnce(&Kv)) {
    match load_live_status(path) {
        Ok(Some(kv)) => show(&kv),
        Ok(None) => println!("Control:    agent is not running"),
        Err(msg) => println!("Control:    {msg}"),
    }
}

/// Prints active gateway and external routes from the runtime status file for `warren routes`.
pub fn print_live_routes(path: &Path, policy: &RoutingPolicy) {
    with_live_status(path, |kv| {
        if cfg!(target_os = "linux") && policy.gateway {
            let serving: Vec<_> = kv
                .get_all("gateway_route")
                .filter_map(parse_gateway_route)
                .map(|(cidr, label)| format_gateway_route(cidr, label))
                .collect();
            if !serving.is_empty() {
                println!("Serving:    {}", serving.join(", "));
            }
        }
        for line in format_external_route_lines(kv) {
            println!("{line}");
        }
    });
}

fn parse_dns_rule(line: &str) -> Option<(DnsRuleState, &str, &str, &str)> {
    let (state_str, rest) = line.split_once(' ')?;
    let (domain, rest) = rest.split_once(' ')?;
    let (ns, label) = rest.split_once(' ').map_or((rest, ""), |(n, l)| (n, l.trim()));
    Some((DnsRuleState::parse(state_str)?, domain, ns, label))
}

fn format_dns_lines(kv: Option<&Kv>, policy: DnsPolicy, include_hosts: bool) -> Vec<String> {
    let Some(kv) = kv else {
        return vec![format!("DNS:        {}", if policy.accept_dns { "accepting" } else { "opted out locally" })];
    };
    let mut lines = Vec::new();
    let backend = kv.get("dns_backend").unwrap_or("disabled");
    lines.push(if !policy.accept_dns || backend == "opted_out" {
        "DNS:        opted out locally".into()
    } else if let Some(listen) = kv.get("dns_listen") {
        format!("DNS:        active via {backend} ({listen})")
    } else {
        format!("DNS:        {backend}")
    });
    if let Some(domain) = kv.get("dns_domain") {
        let hosts: Vec<_> = kv.get_all("dns_host").filter_map(|h| h.split_once(' ')).collect();
        let noun = if hosts.len() == 1 { "host" } else { "hosts" };
        lines.push(format!("DNS domain: {domain} ({} {noun})", hosts.len()));
        if include_hosts {
            lines.extend(hosts.into_iter().map(|(name, ip)| format!("DNS host:   {name}.{domain} -> {ip}")));
        }
    }
    for (state, domain, ns, label) in kv.get_all("dns_rule").filter_map(parse_dns_rule) {
        let lbl = if label.is_empty() { String::new() } else { format!(" ({label})") };
        let suffix = match state {
            DnsRuleState::Active => "",
            DnsRuleState::OptedOut => " [opted out locally]",
            DnsRuleState::Conflict => " [skipped: OS resolver conflict]",
            DnsRuleState::RouteOptedOut => " [skipped: subnet route opted out]",
            DnsRuleState::RouteConflict => " [skipped: subnet route conflict]",
        };
        lines.push(format!("DNS rule:   {domain} -> {ns}{lbl}{suffix}"));
    }
    lines
}

/// Prints live split-DNS resolver state, internal hosts, and zones for `warren dns`.
pub fn print_live_dns(path: &Path, policy: DnsPolicy) {
    with_live_status(path, |kv| {
        for line in format_dns_lines(Some(kv), policy, true) {
            println!("{line}");
        }
    });
}

fn control_status(path: &Path, policy: &RoutingPolicy, dns_policy: DnsPolicy) {
    let kv = match load_live_status(path) {
        Ok(Some(kv)) => kv,
        other => {
            for line in format_routing_lines(None, policy, cfg!(target_os = "linux"))
                .into_iter()
                .chain(format_dns_lines(None, dns_policy, false))
            {
                println!("{line}");
            }
            println!(
                "Control:    {}",
                match other {
                    Err(msg) => msg,
                    _ => "agent is not running".into(),
                }
            );
            return;
        }
    };
    for (ip, path) in crate::relay::status_paths(&kv).filter_map(|p| p.split_once(' ')) {
        println!("E2EE peer:  {ip} via {path}");
    }
    for line in format_routing_lines(Some(&kv), policy, cfg!(target_os = "linux")).into_iter().chain(format_dns_lines(
        Some(&kv),
        dns_policy,
        false,
    )) {
        println!("{line}");
    }
    let state = kv.get("state").unwrap_or("unknown");
    let contact = kv.get("last_contact").and_then(|v| v.parse::<u64>().ok()).filter(|&v| v > 0).map_or_else(
        || "never".to_string(),
        |v| format!("{} ago", ago(Duration::from_secs(log::now().saturating_sub(v)))),
    );
    let version = kv.get("config_version").map_or_else(String::new, |v| format!(" (config v{v})"));
    println!("Control:    {state}, last contact {contact}{version}");
    if let Some(err) = kv.get("last_error").filter(|e| !e.is_empty()) {
        println!("Last error: {err}");
    }
}

pub fn status_is_current(kv: &Kv) -> bool {
    crate::state::boot_id().is_ok_and(|boot_id| kv.get("boot_id") == Some(boot_id.as_str()))
}

pub fn down(args: &Args) -> Result<()> {
    let registration = if args.forget { crate::selfupdate::Forget::open(&args.paths)? } else { None };
    let saved = if args.forget {
        registration.as_ref().and_then(|r| r.load_config().ok())
    } else {
        Saved::load(&args.paths.config()).ok()
    };
    let iface = saved.map_or_else(|| args.interface.clone(), |s| s.interface);
    tunnel::remove_registration(&[&iface], || {
        if args.forget {
            registration
                .as_ref()
                .ok_or(Error::NotRegistered)?
                .public_key()
                .map_err(Error::io("reading registration key"))
        } else {
            crate::state::load_key(&args.paths.key()).map(|key| crate::state::public_key(&key))
        }
    })?;
    let _ = wg::clear_exit_routing();
    crate::gateway::cleanup_residual();
    crate::dns::os::cleanup_residual(Some(&iface), &args.paths.config_dir);
    if let Some(registration) = registration {
        registration.revoke()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;

    fn sample_saved(hub_key: [u8; 32]) -> Saved {
        Saved {
            server: "https://warren.example.com".into(),
            interface: "warren0".into(),
            mtu: 1420,
            tunnel: warren_proto::AgentConfig {
                version: 7,
                device_id: 3,
                name: "router \"main\"".into(),
                address: "10.77.0.5/16".into(),
                control: "10.77.0.1:7180".into(),
                peers: vec![warren_proto::PeerConfig {
                    public_key: codec::encode_key(&hub_key),
                    endpoint: "warren.example.com:51820".into(),
                    allowed_ips: vec!["10.77.0.1/32".into()],
                    keepalive: 25,
                }],
                ..Default::default()
            },
        }
    }

    fn openwrt_snapshot<'a>(
        saved: Option<&'a Saved>,
        live_kv: Option<&'a Kv>,
        live_dev: Option<&'a wg::DeviceInfo>,
        update_channel: UpdateChannel,
        remote_updates: bool,
    ) -> StatusSnapshot<'a> {
        StatusSnapshot {
            saved,
            default_interface: "warren0",
            live_kv,
            live_dev,
            routing: RoutingPolicy {
                gateway: false,
                accept_routes: false,
                manage_firewall: false,
                fwmark: 0x0020_0000,
                exit_node: false,
                use_exit: None,
            },
            dns_policy: DnsPolicy {
                accept_dns: false,
                manage_os: false,
                listen: Some("127.0.0.1:5355".parse().unwrap()),
            },
            update_channel,
            remote_updates,
            update_prerequisites: UpdatePrerequisites { curl: true, ca_bundle: true },
            platform_openwrt: true,
            now: SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_140_100),
        }
    }

    #[test]
    fn status_basics_and_error_handling() {
        assert_eq!(
            (ago(Duration::from_secs(5)), ago(Duration::from_secs(125)), ago(Duration::from_hours(25))),
            ("5s".into(), "2m".into(), "1d".into())
        );
        assert_eq!(
            (bytes(512), bytes(1536), bytes(3 * 1024 * 1024)),
            ("512 B".into(), "1.5 KiB".into(), "3.0 MiB".into())
        );

        let mut kv = Kv::new();
        kv.push("state", "connected");
        assert!(!status_is_current(&kv));
        let mut stale = kv.clone();
        stale.push("boot_id", "00000000-0000-0000-0000-000000000000");
        assert!(!status_is_current(&stale));
        kv.push("boot_id", crate::state::boot_id().unwrap());
        assert!(status_is_current(&kv));

        let mut j = Json(String::new());
        j.str("a\"b\\c\nd\re\tf\x08g\x0ch\x00\x1f");
        assert_eq!(j.0, "\"a\\\"b\\\\c\\nd\\re\\tf\\bg\\fh\\u0000\\u001f\"");

        for (pid, alive) in [
            (Some(std::process::id().to_string()), true),
            (Some("1".into()), false),
            (Some("99999999".into()), false),
            (None, false),
        ] {
            let mut k = Kv::new();
            if let Some(p) = pid {
                k.push("pid", p);
            }
            assert_eq!(kv_pid_is_alive(&k), alive);
        }

        let dir = TempDir::new("status-cfg");
        let args = Args::parse(
            ["status", "--json", "--config-dir", dir.str(), "--run-dir", dir.str()].into_iter().map(str::to_owned),
        )
        .unwrap();
        status(&args, true).unwrap();
        std::fs::write(args.paths.config(), "not valid config\n").unwrap();
        assert!(matches!(status(&args, false), Err(Error::Format { what: "agent.conf", .. })));
        std::fs::remove_file(args.paths.config()).unwrap();
        std::fs::create_dir(args.paths.config()).unwrap();
        assert!(matches!(status(&args, false), Err(Error::Io { .. })));
    }

    #[test]
    fn render_json_schemas() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_140_100);
        let check = |json: &str, needles: &[&str]| {
            for n in needles {
                assert!(json.contains(n), "missing {n} in {json}");
            }
        };
        check(
            &render_json(&openwrt_snapshot(None, None, None, UpdateChannel::Release, false)),
            &[
                "\"registered\":false,\"running\":false,\"state\":\"not_registered\"",
                "\"platform_openwrt\":true,\"server\":null,\"device_name\":null,\"interface\":\"warren0\"",
                "\"address\":null,\"mtu\":null,\"listen_port\":null,\"live_fwmark\":null",
                "\"handshake_age_secs\":null,\"rx_bytes\":0,\"tx_bytes\":0,\"last_contact\":null,\"last_error\":\"\"",
                "\"peers\":[]",
                "\"policy\":{\"gateway\":false,\"accept_routes\":false,\"manage_firewall\":false,\"fwmark\":2097152,\"exit_node\":false,\"use_exit\":null,\"accept_dns\":false,\"dns_manage_os\":false,\"dns_listen\":\"127.0.0.1:5355\",\"update_channel\":\"release\",\"remote_updates\":false}",
                "\"update_prerequisites\":{\"curl\":true,\"ca_bundle\":true,\"ready\":true}",
                "\"exit_node_advertise\":false,\"exit_node_approved\":false,\"exit_node_selected\":null,\"exit_node_active\":null,\"exit_node_active_name\":null,\"available_exit_nodes\":[]",
                "\"gateway_routes\":[],\"external_routes\":[]",
                "\"dns\":{\"backend\":\"opted_out\",\"listen\":null,\"domain\":null,\"hosts\":[],\"rules\":[]}",
            ],
        );

        let (hub_key, peer_key) = ([1u8; 32], [2u8; 32]);
        let saved = sample_saved(hub_key);
        let mut stopped = openwrt_snapshot(Some(&saved), None, None, UpdateChannel::Main, true);
        stopped.update_prerequisites = UpdatePrerequisites { curl: true, ca_bundle: false };
        check(
            &render_json(&stopped),
            &[
                "\"registered\":true,\"running\":false,\"state\":\"stopped\"",
                "\"server\":\"https://warren.example.com\",\"device_name\":\"router \\\"main\\\"\"",
                "\"mtu\":1420,\"listen_port\":null,\"live_fwmark\":null",
                "\"update_channel\":\"main\",\"remote_updates\":true",
                "\"update_prerequisites\":{\"curl\":true,\"ca_bundle\":false,\"ready\":false}",
            ],
        );

        let mut kv = Kv::new();
        for (k, v) in [
            ("state", "connected"),
            ("last_contact", "1735140000"),
            ("last_error", ""),
            ("e2ee_path", "10.77.0.2 direct"),
            ("gateway_route", "192.168.2.0/24 Home LAN"),
            ("ext_route", "opted_out 10.77.0.10 192.168.10.0/24 Office"),
            ("dns_backend", "stub-only"),
            ("dns_listen", "127.0.0.1:5355"),
            ("dns_domain", "warren.internal"),
            ("dns_host", "nas 10.77.0.2"),
            ("dns_rule", "active corp.local 10.50.0.1 Corp"),
            ("exit_node_approved", "on"),
            ("exit_node_active", "10.77.0.10"),
            ("exit_node_active_name", "Home Router"),
            ("exit_node_available", "10.77.0.10 Home Router"),
            ("exit_node_available", "10.77.0.11"),
        ] {
            kv.push(k, v);
        }
        kv.push("e2ee_until_ms", (u64::MAX / 2).to_string());
        let peer_info = |key, ep: &str, age, rx, tx, ka, ip: &str| wg::PeerInfo {
            public_key: key,
            endpoint: Some(ep.parse().unwrap()),
            last_handshake: Some(now - Duration::from_secs(age)),
            rx_bytes: rx,
            tx_bytes: tx,
            keepalive: ka,
            allowed_ips: vec![ip.parse().unwrap()],
        };
        let dev = wg::DeviceInfo {
            public_key: Some([9u8; 32]),
            listen_port: 51820,
            fwmark: 0x0020_0000,
            peers: vec![
                peer_info(hub_key, "198.51.100.10:51820", 12, 122_456, 652_321, 25, "10.77.0.1/32"),
                peer_info(peer_key, "192.168.2.50:41234", 8, 1_000, 2_000, 0, "10.77.0.2/32"),
            ],
        };
        let mut snap = openwrt_snapshot(Some(&saved), Some(&kv), Some(&dev), UpdateChannel::Release, false);
        snap.routing.exit_node = true;
        snap.routing.use_exit = Some("10.77.0.10".into());
        let connected = render_json(&snap);
        let peer_json = format!(
            "{{\"public_key\":\"{}\",\"overlay_ip\":\"10.77.0.2\",\"endpoint\":\"192.168.2.50:41234\",\"path\":\"direct\",\"handshake_age_secs\":8,\"rx_bytes\":1000,\"tx_bytes\":2000,\"allowed_ips\":[\"10.77.0.2/32\"],\"is_hub\":false}}",
            codec::encode_key(&peer_key)
        );
        check(
            &connected,
            &[
                "\"registered\":true,\"running\":true,\"state\":\"connected\"",
                "\"listen_port\":51820,\"live_fwmark\":2097152,\"handshake_age_secs\":12",
                "\"rx_bytes\":123456,\"tx_bytes\":654321,\"last_contact\":1735140000,\"last_error\":\"\"",
                &peer_json,
                "\"exit_node_advertise\":true,\"exit_node_approved\":true,\"exit_node_selected\":\"10.77.0.10\",\"exit_node_active\":\"10.77.0.10\",\"exit_node_active_name\":\"Home Router\"",
                "\"available_exit_nodes\":[{\"ip\":\"10.77.0.10\",\"name\":\"Home Router\"},{\"ip\":\"10.77.0.11\",\"name\":\"\"}]",
                "\"gateway_routes\":[{\"cidr\":\"192.168.2.0/24\",\"label\":\"Home LAN\"}]",
                "\"external_routes\":[{\"state\":\"opted_out\",\"gateway\":\"10.77.0.10\",\"cidr\":\"192.168.10.0/24\",\"label\":\"Office\"}]",
                "\"dns\":{\"backend\":\"stub-only\",\"listen\":\"127.0.0.1:5355\",\"domain\":\"warren.internal\",\"hosts\":[{\"name\":\"nas\",\"address\":\"10.77.0.2\"}],\"rules\":[{\"state\":\"active\",\"domain\":\"corp.local\",\"nameservers\":[\"10.50.0.1:53\"],\"label\":\"Corp\"}]}",
            ],
        );
        assert!(!connected.contains("private_key"));
    }

    #[test]
    fn renders_routing_and_dns_lines() {
        let mut kv = Kv::new();
        kv.push("e2ee_until_ms", (u64::MAX / 2).to_string());
        for (k, v) in [
            ("e2ee_path", "10.77.0.10 direct"),
            ("e2ee_path", "10.77.0.11 relay"),
            ("gateway_route", "192.168.50.0/24 Home LAN"),
            ("gateway_route", "10.99.0.0/16"),
            ("ext_route", "active 10.77.0.10 192.168.10.0/24 Office LAN"),
            ("ext_route", "active 10.77.0.11 172.16.0.0/20"),
            ("ext_route", "opted_out 10.77.0.10 192.168.20.0/24 Lab"),
            ("ext_route", "conflict 10.77.0.11 192.168.1.0/24 Local LAN"),
            ("dns_backend", "systemd-resolved"),
            ("dns_listen", "127.0.0.100:53"),
            ("dns_domain", "warren.internal"),
            ("dns_host", "gw 10.77.0.2"),
            ("dns_host", "nas 10.77.0.3"),
            ("dns_rule", "active corp1.local 10.50.0.2 Office"),
            ("dns_rule", "conflict custom.local 10.60.0.2"),
            ("dns_rule", "route_opted_out lab.local 10.70.0.2 Lab"),
        ] {
            kv.push(k, v);
        }
        let p = |gateway, accept_routes| RoutingPolicy {
            gateway,
            accept_routes,
            manage_firewall: gateway,
            fwmark: 0,
            exit_node: false,
            use_exit: None,
        };
        assert_eq!(
            format_routing_lines(Some(&kv), &p(true, true), true),
            [
                "Gateway:    enabled — serving 192.168.50.0/24 (Home LAN), 10.99.0.0/16",
                "External routes: accepting",
                "Route:      192.168.10.0/24 via 10.77.0.10 (Office LAN, direct)",
                "Route:      172.16.0.0/20 via 10.77.0.11 (relay)",
                "Route:      192.168.20.0/24 via 10.77.0.10 (Lab) [opted out locally]",
                "Route:      192.168.1.0/24 via 10.77.0.11 (Local LAN) [skipped: local conflict]",
            ]
        );
        assert_eq!(
            format_routing_lines(None, &p(true, false), true),
            ["Gateway:    enabled (no active subnets)", "External routes: opted out locally"]
        );
        assert_eq!(format_routing_lines(None, &p(false, true), false), ["External routes: accepting"]);

        let mut exit_kv = Kv::new();
        exit_kv.push("exit_node_approved", "on");
        exit_kv.push("exit_node_active", "10.77.0.10");
        exit_kv.push("exit_node_active_name", "Home");
        exit_kv.push("exit_node_available", "10.77.0.10 Home");
        let exit_policy = RoutingPolicy { exit_node: true, use_exit: Some("10.77.0.10".into()), ..p(false, true) };
        let exit_lines = format_routing_lines(Some(&exit_kv), &exit_policy, true);
        assert!(exit_lines.contains(&"Exit node:  advertising (approved)".into()));
        assert!(exit_lines.contains(&"Exit route: Home (10.77.0.10) [active]".into()));

        let dp = DnsPolicy { accept_dns: true, manage_os: true, listen: None };
        assert_eq!(
            format_dns_lines(Some(&kv), dp, false),
            [
                "DNS:        active via systemd-resolved (127.0.0.100:53)",
                "DNS domain: warren.internal (2 hosts)",
                "DNS rule:   corp1.local -> 10.50.0.2 (Office)",
                "DNS rule:   custom.local -> 10.60.0.2 [skipped: OS resolver conflict]",
                "DNS rule:   lab.local -> 10.70.0.2 (Lab) [skipped: subnet route opted out]",
            ]
        );
        let detailed = format_dns_lines(Some(&kv), dp, true);
        assert!(detailed.contains(&"DNS host:   gw.warren.internal -> 10.77.0.2".into()));
        assert!(detailed.contains(&"DNS host:   nas.warren.internal -> 10.77.0.3".into()));
        assert_eq!(
            format_dns_lines(None, DnsPolicy { accept_dns: false, manage_os: false, listen: None }, false),
            ["DNS:        opted out locally"]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires the privileged runtime lock directory"]
    fn forget_removes_credentials_from_a_custom_config_directory() {
        const ON_POLICY: &str = "on 0123456789abcdef0123456789abcdef:1\n";
        const OFF_POLICY: &str = "off 0123456789abcdef0123456789abcdef:2\n";
        let _guard = crate::daemon::kernel_tests::NETWORK.lock().unwrap();
        let dir = TempDir::new("forget");
        let suffix = warren_proto::codec::hex_encode(&crate::state::random_bytes::<4>().unwrap());
        let args = Args::parse(
            ["down", "--forget", "--interface", &format!("wf{suffix}"), "--config-dir", dir.str()]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        std::fs::write(args.paths.config(), "test config").unwrap();
        std::fs::write(args.paths.key(), "test key").unwrap();
        std::fs::write(args.paths.update_policy(), ON_POLICY).unwrap();

        let iface = &args.interface;
        wg::create_wireguard_link(iface).unwrap();
        assert!(down(&args).is_err());
        assert!(wg::link_index(iface).is_some());
        assert!(args.paths.config().exists() && args.paths.key().exists() && args.paths.update_policy().exists());
        wg::delete_link(iface).unwrap();

        down(&args).unwrap();
        assert!(!args.paths.config().exists() && !args.paths.key().exists());
        assert_eq!(std::fs::read_to_string(args.paths.update_policy()).unwrap(), OFF_POLICY);
        assert!(!crate::selfupdate::remote_enabled(&args.paths));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root-owned update fixtures"]
    fn forget_uses_the_policy_lock_and_unlinks_entries_through_a_directory_alias() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        const ON_POLICY: &str = "on 0123456789abcdef0123456789abcdef:1\n";
        const OFF_POLICY: &str = "off 0123456789abcdef0123456789abcdef:2\n";
        let _guard = crate::daemon::kernel_tests::NETWORK.lock().unwrap();
        let fixture = crate::update_service::tests::Fixture::new();
        let alias = fixture.dir.join("alias");
        symlink(&fixture.dir, &alias).unwrap();
        let args = Args::parse(
            ["down", "--forget", "--interface", "wf-forget-alias", "--config-dir", alias.to_str().unwrap()]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();

        let paths = fixture.paths();
        let dir = std::fs::File::open(&fixture.dir).unwrap();
        let lock_path = crate::selfupdate::policy_lock_path(&dir).unwrap();
        let lock = crate::update_files::open_lock(&lock_path).unwrap();
        std::fs::write(paths.config(), "test config").unwrap();
        std::fs::write(paths.update_policy(), ON_POLICY).unwrap();
        let target_key = fixture.dir.join("untouched");
        std::fs::write(&target_key, "test key").unwrap();
        std::fs::remove_file(paths.key()).unwrap();
        symlink(&target_key, paths.key()).unwrap();

        // A reused directory inode can already have a policy lock file.
        let permissions = lock.metadata().unwrap().permissions();
        lock.set_permissions(std::fs::Permissions::from_mode(permissions.mode() | 0o020)).unwrap();
        let result = down(&args);
        lock.set_permissions(permissions).unwrap();
        assert!(matches!(
            result,
            Err(crate::error::Error::Io { what, source })
                if what == format!("opening lock {}", lock_path.display())
                    && source.kind() == std::io::ErrorKind::PermissionDenied
        ));
        assert!(paths.config().exists() && paths.key().exists());
        assert_eq!(std::fs::read_to_string(paths.update_policy()).unwrap(), ON_POLICY);

        // A revocation failure must also leave the credentials alone.
        std::fs::remove_file(paths.update_policy()).unwrap();
        std::fs::create_dir(paths.update_policy()).unwrap();
        assert!(down(&args).is_err());
        assert!(paths.config().exists() && paths.key().exists());
        std::fs::remove_dir(paths.update_policy()).unwrap();
        std::fs::write(paths.update_policy(), ON_POLICY).unwrap();

        down(&args).unwrap();
        assert!(!paths.config().exists());
        assert_eq!(std::fs::read_to_string(paths.update_policy()).unwrap(), OFF_POLICY);
        assert!(!crate::selfupdate::remote_enabled(&paths));
        assert!(std::fs::symlink_metadata(paths.key()).is_err());
        assert_eq!(std::fs::read_to_string(&target_key).unwrap(), "test key");
    }
}
