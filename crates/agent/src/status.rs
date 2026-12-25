//! `warren status` and `warren down`.

use crate::cli::Args;
use crate::dns::{DnsPolicy, DnsRuleState};
use crate::error::{Error, Result};
use crate::routing::{ExternalRouteState, RoutingPolicy};
use crate::state::Saved;
use crate::{log, tunnel};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};
use warren_proto::{Ipv4Cidr, Kv, UpdateChannel, codec};
use warren_wgctl as wg;

/// "12s", "5m", "3h", "2d".
fn ago(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s / 60),
        3600..86_400 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86_400),
    }
}

/// "1.5 MiB".
fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut unit = 0;
    let mut whole = n;
    let mut tenths = 0;
    while whole >= 1024 && unit < UNITS.len() - 1 {
        tenths = (whole % 1024) * 10 / 1024;
        whole /= 1024;
        unit += 1;
    }
    if unit == 0 { format!("{n} B") } else { format!("{whole}.{tenths} {}", UNITS[unit]) }
}

pub fn status(args: &Args, json: bool) -> Result<()> {
    if json {
        return status_json(args);
    }
    let saved = match Saved::load(&args.paths.config()) {
        Ok(saved) => Some(saved),
        Err(Error::NotRegistered) => None,
        Err(e) => return Err(e),
    };
    let channel = crate::selfupdate::update_channel(&args.paths);
    let available = crate::selfupdate::latest(channel, Duration::from_secs(3))
        .ok()
        .filter(|release| warren_proto::is_update_available(channel, &release.version, warren_proto::VERSION))
        .map_or_else(String::new, |release| format!(" (v{} available)", release.version));
    println!("Version:    v{}{available}", warren_proto::VERSION);
    println!("Channel:    {channel}");
    println!(
        "Automatic and dashboard updates: {}",
        if crate::selfupdate::remote_enabled(&args.paths) { "on" } else { "off" }
    );
    let policy = RoutingPolicy::load(&args.paths);
    let dns_policy = DnsPolicy::load(&args.paths);
    match saved {
        Some(saved) => tunnel_status(&saved),
        None => println!("Device:     not registered"),
    }
    control_status(&args.paths.status(), policy, dns_policy);
    Ok(())
}

fn pid_is_alive(pid: libc::pid_t) -> bool {
    if pid <= 1 {
        return false;
    }
    // SAFETY: signal 0 only probes process existence without sending a signal.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn kv_pid_is_alive(kv: &Kv) -> bool {
    kv.get("pid").and_then(|p| p.parse::<libc::pid_t>().ok()).is_some_and(pid_is_alive)
}

fn load_running_status(path: &std::path::Path) -> Option<Kv> {
    let kv = load_live_status(path).ok().flatten()?;
    kv_pid_is_alive(&kv).then_some(kv)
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
    platform_openwrt: bool,
    now: SystemTime,
}

fn status_json(args: &Args) -> Result<()> {
    let saved = match Saved::load(&args.paths.config()) {
        Ok(saved) => Some(saved),
        Err(Error::NotRegistered) => None,
        Err(e) => return Err(e),
    };
    let routing = RoutingPolicy::load(&args.paths);
    let dns_policy = DnsPolicy::load(&args.paths);
    let update_channel = crate::selfupdate::update_channel(&args.paths);
    let remote_updates = crate::selfupdate::remote_enabled(&args.paths);
    let live_kv = saved.as_ref().and_then(|_| load_running_status(&args.paths.status()));
    let live_dev = saved.as_ref().and_then(|s| wg::get_device(&s.interface).ok());
    let snapshot = StatusSnapshot {
        saved: saved.as_ref(),
        default_interface: &args.interface,
        live_kv: live_kv.as_ref(),
        live_dev: live_dev.as_ref(),
        routing,
        dns_policy,
        update_channel,
        remote_updates,
        platform_openwrt: crate::state::is_openwrt(),
        now: SystemTime::now(),
    };
    println!("{}", render_json(&snapshot));
    Ok(())
}

/// Escapes `s` as an RFC 8259 JSON string literal (including surrounding quotes).
fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(s) => write_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn write_json_opt_u64(out: &mut String, value: Option<u64>) {
    match value {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

fn write_json_bool(out: &mut String, value: bool) {
    out.push_str(if value { "true" } else { "false" });
}

fn write_json_peers(out: &mut String, snap: &StatusSnapshot<'_>) {
    out.push('[');
    if let (Some(saved), Some(dev)) = (snap.saved, snap.live_dev) {
        let hub_keys: BTreeSet<wg::Key> =
            saved.tunnel.peers.iter().filter_map(|p| codec::decode_key(&p.public_key)).collect();
        let peer_paths: BTreeMap<Ipv4Addr, &str> = snap
            .live_kv
            .into_iter()
            .flat_map(crate::relay::status_paths)
            .filter_map(|entry| {
                let (ip, path) = entry.split_once(' ')?;
                Some((ip.parse().ok()?, path))
            })
            .collect();
        for (idx, peer) in dev.peers.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let is_hub = hub_keys.contains(&peer.public_key);
            let overlay_ip = peer.allowed_ips.iter().find_map(|a| match a {
                wg::AllowedIp { addr: IpAddr::V4(ip), cidr: 32 } => Some(*ip),
                _ => None,
            });
            let path = overlay_ip.and_then(|ip| peer_paths.get(&ip).copied()).or(is_hub.then_some("hub"));
            let hs_age = peer.last_handshake.and_then(|t| snap.now.duration_since(t).ok()).map(|d| d.as_secs());
            let endpoint = peer.endpoint.map(|e| e.to_string());
            let overlay_str = overlay_ip.map(|ip| ip.to_string());
            out.push_str("{\"public_key\":");
            write_json_str(out, &codec::encode_key(&peer.public_key));
            out.push_str(",\"overlay_ip\":");
            write_json_opt_str(out, overlay_str.as_deref());
            out.push_str(",\"endpoint\":");
            write_json_opt_str(out, endpoint.as_deref());
            out.push_str(",\"path\":");
            write_json_opt_str(out, path);
            out.push_str(",\"handshake_age_secs\":");
            write_json_opt_u64(out, hs_age);
            let _ = write!(out, ",\"rx_bytes\":{},\"tx_bytes\":{},\"allowed_ips\":[", peer.rx_bytes, peer.tx_bytes);
            for (ip_idx, allowed) in peer.allowed_ips.iter().enumerate() {
                if ip_idx > 0 {
                    out.push(',');
                }
                write_json_str(out, &allowed.to_string());
            }
            out.push_str("],\"is_hub\":");
            write_json_bool(out, is_hub);
            out.push('}');
        }
    }
    out.push(']');
}

fn write_json_policy(out: &mut String, snap: &StatusSnapshot<'_>) {
    let dns_listen = snap.dns_policy.listen.map(|a| a.to_string());
    out.push_str("{\"gateway\":");
    write_json_bool(out, snap.routing.gateway);
    out.push_str(",\"accept_routes\":");
    write_json_bool(out, snap.routing.accept_routes);
    out.push_str(",\"manage_firewall\":");
    write_json_bool(out, snap.routing.manage_firewall);
    let _ = write!(out, ",\"fwmark\":{}", snap.routing.fwmark);
    out.push_str(",\"accept_dns\":");
    write_json_bool(out, snap.dns_policy.accept_dns);
    out.push_str(",\"dns_manage_os\":");
    write_json_bool(out, snap.dns_policy.manage_os);
    out.push_str(",\"dns_listen\":");
    write_json_opt_str(out, dns_listen.as_deref());
    out.push_str(",\"update_channel\":");
    write_json_str(out, &snap.update_channel.to_string());
    out.push_str(",\"remote_updates\":");
    write_json_bool(out, snap.remote_updates);
    out.push('}');
}

fn write_json_routes(out: &mut String, kv: Option<&Kv>) {
    out.push_str(",\"gateway_routes\":[");
    if let Some(kv) = kv {
        for (idx, (cidr, label)) in kv.get_all("gateway_route").filter_map(parse_gateway_route).enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"cidr\":");
            write_json_str(out, &cidr.to_string());
            out.push_str(",\"label\":");
            write_json_str(out, label);
            out.push('}');
        }
    }
    out.push_str("],\"external_routes\":[");
    if let Some(kv) = kv {
        for (idx, (state, gw, cidr, label)) in kv.get_all("ext_route").filter_map(parse_ext_route).enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"state\":");
            write_json_str(out, state.as_str());
            out.push_str(",\"gateway\":");
            write_json_str(out, &gw.to_string());
            out.push_str(",\"cidr\":");
            write_json_str(out, &cidr.to_string());
            out.push_str(",\"label\":");
            write_json_str(out, label);
            out.push('}');
        }
    }
    out.push(']');
}

fn write_json_dns(out: &mut String, kv: Option<&Kv>, dns_policy: DnsPolicy) {
    let default_backend = if dns_policy.accept_dns { "disabled" } else { "opted_out" };
    let backend = kv.and_then(|k| k.get("dns_backend")).unwrap_or(default_backend);
    let listen = kv.and_then(|k| k.get("dns_listen"));
    let domain = kv.and_then(|k| k.get("dns_domain"));
    out.push_str(",\"dns\":{\"backend\":");
    write_json_str(out, backend);
    out.push_str(",\"listen\":");
    write_json_opt_str(out, listen);
    out.push_str(",\"domain\":");
    write_json_opt_str(out, domain);
    out.push_str(",\"hosts\":[");
    if let Some(kv) = kv {
        for (idx, (name, addr)) in kv.get_all("dns_host").filter_map(|h| h.split_once(' ')).enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            write_json_str(out, name);
            out.push_str(",\"address\":");
            write_json_str(out, addr);
            out.push('}');
        }
    }
    out.push_str("],\"rules\":[");
    if let Some(kv) = kv {
        for (idx, (state, rule_domain, ns_raw, label)) in kv.get_all("dns_rule").filter_map(parse_dns_rule).enumerate()
        {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"state\":");
            write_json_str(out, state.as_str());
            out.push_str(",\"domain\":");
            write_json_str(out, rule_domain);
            out.push_str(",\"nameservers\":[");
            for (ns_idx, part) in ns_raw.split(',').filter(|p| !p.is_empty()).enumerate() {
                if ns_idx > 0 {
                    out.push(',');
                }
                let formatted =
                    warren_proto::dns::parse_nameserver(part).map_or_else(|| part.to_string(), |a| a.to_string());
                write_json_str(out, &formatted);
            }
            out.push_str("],\"label\":");
            write_json_str(out, label);
            out.push('}');
        }
    }
    out.push_str("]}");
}

fn render_json(snap: &StatusSnapshot<'_>) -> String {
    let registered = snap.saved.is_some();
    let live_kv = if registered { snap.live_kv } else { None };
    let running = live_kv.is_some();
    let state = if !registered {
        "not_registered"
    } else if let Some(kv) = live_kv {
        kv.get("state").unwrap_or("unknown")
    } else {
        "stopped"
    };
    let interface = snap.saved.map_or(snap.default_interface, |s| s.interface.as_str());
    let listen_port = if registered { snap.live_dev.map(|d| u64::from(d.listen_port)) } else { None };
    let live_fwmark = if registered { snap.live_dev.map(|d| u64::from(d.fwmark)) } else { None };
    let handshake_age_secs = snap.saved.zip(snap.live_dev).and_then(|(s, dev)| {
        let latest = tunnel::hub_peers(s, dev).into_iter().filter_map(|p| p.last_handshake).max()?;
        snap.now.duration_since(latest).ok().map(|d| d.as_secs())
    });
    let (rx_bytes, tx_bytes) = if registered {
        snap.live_dev
            .map_or((0, 0), |d| d.peers.iter().fold((0u64, 0u64), |(r, t), p| (r + p.rx_bytes, t + p.tx_bytes)))
    } else {
        (0, 0)
    };
    let last_contact =
        live_kv.and_then(|kv| kv.get("last_contact")).and_then(|v| v.parse::<u64>().ok()).filter(|&v| v > 0);
    let last_error = live_kv.and_then(|kv| kv.get("last_error")).unwrap_or("");

    let mut out = String::with_capacity(512);
    out.push_str("{\"registered\":");
    write_json_bool(&mut out, registered);
    out.push_str(",\"running\":");
    write_json_bool(&mut out, running);
    out.push_str(",\"state\":");
    write_json_str(&mut out, state);
    out.push_str(",\"agent_version\":");
    write_json_str(&mut out, warren_proto::VERSION);
    out.push_str(",\"platform_openwrt\":");
    write_json_bool(&mut out, snap.platform_openwrt);
    out.push_str(",\"server\":");
    write_json_opt_str(&mut out, snap.saved.map(|s| s.server.as_str()));
    out.push_str(",\"device_name\":");
    write_json_opt_str(&mut out, snap.saved.map(|s| s.tunnel.name.as_str()));
    out.push_str(",\"interface\":");
    write_json_str(&mut out, interface);
    out.push_str(",\"address\":");
    write_json_opt_str(&mut out, snap.saved.map(|s| s.tunnel.address.as_str()));
    out.push_str(",\"mtu\":");
    write_json_opt_u64(&mut out, snap.saved.map(|s| u64::from(s.mtu)));
    out.push_str(",\"listen_port\":");
    write_json_opt_u64(&mut out, listen_port);
    out.push_str(",\"live_fwmark\":");
    write_json_opt_u64(&mut out, live_fwmark);
    out.push_str(",\"handshake_age_secs\":");
    write_json_opt_u64(&mut out, handshake_age_secs);
    let _ = write!(out, ",\"rx_bytes\":{rx_bytes},\"tx_bytes\":{tx_bytes},\"last_contact\":");
    write_json_opt_u64(&mut out, last_contact);
    out.push_str(",\"last_error\":");
    write_json_str(&mut out, last_error);
    out.push_str(",\"peers\":");
    write_json_peers(&mut out, snap);
    out.push_str(",\"policy\":");
    write_json_policy(&mut out, snap);
    write_json_routes(&mut out, live_kv);
    write_json_dns(&mut out, live_kv, snap.dns_policy);
    out.push('}');
    out
}

fn tunnel_status(saved: &Saved) {
    let t = &saved.tunnel;
    println!("Device:     {} (#{})", t.name, t.device_id);
    println!("Address:    {}", t.address);
    println!("Interface:  {}", saved.interface);
    for p in &t.peers {
        let resolved = tunnel::resolve(&p.endpoint).map(|a| format!(" ({a})")).unwrap_or_default();
        println!("Server:     {}{resolved}", p.endpoint);
    }
    match wg::get_device(&saved.interface) {
        Ok(dev) => {
            let hs =
                tunnel::handshake_age(saved, &dev).map_or_else(|| "never".to_string(), |a| format!("{} ago", ago(a)));
            let peers = tunnel::hub_peers(saved, &dev);
            let (rx, tx) = peers.iter().fold((0, 0), |(r, t), p| (r + p.rx_bytes, t + p.tx_bytes));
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
    let peer_paths: BTreeMap<Ipv4Addr, &str> = crate::relay::status_paths(kv)
        .filter_map(|entry| {
            let (ip, path) = entry.split_once(' ')?;
            Some((ip.parse().ok()?, path))
        })
        .collect();
    let mut lines = Vec::new();
    for raw in kv.get_all("ext_route") {
        let Some((state, gw_ip, cidr, label)) = parse_ext_route(raw) else { continue };
        let line = match state {
            ExternalRouteState::Active => {
                let path = peer_paths.get(&gw_ip).copied();
                let detail = match (label.is_empty(), path) {
                    (false, Some(p)) => format!(" ({label}, {p})"),
                    (false, None) => format!(" ({label})"),
                    (true, Some(p)) => format!(" ({p})"),
                    (true, None) => String::new(),
                };
                format!("Route:      {cidr} via {gw_ip}{detail}")
            }
            ExternalRouteState::OptedOut => {
                let lbl = if label.is_empty() { String::new() } else { format!(" ({label})") };
                format!("Route:      {cidr} via {gw_ip}{lbl} [opted out locally]")
            }
            ExternalRouteState::LocalConflict => {
                let lbl = if label.is_empty() { String::new() } else { format!(" ({label})") };
                format!("Route:      {cidr} via {gw_ip}{lbl} [skipped: local conflict]")
            }
        };
        lines.push(line);
    }
    lines
}

fn format_routing_lines(kv: Option<&Kv>, policy: RoutingPolicy, gateway_supported: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if gateway_supported {
        let active_gw: Vec<String> = kv
            .into_iter()
            .flat_map(|k| k.get_all("gateway_route"))
            .filter_map(parse_gateway_route)
            .map(|(cidr, label)| format_gateway_route(cidr, label))
            .collect();
        if !policy.gateway {
            lines.push("Gateway:    disabled".into());
        } else if active_gw.is_empty() {
            lines.push("Gateway:    enabled (no active subnets)".into());
        } else {
            lines.push(format!("Gateway:    enabled — serving {}", active_gw.join(", ")));
        }
    }
    lines.push(format!("External routes: {}", if policy.accept_routes { "accepting" } else { "opted out locally" }));
    if let Some(kv) = kv {
        lines.extend(format_external_route_lines(kv));
    }
    lines
}

fn load_live_status(path: &std::path::Path) -> std::result::Result<Option<Kv>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("status unavailable ({e})")),
    };
    let Ok(kv) = Kv::parse(&text) else {
        return Err("status unavailable".into());
    };
    if (cfg!(target_os = "macos") || kv.get("boot_id").is_some()) && !status_is_current(&kv) {
        return Ok(None);
    }
    Ok(Some(kv))
}

/// Prints active gateway and external routes from the runtime status file for `warren routes`.
pub fn print_live_routes(path: &std::path::Path, policy: RoutingPolicy) {
    match load_live_status(path) {
        Ok(Some(kv)) => {
            if cfg!(target_os = "linux") && policy.gateway {
                let serving: Vec<String> = kv
                    .get_all("gateway_route")
                    .filter_map(parse_gateway_route)
                    .map(|(cidr, label)| format_gateway_route(cidr, label))
                    .collect();
                if !serving.is_empty() {
                    println!("Serving:    {}", serving.join(", "));
                }
            }
            for line in format_external_route_lines(&kv) {
                println!("{line}");
            }
        }
        Ok(None) => println!("Control:    agent is not running"),
        Err(msg) => println!("Control:    {msg}"),
    }
}

fn parse_dns_rule(line: &str) -> Option<(DnsRuleState, &str, &str, &str)> {
    let (state_str, rest) = line.split_once(' ')?;
    let (domain, rest) = rest.split_once(' ')?;
    let (ns, label) = rest.split_once(' ').map_or((rest, ""), |(n, l)| (n, l.trim()));
    Some((DnsRuleState::parse(state_str)?, domain, ns, label))
}

fn format_dns_rule_line(raw: &str) -> Option<String> {
    let (state, domain, ns, label) = parse_dns_rule(raw)?;
    let lbl = if label.is_empty() { String::new() } else { format!(" ({label})") };
    let suffix = match state {
        DnsRuleState::Active => "",
        DnsRuleState::OptedOut => " [opted out locally]",
        DnsRuleState::Conflict => " [skipped: OS resolver conflict]",
        DnsRuleState::RouteOptedOut => " [skipped: subnet route opted out]",
        DnsRuleState::RouteConflict => " [skipped: subnet route conflict]",
    };
    Some(format!("DNS rule:   {domain} -> {ns}{lbl}{suffix}"))
}

fn format_dns_lines(kv: Option<&Kv>, policy: DnsPolicy, include_hosts: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(kv) = kv else {
        lines.push(format!("DNS:        {}", if policy.accept_dns { "accepting" } else { "opted out locally" }));
        return lines;
    };
    let backend = kv.get("dns_backend").unwrap_or("disabled");
    let listen = kv.get("dns_listen");
    if !policy.accept_dns || backend == "opted_out" {
        lines.push("DNS:        opted out locally".into());
    } else if let Some(listen) = listen {
        lines.push(format!("DNS:        active via {backend} ({listen})"));
    } else {
        lines.push(format!("DNS:        {backend}"));
    }
    if let Some(domain) = kv.get("dns_domain") {
        let hosts: Vec<(&str, &str)> = kv.get_all("dns_host").filter_map(|h| h.split_once(' ')).collect();
        let noun = if hosts.len() == 1 { "host" } else { "hosts" };
        lines.push(format!("DNS domain: {domain} ({} {noun})", hosts.len()));
        if include_hosts {
            for (name, ip) in hosts {
                lines.push(format!("DNS host:   {name}.{domain} -> {ip}"));
            }
        }
    }
    for raw in kv.get_all("dns_rule") {
        if let Some(line) = format_dns_rule_line(raw) {
            lines.push(line);
        }
    }
    lines
}

/// Prints live split-DNS resolver state, internal hosts, and zones for `warren dns`.
pub fn print_live_dns(path: &std::path::Path, policy: DnsPolicy) {
    match load_live_status(path) {
        Ok(Some(kv)) => {
            for line in format_dns_lines(Some(&kv), policy, true) {
                println!("{line}");
            }
        }
        Ok(None) => println!("Control:    agent is not running"),
        Err(msg) => println!("Control:    {msg}"),
    }
}

fn control_status(path: &std::path::Path, policy: RoutingPolicy, dns_policy: DnsPolicy) {
    let kv = match load_live_status(path) {
        Ok(Some(kv)) => kv,
        Ok(None) => {
            for line in format_routing_lines(None, policy, cfg!(target_os = "linux")) {
                println!("{line}");
            }
            for line in format_dns_lines(None, dns_policy, false) {
                println!("{line}");
            }
            println!("Control:    agent is not running");
            return;
        }
        Err(msg) => {
            for line in format_routing_lines(None, policy, cfg!(target_os = "linux")) {
                println!("{line}");
            }
            for line in format_dns_lines(None, dns_policy, false) {
                println!("{line}");
            }
            println!("Control:    {msg}");
            return;
        }
    };
    for path in crate::relay::status_paths(&kv) {
        if let Some((ip, path)) = path.split_once(' ') {
            println!("E2EE peer:  {ip} via {path}");
        }
    }
    for line in format_routing_lines(Some(&kv), policy, cfg!(target_os = "linux")) {
        println!("{line}");
    }
    for line in format_dns_lines(Some(&kv), dns_policy, false) {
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
        registration.as_ref().and_then(|registration| registration.load_config().ok())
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
    crate::gateway::cleanup_residual();
    crate::dns::os::cleanup_residual(Some(&iface));
    if let Some(registration) = registration {
        registration.revoke()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn status_from_another_boot_is_stale() {
        let mut kv = Kv::new();
        kv.push("state", "connected");
        assert!(!status_is_current(&kv));
        let mut stale = kv.clone();
        stale.push("boot_id", "00000000-0000-0000-0000-000000000000");
        assert!(!status_is_current(&stale));
        kv.push("boot_id", crate::state::boot_id().unwrap());
        assert!(status_is_current(&kv));
    }

    use super::*;

    #[test]
    fn status_fails_on_unreadable_or_malformed_config() {
        let suffix = warren_proto::codec::hex_encode(&crate::state::random_bytes::<4>().unwrap());
        let dir = std::env::temp_dir().join(format!("warren-status-cfg-{suffix}"));
        std::fs::create_dir(&dir).unwrap();
        let args =
            Args::parse(["status", "--config-dir", dir.to_str().unwrap()].into_iter().map(str::to_owned)).unwrap();

        std::fs::write(args.paths.config(), "not valid config\n").unwrap();
        assert!(matches!(status(&args, false), Err(Error::Format { what: "agent.conf", .. })));

        std::fs::remove_file(args.paths.config()).unwrap();
        std::fs::create_dir(args.paths.config()).unwrap();
        assert!(matches!(status(&args, false), Err(Error::Io { .. })));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn status_json_unregistered_exits_ok_without_network() {
        let suffix = warren_proto::codec::hex_encode(&crate::state::random_bytes::<4>().unwrap());
        let dir = std::env::temp_dir().join(format!("warren-status-json-unreg-{suffix}"));
        std::fs::create_dir(&dir).unwrap();
        let args = Args::parse(
            ["status", "--json", "--config-dir", dir.to_str().unwrap(), "--run-dir", dir.to_str().unwrap()]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        status(&args, true).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn json_string_escaping_handles_quotes_backslashes_and_controls() {
        let mut out = String::new();
        write_json_str(&mut out, "a\"b\\c\nd\re\tf\x08g\x0ch\x00\x1f");
        assert_eq!(out, "\"a\\\"b\\\\c\\nd\\re\\tf\\bg\\fh\\u0000\\u001f\"");
    }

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

    #[test]
    fn render_json_unregistered_and_stopped_schemas() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_140_100);
        let openwrt_routing =
            RoutingPolicy { gateway: false, accept_routes: false, manage_firewall: false, fwmark: 0x0020_0000 };
        let openwrt_dns =
            DnsPolicy { accept_dns: false, manage_os: false, listen: Some("127.0.0.1:5355".parse().unwrap()) };

        let unreg = render_json(&StatusSnapshot {
            saved: None,
            default_interface: "warren0",
            live_kv: None,
            live_dev: None,
            routing: openwrt_routing,
            dns_policy: openwrt_dns,
            update_channel: UpdateChannel::Release,
            remote_updates: false,
            platform_openwrt: true,
            now,
        });
        assert!(unreg.contains("\"registered\":false,\"running\":false,\"state\":\"not_registered\""));
        assert!(
            unreg.contains("\"platform_openwrt\":true,\"server\":null,\"device_name\":null,\"interface\":\"warren0\"")
        );
        assert!(unreg.contains("\"address\":null,\"mtu\":null,\"listen_port\":null,\"live_fwmark\":null"));
        assert!(unreg.contains(
            "\"handshake_age_secs\":null,\"rx_bytes\":0,\"tx_bytes\":0,\"last_contact\":null,\"last_error\":\"\""
        ));
        assert!(unreg.contains("\"peers\":[]"));
        assert!(unreg.contains("\"policy\":{\"gateway\":false,\"accept_routes\":false,\"manage_firewall\":false,\"fwmark\":2097152,\"accept_dns\":false,\"dns_manage_os\":false,\"dns_listen\":\"127.0.0.1:5355\",\"update_channel\":\"release\",\"remote_updates\":false}"));
        assert!(unreg.contains("\"gateway_routes\":[],\"external_routes\":[]"));
        assert!(
            unreg.contains(
                "\"dns\":{\"backend\":\"opted_out\",\"listen\":null,\"domain\":null,\"hosts\":[],\"rules\":[]}"
            )
        );

        let saved = sample_saved([1u8; 32]);
        let stopped = render_json(&StatusSnapshot {
            saved: Some(&saved),
            default_interface: "warren0",
            live_kv: None,
            live_dev: None,
            routing: openwrt_routing,
            dns_policy: openwrt_dns,
            update_channel: UpdateChannel::Main,
            remote_updates: true,
            platform_openwrt: true,
            now,
        });
        assert!(stopped.contains("\"registered\":true,\"running\":false,\"state\":\"stopped\""));
        assert!(stopped.contains("\"server\":\"https://warren.example.com\",\"device_name\":\"router \\\"main\\\"\""));
        assert!(stopped.contains("\"mtu\":1420,\"listen_port\":null,\"live_fwmark\":null"));
        assert!(stopped.contains("\"update_channel\":\"main\",\"remote_updates\":true"));
    }

    #[test]
    fn render_json_connected_schema_with_peers_routes_and_dns() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_140_100);
        let hub_key = [1u8; 32];
        let peer_key = [2u8; 32];
        let saved = sample_saved(hub_key);
        let openwrt_routing =
            RoutingPolicy { gateway: false, accept_routes: false, manage_firewall: false, fwmark: 0x0020_0000 };
        let openwrt_dns =
            DnsPolicy { accept_dns: false, manage_os: false, listen: Some("127.0.0.1:5355".parse().unwrap()) };

        let mut kv = Kv::new();
        kv.push("state", "connected");
        kv.push("last_contact", "1735140000");
        kv.push("last_error", "");
        kv.push("e2ee_until_ms", (u64::MAX / 2).to_string());
        kv.push("e2ee_path", "10.77.0.2 direct");
        kv.push("gateway_route", "192.168.2.0/24 Home LAN");
        kv.push("ext_route", "opted_out 10.77.0.10 192.168.10.0/24 Office");
        kv.push("dns_backend", "stub-only");
        kv.push("dns_listen", "127.0.0.1:5355");
        kv.push("dns_domain", "warren.internal");
        kv.push("dns_host", "nas 10.77.0.2");
        kv.push("dns_rule", "active corp.local 10.50.0.1 Corp");

        let dev = wg::DeviceInfo {
            public_key: Some([9u8; 32]),
            listen_port: 51820,
            fwmark: 0x0020_0000,
            peers: vec![
                wg::PeerInfo {
                    public_key: hub_key,
                    endpoint: Some("198.51.100.10:51820".parse().unwrap()),
                    last_handshake: Some(now - Duration::from_secs(12)),
                    rx_bytes: 122_456,
                    tx_bytes: 652_321,
                    keepalive: 25,
                    allowed_ips: vec!["10.77.0.1/32".parse().unwrap()],
                },
                wg::PeerInfo {
                    public_key: peer_key,
                    endpoint: Some("192.168.2.50:41234".parse().unwrap()),
                    last_handshake: Some(now - Duration::from_secs(8)),
                    rx_bytes: 1_000,
                    tx_bytes: 2_000,
                    keepalive: 0,
                    allowed_ips: vec!["10.77.0.2/32".parse().unwrap()],
                },
            ],
        };
        let connected = render_json(&StatusSnapshot {
            saved: Some(&saved),
            default_interface: "warren0",
            live_kv: Some(&kv),
            live_dev: Some(&dev),
            routing: openwrt_routing,
            dns_policy: openwrt_dns,
            update_channel: UpdateChannel::Release,
            remote_updates: false,
            platform_openwrt: true,
            now,
        });
        assert!(connected.contains("\"registered\":true,\"running\":true,\"state\":\"connected\""));
        assert!(connected.contains("\"listen_port\":51820,\"live_fwmark\":2097152,\"handshake_age_secs\":12"));
        assert!(
            connected
                .contains("\"rx_bytes\":123456,\"tx_bytes\":654321,\"last_contact\":1735140000,\"last_error\":\"\"")
        );
        assert!(connected.contains(&format!(
            "{{\"public_key\":\"{}\",\"overlay_ip\":\"10.77.0.2\",\"endpoint\":\"192.168.2.50:41234\",\"path\":\"direct\",\"handshake_age_secs\":8,\"rx_bytes\":1000,\"tx_bytes\":2000,\"allowed_ips\":[\"10.77.0.2/32\"],\"is_hub\":false}}",
            codec::encode_key(&peer_key)
        )));
        assert!(connected.contains("\"gateway_routes\":[{\"cidr\":\"192.168.2.0/24\",\"label\":\"Home LAN\"}]"));
        assert!(connected.contains("\"external_routes\":[{\"state\":\"opted_out\",\"gateway\":\"10.77.0.10\",\"cidr\":\"192.168.10.0/24\",\"label\":\"Office\"}]"));
        assert!(connected.contains("\"dns\":{\"backend\":\"stub-only\",\"listen\":\"127.0.0.1:5355\",\"domain\":\"warren.internal\",\"hosts\":[{\"name\":\"nas\",\"address\":\"10.77.0.2\"}],\"rules\":[{\"state\":\"active\",\"domain\":\"corp.local\",\"nameservers\":[\"10.50.0.1:53\"],\"label\":\"Corp\"}]}"));
        assert!(!connected.contains("private_key"));
    }

    #[test]
    fn kv_pid_check_distinguishes_live_and_dead_pids() {
        let mut live = Kv::new();
        live.push("pid", std::process::id().to_string());
        assert!(kv_pid_is_alive(&live));

        let mut init = Kv::new();
        init.push("pid", "1");
        assert!(!kv_pid_is_alive(&init));

        let mut bogus = Kv::new();
        bogus.push("pid", "99999999");
        assert!(!kv_pid_is_alive(&bogus));

        assert!(!kv_pid_is_alive(&Kv::new()));
    }

    #[test]
    fn renders_gateway_and_external_routes_for_all_states() {
        let mut kv = Kv::new();
        let future = crate::relay::Lease::from_poll_start();
        // Record live paths using a large boot-time deadline via Kv.
        kv.push("e2ee_until_ms", (u64::MAX / 2).to_string());
        kv.push("e2ee_path", "10.77.0.10 direct");
        kv.push("e2ee_path", "10.77.0.11 relay");
        kv.push("gateway_route", "192.168.50.0/24 Home LAN");
        kv.push("gateway_route", "10.99.0.0/16");
        kv.push("ext_route", "active 10.77.0.10 192.168.10.0/24 Office LAN");
        kv.push("ext_route", "active 10.77.0.11 172.16.0.0/20");
        kv.push("ext_route", "opted_out 10.77.0.10 192.168.20.0/24 Lab");
        kv.push("ext_route", "conflict 10.77.0.11 192.168.1.0/24 Local LAN");
        let _ = future;

        let linux_lines = format_routing_lines(
            Some(&kv),
            RoutingPolicy { gateway: true, accept_routes: true, manage_firewall: true, fwmark: 0 },
            true,
        );
        assert_eq!(
            linux_lines,
            vec![
                "Gateway:    enabled — serving 192.168.50.0/24 (Home LAN), 10.99.0.0/16",
                "External routes: accepting",
                "Route:      192.168.10.0/24 via 10.77.0.10 (Office LAN, direct)",
                "Route:      172.16.0.0/20 via 10.77.0.11 (relay)",
                "Route:      192.168.20.0/24 via 10.77.0.10 (Lab) [opted out locally]",
                "Route:      192.168.1.0/24 via 10.77.0.11 (Local LAN) [skipped: local conflict]",
            ]
        );

        let no_subnets = format_routing_lines(
            None,
            RoutingPolicy { gateway: true, accept_routes: false, manage_firewall: false, fwmark: 0 },
            true,
        );
        assert_eq!(no_subnets, vec!["Gateway:    enabled (no active subnets)", "External routes: opted out locally"]);

        let macos_lines = format_routing_lines(
            None,
            RoutingPolicy { gateway: false, accept_routes: true, manage_firewall: false, fwmark: 0 },
            false,
        );
        assert_eq!(macos_lines, vec!["External routes: accepting"]);
    }

    #[test]
    fn renders_dns_status_for_active_and_opted_out_states() {
        let mut kv = Kv::new();
        kv.push("dns_backend", "systemd-resolved");
        kv.push("dns_listen", "127.0.0.100:53");
        kv.push("dns_domain", "warren.internal");
        kv.push("dns_host", "gw 10.77.0.2");
        kv.push("dns_host", "nas 10.77.0.3");
        kv.push("dns_rule", "active corp1.local 10.50.0.2 Office");
        kv.push("dns_rule", "conflict custom.local 10.60.0.2");
        kv.push("dns_rule", "route_opted_out lab.local 10.70.0.2 Lab");

        let summary = format_dns_lines(Some(&kv), DnsPolicy { accept_dns: true, manage_os: true, listen: None }, false);
        assert_eq!(
            summary,
            vec![
                "DNS:        active via systemd-resolved (127.0.0.100:53)",
                "DNS domain: warren.internal (2 hosts)",
                "DNS rule:   corp1.local -> 10.50.0.2 (Office)",
                "DNS rule:   custom.local -> 10.60.0.2 [skipped: OS resolver conflict]",
                "DNS rule:   lab.local -> 10.70.0.2 (Lab) [skipped: subnet route opted out]",
            ]
        );

        let detailed = format_dns_lines(Some(&kv), DnsPolicy { accept_dns: true, manage_os: true, listen: None }, true);
        assert!(detailed.contains(&"DNS host:   gw.warren.internal -> 10.77.0.2".to_string()));
        assert!(detailed.contains(&"DNS host:   nas.warren.internal -> 10.77.0.3".to_string()));

        let opted_out = format_dns_lines(None, DnsPolicy { accept_dns: false, manage_os: false, listen: None }, false);
        assert_eq!(opted_out, vec!["DNS:        opted out locally"]);
    }

    #[test]
    fn human_units() {
        assert_eq!(ago(Duration::from_secs(5)), "5s");
        assert_eq!(ago(Duration::from_secs(125)), "2m");
        assert_eq!(ago(Duration::from_hours(25)), "1d");
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(3 * 1024 * 1024), "3.0 MiB");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires the privileged runtime lock directory"]
    fn forget_removes_credentials_from_a_custom_config_directory() {
        let _guard = crate::daemon::kernel_tests::NETWORK.lock().unwrap();
        let suffix = warren_proto::codec::hex_encode(&crate::state::random_bytes::<4>().unwrap());
        let dir = std::env::temp_dir().join(format!("warren-forget-{suffix}"));
        let args = Args::parse(
            ["down", "--forget", "--interface", &format!("wf{suffix}"), "--config-dir", dir.to_str().unwrap()]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(args.paths.config(), "test config").unwrap();
        std::fs::write(args.paths.key(), "test key").unwrap();
        std::fs::write(args.paths.update_policy(), "on\n").unwrap();

        let mesh = crate::lan::interface(&args.interface);
        wg::create_wireguard_link(&mesh).unwrap();
        assert!(down(&args).is_err());
        assert!(wg::link_index(&mesh).is_some());
        assert!(args.paths.config().exists() && args.paths.key().exists() && args.paths.update_policy().exists());
        wg::delete_link(&mesh).unwrap();

        let result = down(&args);
        let forgotten =
            !args.paths.config().exists() && !args.paths.key().exists() && !args.paths.update_policy().exists();
        std::fs::remove_dir_all(dir).unwrap();
        result.unwrap();
        assert!(forgotten);
    }
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root-owned update fixtures"]
    fn forget_uses_the_policy_lock_and_unlinks_entries_through_a_directory_alias() {
        use std::os::unix::fs::{PermissionsExt, symlink};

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
        std::fs::write(paths.update_policy(), "on\n").unwrap();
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
        assert_eq!(std::fs::read_to_string(paths.update_policy()).unwrap(), "on\n");

        // A revocation failure must also leave the credentials alone.
        std::fs::remove_file(paths.update_policy()).unwrap();
        std::fs::create_dir(paths.update_policy()).unwrap();
        assert!(down(&args).is_err());
        assert!(paths.config().exists() && paths.key().exists());
        std::fs::remove_dir(paths.update_policy()).unwrap();
        std::fs::write(paths.update_policy(), "on\n").unwrap();

        down(&args).unwrap();
        assert!(!paths.update_policy().exists() && !paths.config().exists());
        assert!(std::fs::symlink_metadata(paths.key()).is_err());
        assert_eq!(std::fs::read_to_string(&target_key).unwrap(), "test key");
    }
}
