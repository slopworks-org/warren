//! macOS: WireGuard through wireguard-go, which the kernel lacks.
//!
//! macOS names tunnel interfaces `utunN` and picks N itself, so `name` is a
//! logical name, mapped to the real one the way `wg-quick` does it:
//! `/var/run/wireguard/<name>.name` holds `utunN`, and wireguard-go serves
//! its configuration socket at `/var/run/wireguard/utunN.sock`. Addresses and
//! routes go through `ifconfig` and `route`.

use crate::{AllowedIp, DeviceInfo, DeviceSet, NetworkState, if_index, uapi};
use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const RUN_DIR: &str = "/var/run/wireguard";
const EXIT_STATE_FILE: &str = "/var/run/wireguard/warren-exit.state";
/// launchd starts services with a minimal PATH, so Homebrew's prefixes are
/// searched too.
const EXTRA_PATH: [&str; 2] = ["/opt/homebrew/bin", "/usr/local/bin"];

fn name_file(name: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{name}.name"))
}

fn socket(real: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{real}.sock"))
}

/// The `utunN` behind `name`, if wireguard-go still serves it. utun numbers
/// are reused by other VPNs, so a stale name file alone proves nothing.
fn real_name(name: &str) -> Option<String> {
    let real = std::fs::read_to_string(name_file(name)).ok()?.trim().to_string();
    let valid = real.strip_prefix("utun").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    (valid && socket(&real).exists() && if_index(&real).is_some()).then_some(real)
}

fn real(name: &str) -> io::Result<String> {
    real_name(name).ok_or_else(|| io::Error::from_raw_os_error(libc::ENODEV))
}

fn real_at(index: u32) -> io::Result<String> {
    let real = crate::if_name(index)?;
    if !real.starts_with("utun") || !socket(&real).exists() {
        return Err(io::Error::from_raw_os_error(libc::ENODEV));
    }
    Ok(real)
}

fn run(prog: &str, args: &[&str]) -> io::Result<()> {
    let out = Command::new(prog).args(args).stdin(Stdio::null()).output()?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(io::Error::other(format!("{prog} {}: {}", args.join(" "), err.trim())))
}

fn wireguard_go() -> io::Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(EXTRA_PATH.iter().map(PathBuf::from))
        .map(|d| d.join("wireguard-go"))
        .find(|p| p.is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "wireguard-go not found; brew install wireguard-go"))
}

pub fn link_index(name: &str) -> Option<u32> {
    if_index(&real_name(name)?)
}

pub fn create_wireguard_link(name: &str) -> io::Result<()> {
    if real_name(name).is_some() {
        return Err(io::Error::from_raw_os_error(libc::EEXIST));
    }
    let bin = wireguard_go()?;
    std::fs::create_dir_all(RUN_DIR)?;
    let _ = std::fs::remove_file(name_file(name));
    // wireguard-go forks a daemon and exits once the interface and its
    // socket exist. Without LOG_LEVEL the daemon writes to /dev/null, so
    // waiting for the output does not wait for the daemon.
    let out = Command::new(bin)
        .arg("utun")
        .env("WG_TUN_NAME_FILE", name_file(name))
        .env_remove("LOG_LEVEL")
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::other(format!("wireguard-go: {}", err.trim())));
    }
    real(name).map(drop)
}

pub fn delete_link(name: &str) -> io::Result<()> {
    let index = link_index(name).ok_or_else(|| io::Error::from_raw_os_error(libc::ENODEV))?;
    delete_link_at(name, index)
}

pub fn delete_link_at(name: &str, index: u32) -> io::Result<()> {
    let real = real_at(index)?;
    // wireguard-go watches its socket and shuts down when it disappears.
    std::fs::remove_file(socket(&real))?;
    if std::fs::read_to_string(name_file(name)).is_ok_and(|s| s.trim() == real) {
        let _ = std::fs::remove_file(name_file(name));
    }
    for _ in 0..50 {
        if if_index(&real) != Some(index) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, format!("{real} is still present")))
}

pub fn set_link_up(index: u32, mtu: u32) -> io::Result<()> {
    run("/sbin/ifconfig", &[&real_at(index)?, "mtu", &mtu.to_string(), "up"])
}

fn prefix_len(mask: IpAddr) -> u8 {
    let ones = match mask {
        IpAddr::V4(m) => u32::from(m).count_ones(),
        IpAddr::V6(m) => u128::from(m).count_ones(),
    };
    u8::try_from(ones).unwrap_or_default()
}

/// Reads an address from a `sockaddr` that getifaddrs filled in.
///
/// # Safety
/// `sa` is null or points to a valid `sockaddr` of its `sa_family`.
unsafe fn sockaddr_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees `sa` points to a sockaddr of this family.
    unsafe {
        match i32::from((*sa).sa_family) {
            libc::AF_INET => {
                let v4 = &*sa.cast::<libc::sockaddr_in>();
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr))))
            }
            libc::AF_INET6 => {
                let v6 = &*sa.cast::<libc::sockaddr_in6>();
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.s6_addr)))
            }
            _ => None,
        }
    }
}

pub fn network_state(index: u32) -> io::Result<NetworkState> {
    read_network_state(&real_at(index)?, index)
}

fn read_network_state(real: &str, index: u32) -> io::Result<NetworkState> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes a list head to `head`, freed below.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut link = None;
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list getifaddrs returned, which
        // stays valid until freeifaddrs; its name is NUL-terminated and its
        // sockaddrs are null or valid for their family.
        unsafe {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            if CStr::from_ptr(ifa.ifa_name).to_bytes() != real.as_bytes() {
                continue;
            }
            if !ifa.ifa_addr.is_null()
                && i32::from((*ifa.ifa_addr).sa_family) == libc::AF_LINK
                && !ifa.ifa_data.is_null()
            {
                // AF_LINK entries carry a sockaddr_dl and the interface's if_data.
                if u32::from((*ifa.ifa_addr.cast::<libc::sockaddr_dl>()).sdl_index) == index {
                    link = Some((
                        ifa.ifa_flags & libc::IFF_UP.unsigned_abs() != 0,
                        (*ifa.ifa_data.cast::<libc::if_data>()).ifi_mtu,
                    ));
                }
                continue;
            }
            let (Some(addr), Some(mask)) = (sockaddr_ip(ifa.ifa_addr), sockaddr_ip(ifa.ifa_netmask)) else {
                continue;
            };
            if matches!(addr, IpAddr::V6(v) if v.is_unicast_link_local()) {
                continue;
            }
            out.push(AllowedIp { addr, cidr: prefix_len(mask) });
        }
    }
    // SAFETY: `head` came from a successful getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    let (up, mtu) = link.ok_or_else(|| io::Error::from_raw_os_error(libc::ENODEV))?;
    Ok(NetworkState { up, mtu, addresses: out })
}

fn family(a: AllowedIp) -> &'static str {
    if a.addr.is_ipv4() { "inet" } else { "inet6" }
}

fn route(op: &str, a: AllowedIp, index: u32) -> io::Result<()> {
    let net = a.network().to_string();
    run("/sbin/route", &["-q", "-n", op, &format!("-{}", family(a)), &net, "-interface", &real_at(index)?])
}

/// Adds `a` and, as Linux does on its own, a route to its network: a utun
/// is point-to-point, so macOS adds none.
pub fn add_address(index: u32, a: AllowedIp) -> io::Result<()> {
    let real = real_at(index)?;
    let ip = a.addr.to_string();
    let with_prefix = a.to_string();
    if a.addr.is_ipv4() {
        run("/sbin/ifconfig", &[&real, "inet", &with_prefix, &ip, "alias"])?;
    } else {
        run("/sbin/ifconfig", &[&real, "inet6", &with_prefix, "alias"])?;
    }
    if a.cidr < if a.addr.is_ipv4() { 32 } else { 128 } {
        let _ = route("delete", a, index);
        route("add", a, index)?;
    }
    Ok(())
}

pub fn del_address(index: u32, a: AllowedIp) -> io::Result<()> {
    let _ = route("delete", a, index);
    run("/sbin/ifconfig", &[&real_at(index)?, family(a), &a.addr.to_string(), "-alias"])
}

pub fn get_device(name: &str) -> io::Result<DeviceInfo> {
    uapi::get_device(&socket(&real(name)?), None)
}

pub fn get_device_at(_: &str, index: u32, public_key: fn(&crate::Key) -> crate::Key) -> io::Result<DeviceInfo> {
    uapi::get_device(&socket(&real_at(index)?), Some(public_key))
}

pub fn set_device(name: &str, set: &DeviceSet) -> io::Result<()> {
    uapi::set_device(&socket(&real(name)?), set)
}

pub fn set_device_at(_: &str, index: u32, set: &DeviceSet) -> io::Result<()> {
    uapi::set_device(&socket(&real_at(index)?), set)
}

pub fn routes(index: u32) -> io::Result<BTreeMap<AllowedIp, Option<Ipv4Addr>>> {
    let real = real_at(index)?;
    let connected = connected_networks(&read_network_state(&real, index)?.addresses);
    let mut out = BTreeMap::new();
    collect_interface_routes(&route_table("inet")?, true, &real, &connected, &mut out);
    collect_interface_routes(&route_table("inet6")?, false, &real, &connected, &mut out);
    Ok(out)
}

fn connected_networks(addresses: &[AllowedIp]) -> Vec<AllowedIp> {
    addresses
        .iter()
        .copied()
        .filter(|a| a.cidr < if a.addr.is_ipv4() { 32 } else { 128 })
        .map(AllowedIp::network)
        .collect()
}

fn is_exit_split_prefix(prefix: AllowedIp) -> bool {
    prefix.addr.is_ipv4() && prefix.cidr == 1
}

fn collect_interface_routes(
    table: &RouteTable,
    ipv4: bool,
    real: &str,
    connected: &[AllowedIp],
    out: &mut BTreeMap<AllowedIp, Option<Ipv4Addr>>,
) {
    for (prefix, iface) in table.static_routes(ipv4) {
        if iface == real && !connected.contains(&prefix) && !is_exit_split_prefix(prefix) {
            out.insert(prefix, None);
        }
    }
}

fn is_static_interface_route(flags: &str) -> bool {
    // Interface-scoped, gateway, cloning, link-layer, and multicast entries are not
    // unscoped static interface routes installed by Warren. Note lowercase `c`
    // (RTF_PRCLONING) is normal on Darwin utun subnet routes.
    flags.contains('U') && flags.contains('S') && !flags.bytes().any(|b| b"IGCLm".contains(&b))
}

fn parse_abbreviated_ipv4(s: &str) -> Option<(Ipv4Addr, usize)> {
    let mut octets = [0u8; 4];
    let mut count = 0;
    for part in s.split('.') {
        if count >= 4 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        octets[count] = part.parse().ok()?;
        count += 1;
    }
    (count > 0).then_some((Ipv4Addr::from(octets), count))
}

fn parse_netstat_destination(dest: &str, flags: &str, ipv4: bool) -> Option<AllowedIp> {
    if dest == "default" {
        return None;
    }
    let max = if ipv4 { 32 } else { 128 };
    let (addr, cidr) = if let Some((addr_part, prefix_str)) = dest.split_once('/') {
        let cidr = prefix_str.parse::<u8>().ok().filter(|c| (1..=max).contains(c))?;
        let raw = addr_part.split('%').next()?;
        let addr = if ipv4 { IpAddr::V4(parse_abbreviated_ipv4(raw)?.0) } else { IpAddr::V6(raw.parse().ok()?) };
        (addr, cidr)
    } else if flags.contains('H') {
        let raw = dest.split('%').next()?;
        let addr = if ipv4 { IpAddr::V4(raw.parse().ok()?) } else { IpAddr::V6(raw.parse().ok()?) };
        (addr, max)
    } else if ipv4 {
        let (ip, count) = parse_abbreviated_ipv4(dest.split('%').next()?)?;
        let cidr = u8::try_from(count * 8).ok().filter(|_| count < 4)?;
        (IpAddr::V4(ip), cidr)
    } else {
        return None;
    };
    Some(AllowedIp { addr, cidr }.network())
}

fn route_table(family: &str) -> io::Result<RouteTable> {
    let output = Command::new("/usr/sbin/netstat").args(["-nrW", "-f", family]).env("LC_ALL", "C").output()?;
    RouteTable::parse(
        output.status.success(),
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
    )
}

struct RouteTable {
    rows: String,
    destination: usize,
    gateway: Option<usize>,
    flags: usize,
    netif: usize,
}

impl RouteTable {
    fn parse(success: bool, stdout: &str, stderr: &str) -> io::Result<Self> {
        // netstat can report a denied routing-table read on stderr and still exit successfully.
        if !stderr.is_empty() {
            return Err(io::Error::other(stderr.trim_end().to_owned()));
        }
        if !success {
            return Err(io::Error::other("netstat failed"));
        }
        let mut rows = stdout.split_inclusive('\n');
        let (destination, gateway, flags, netif) = rows
            .find_map(|line| {
                let column = |name| line.split_whitespace().position(|field| field == name);
                Some((column("Destination")?, column("Gateway"), column("Flags")?, column("Netif")?))
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing netstat routing table header"))?;
        Ok(Self { rows: rows.collect(), destination, gateway, flags, netif })
    }

    fn static_routes(&self, ipv4: bool) -> impl Iterator<Item = (AllowedIp, &str)> {
        self.rows.lines().filter_map(move |line| {
            let field = |index| line.split_whitespace().nth(index);
            let flags = field(self.flags)?;
            if !is_static_interface_route(flags) {
                return None;
            }
            let prefix = parse_netstat_destination(field(self.destination)?, flags, ipv4)?;
            Some((prefix, field(self.netif)?))
        })
    }

    fn default_gateway(&self, ipv4: bool, exclude_iface: &str) -> Option<(String, String)> {
        let gw_col = self.gateway?;
        self.rows.lines().find_map(|line| {
            let field = |index| line.split_whitespace().nth(index);
            if field(self.destination)? != "default" {
                return None;
            }
            let flags = field(self.flags)?;
            if flags.bytes().any(|b| b"IRB".contains(&b)) {
                return None;
            }
            let iface = field(self.netif)?;
            if iface == exclude_iface {
                return None;
            }
            let gw = parse_gateway_addr(field(gw_col)?, ipv4)?;
            Some((gw, iface.to_string()))
        })
    }

    fn has_host_bypass(&self, hub: IpAddr, expected_gw: &str, exclude_iface: &str) -> bool {
        let Some(gw_col) = self.gateway else { return false };
        let ipv4 = hub.is_ipv4();
        let expected_dest = AllowedIp { addr: hub, cidr: if ipv4 { 32 } else { 128 } };
        self.rows.lines().any(|line| {
            let field = |index| line.split_whitespace().nth(index);
            let (Some(dest), Some(gw), Some(flags), Some(iface)) =
                (field(self.destination), field(gw_col), field(self.flags), field(self.netif))
            else {
                return false;
            };
            iface != exclude_iface
                && flags.contains('U')
                && flags.contains('H')
                && flags.contains('G')
                && flags.contains('S')
                && !flags.bytes().any(|b| b"IRB".contains(&b))
                && parse_netstat_destination(dest, flags, ipv4) == Some(expected_dest)
                && parse_gateway_addr(gw, ipv4).as_deref() == Some(expected_gw)
        })
    }

    fn has_v6_reject_route(&self, prefix: AllowedIp) -> bool {
        let expected = prefix.network();
        self.rows.lines().any(|line| {
            let field = |index| line.split_whitespace().nth(index);
            let (Some(dest), Some(flags)) = (field(self.destination), field(self.flags)) else {
                return false;
            };
            flags.contains('U')
                && flags.contains('R')
                && flags.contains('S')
                && !flags.contains('I')
                && parse_netstat_destination(dest, flags, false) == Some(expected)
        })
    }
}

fn owns_route(table: &RouteTable, prefix: AllowedIp, index: u32) -> bool {
    let prefix = prefix.network();
    table.static_routes(prefix.addr.is_ipv4()).any(|(route, iface)| route == prefix && if_index(iface) == Some(index))
}

fn route_result(op: &str, success: bool, stdout: &str, stderr: &str) -> io::Result<()> {
    // Darwin can print a mutation summary on stdout even with -q, or a socket error on stderr with exit 0.
    let stderr = stderr.trim();
    if success && stderr.is_empty() {
        return Ok(());
    }
    let diagnostic = if stderr.is_empty() { stdout.trim() } else { stderr };
    let reason = diagnostic
        .strip_prefix("route: writing to routing socket: ")
        .or_else(|| diagnostic.strip_prefix("route: write to routing socket: "))
        .unwrap_or(diagnostic);
    let kind = match reason {
        "File exists" => io::ErrorKind::AlreadyExists,
        "not in table" if op == "delete" => return Ok(()),
        _ => io::ErrorKind::Other,
    };
    Err(io::Error::new(kind, format!("route {op} failed: {diagnostic}")))
}

fn install_route(
    mut run: impl FnMut(&str) -> io::Result<()>,
    owns: impl FnOnce() -> io::Result<bool>,
) -> io::Result<()> {
    match run("add") {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => run("change")?,
        result => result?,
    }
    if owns()? { Ok(()) } else { Err(io::Error::other("route does not use the verified interface")) }
}

fn route_args(op: &str, prefix: AllowedIp, real: &str, source: IpAddr, present: bool) -> Vec<String> {
    let prefix = prefix.network();
    let (flag, max) = if prefix.addr.is_ipv4() { ("-inet", 32) } else { ("-inet6", 128) };
    let (kind, target) =
        if prefix.cidr == max { ("-host", prefix.addr.to_string()) } else { ("-net", prefix.to_string()) };
    let mut args =
        ["-q", "-n", op, flag, kind, &target, "-interface", real].into_iter().map(str::to_owned).collect::<Vec<_>>();
    if present {
        // Both tunnels own the same IPv4 address. Pin both the interface and the source.
        args.extend(["-ifp".into(), real.into(), "-ifa".into(), source.to_string()]);
    }
    args
}

pub fn set_route(index: u32, prefix: AllowedIp, source: IpAddr, present: bool) -> io::Result<()> {
    let max = if prefix.addr.is_ipv4() { 32 } else { 128 };
    if prefix.cidr == 0 || prefix.cidr > max {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid route prefix length"));
    }
    if present && prefix.addr.is_ipv4() != source.is_ipv4() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "route destination and source address family mismatch",
        ));
    }
    let prefix = prefix.network();
    let family = if prefix.addr.is_ipv4() { "inet" } else { "inet6" };
    let run = |op: &str| {
        let real = real_at(index)?;
        let args = route_args(op, prefix, &real, source, present);
        let output = Command::new("/sbin/route").args(&args).env("LC_ALL", "C").output()?;
        route_result(
            op,
            output.status.success(),
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        )
    };
    let owns = || Ok(owns_route(&route_table(family)?, prefix, index));
    if present {
        install_route(run, owns)
    } else if owns()? {
        // Darwin selects an unscoped route by destination and mask even with -interface.
        run("delete")
    } else {
        Ok(())
    }
}

pub fn set_forwarding(_: &str, _: bool) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "per-interface forwarding needs Linux"))
}

const EXIT_SPLIT_PREFIXES: [AllowedIp; 2] = [
    AllowedIp { addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), cidr: 1 },
    AllowedIp { addr: IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), cidr: 1 },
];

const EXIT_SPLIT_PREFIXES_V6: [AllowedIp; 2] = [
    AllowedIp { addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED), cidr: 1 },
    AllowedIp { addr: IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), cidr: 1 },
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct MacosExitState {
    iface: String,
    hub_ip: Option<IpAddr>,
    gateway: Option<String>,
    ipv6_blocked: bool,
}

impl MacosExitState {
    fn encode(&self) -> String {
        let mut out = format!("iface={}\n", self.iface);
        if let Some(ip) = self.hub_ip {
            let _ = writeln!(out, "hub_ip={ip}");
        }
        if let Some(gw) = &self.gateway {
            let _ = writeln!(out, "gateway={gw}");
        }
        if self.ipv6_blocked {
            let _ = writeln!(out, "ipv6_blocked=1");
        }
        out
    }

    fn parse(text: &str) -> Option<Self> {
        let mut state = Self::default();
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let val = v.trim();
            match k.trim() {
                "iface" => state.iface = val.to_string(),
                "hub_ip" => state.hub_ip = val.parse().ok(),
                "gateway" if !val.is_empty() => state.gateway = Some(val.to_string()),
                "ipv6_blocked" => state.ipv6_blocked = matches!(val, "1" | "true"),
                _ => {}
            }
        }
        (!state.iface.is_empty()).then_some(state)
    }

    fn load() -> Option<Self> {
        std::fs::read_to_string(EXIT_STATE_FILE).ok().and_then(|s| Self::parse(&s))
    }

    fn save(&self) -> io::Result<()> {
        std::fs::create_dir_all(RUN_DIR)?;
        std::fs::write(EXIT_STATE_FILE, self.encode())
    }
}

fn parse_gateway_addr(raw: &str, ipv4: bool) -> Option<String> {
    if ipv4 {
        return raw.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string());
    }
    let (addr_part, scope) = match raw.split_once('%') {
        Some((a, s)) if !s.is_empty() && !s.chars().any(char::is_whitespace) => (a, Some(s)),
        Some(_) => return None,
        None => (raw, None),
    };
    let ip: Ipv6Addr = addr_part.parse().ok()?;
    Some(match scope {
        Some(s) => format!("{ip}%{s}"),
        None => ip.to_string(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RouteLookup {
    destination: String,
    mask: Option<String>,
    gateway: Option<String>,
    interface: String,
    flags: String,
}

impl RouteLookup {
    fn parse(output: &str, ipv4: bool) -> Option<Self> {
        let mut destination = None;
        let mut mask = None;
        let mut gateway = None;
        let mut interface = None;
        let mut flags = String::new();
        for line in output.lines() {
            let Some((key, val)) = line.split_once(':') else { continue };
            let val = val.trim();
            match key.trim() {
                "destination" if !val.is_empty() => destination = Some(val.to_string()),
                "mask" if !val.is_empty() => mask = Some(val.to_string()),
                "gateway" => gateway = parse_gateway_addr(val, ipv4),
                "interface" if !val.is_empty() => interface = Some(val.to_string()),
                "flags" => flags = val.to_string(),
                _ => {}
            }
        }
        Some(Self { destination: destination?, mask, gateway, interface: interface?, flags })
    }

    fn is_reject_or_blackhole(&self) -> bool {
        self.flags.contains("REJECT") || self.flags.contains("BLACKHOLE")
    }

    fn is_more_specific_than_split(&self) -> bool {
        if self.destination == "default" {
            return false;
        }
        !matches!(self.mask.as_deref(), Some("default" | "128.0.0.0" | "8000::"))
    }

    fn is_direct_on_link(&self, exclude_iface: &str) -> bool {
        self.interface != exclude_iface
            && self.gateway.is_none()
            && self.is_more_specific_than_split()
            && !self.is_reject_or_blackhole()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HubUnderlay {
    Gateway(String),
    DirectOnLink,
}

fn is_ipv6_unsupported(err: &io::Error) -> bool {
    if matches!(err.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EOPNOTSUPP)) {
        return true;
    }
    let msg = err.to_string();
    msg.contains("Address family not supported")
        || msg.contains("Protocol not supported")
        || msg.contains("Network is unreachable")
        || msg.contains("Can't assign requested address")
}

fn lookup_route(ipv4: bool, target: &str) -> Option<RouteLookup> {
    let mut cmd = Command::new("/sbin/route");
    cmd.args(["-n", "get"]);
    if !ipv4 {
        cmd.arg("-inet6");
    }
    let out = cmd.arg(target).env("LC_ALL", "C").output().ok()?;
    if !out.status.success() {
        return None;
    }
    RouteLookup::parse(&String::from_utf8_lossy(&out.stdout), ipv4)
}

fn read_default_gateway(ipv4: bool, exclude_iface: &str) -> Option<String> {
    if let Some(lookup) = lookup_route(ipv4, "default")
        && lookup.interface != exclude_iface
        && !lookup.is_reject_or_blackhole()
        && let Some(gw) = lookup.gateway
    {
        return Some(gw);
    }
    let family = if ipv4 { "inet" } else { "inet6" };
    route_table(family).ok().and_then(|t| t.default_gateway(ipv4, exclude_iface)).map(|(gw, _)| gw)
}

fn resolve_hub_underlay(
    hub_ip: Option<IpAddr>,
    real: &str,
    lookup_hub: impl FnOnce(IpAddr) -> Option<RouteLookup>,
    lookup_default_gw: impl FnOnce(bool) -> Option<String>,
) -> io::Result<(IpAddr, HubUnderlay)> {
    let hub = hub_ip.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "macOS exit routing requires a resolved hub endpoint IP")
    })?;
    let hub_route = lookup_hub(hub);
    if hub_route.as_ref().is_some_and(|r| r.is_direct_on_link(real)) {
        return Ok((hub, HubUnderlay::DirectOnLink));
    }
    if let Some(gw) = lookup_default_gw(hub.is_ipv4()) {
        return Ok((hub, HubUnderlay::Gateway(gw)));
    }
    if let Some(route) = hub_route
        && route.interface != real
        && !route.is_reject_or_blackhole()
        && let Some(gw) = route.gateway
    {
        return Ok((hub, HubUnderlay::Gateway(gw)));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("cannot determine underlay gateway or direct route for hub {hub}"),
    ))
}

fn run_route_cmd(op: &str, args: &[&str]) -> io::Result<()> {
    let out = Command::new("/sbin/route").arg("-q").arg("-n").arg(op).args(args).env("LC_ALL", "C").output()?;
    route_result(op, out.status.success(), &String::from_utf8_lossy(&out.stdout), &String::from_utf8_lossy(&out.stderr))
}

fn set_host_bypass(hub: IpAddr, gw: &str) -> io::Result<()> {
    let fam = if hub.is_ipv4() { "-inet" } else { "-inet6" };
    let hub_s = hub.to_string();
    match run_route_cmd("add", &[fam, "-host", &hub_s, gw]) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => run_route_cmd("change", &[fam, "-host", &hub_s, gw]),
        other => other,
    }
}

fn delete_host_bypass(hub: IpAddr) -> io::Result<()> {
    let fam = if hub.is_ipv4() { "-inet" } else { "-inet6" };
    let hub_s = hub.to_string();
    match run_route_cmd("delete", &[fam, "-host", &hub_s]) {
        Err(e) if !hub.is_ipv4() && is_ipv6_unsupported(&e) => Ok(()),
        other => other,
    }
}

fn set_v6_reject_route(prefix: AllowedIp) -> io::Result<()> {
    let net = prefix.network().to_string();
    match run_route_cmd("add", &["-inet6", "-net", &net, "::1", "-reject"]) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            run_route_cmd("change", &["-inet6", "-net", &net, "::1", "-reject"])
        }
        other => other,
    }
}

fn delete_v6_reject_route(prefix: AllowedIp) -> io::Result<()> {
    let net = prefix.network().to_string();
    match run_route_cmd("delete", &["-inet6", "-net", &net]) {
        Err(e) if is_ipv6_unsupported(&e) => Ok(()),
        other => other,
    }
}

#[expect(clippy::too_many_arguments, reason = "injectable macOS exit routing apply helper for unit testing")]
fn apply_exit_routing_with(
    real: String,
    hub_ip: Option<IpAddr>,
    prev: Option<&MacosExitState>,
    lookup_hub: impl FnOnce(IpAddr) -> Option<RouteLookup>,
    lookup_default_gw: impl FnOnce(bool) -> Option<String>,
    mut set_bypass: impl FnMut(IpAddr, &str) -> io::Result<()>,
    mut del_bypass: impl FnMut(IpAddr) -> io::Result<()>,
    mut set_v4_split: impl FnMut(AllowedIp) -> io::Result<()>,
    mut set_v6_reject: impl FnMut(AllowedIp) -> io::Result<()>,
    mut save_state: impl FnMut(&MacosExitState) -> io::Result<()>,
) -> io::Result<()> {
    let (hub, underlay) = resolve_hub_underlay(hub_ip, &real, lookup_hub, lookup_default_gw)?;

    if let Some(old_hub) = prev.and_then(|s| s.hub_ip)
        && prev.is_some_and(|s| s.gateway.is_some())
        && (old_hub != hub || matches!(underlay, HubUnderlay::DirectOnLink))
    {
        let _ = del_bypass(old_hub);
    }

    let gateway = match underlay {
        HubUnderlay::Gateway(gw) => {
            set_bypass(hub, &gw)?;
            Some(gw)
        }
        HubUnderlay::DirectOnLink => None,
    };

    let mut state = MacosExitState { iface: real, hub_ip: Some(hub), gateway, ipv6_blocked: false };
    save_state(&state)?;

    for prefix in EXIT_SPLIT_PREFIXES {
        set_v4_split(prefix)?;
    }

    let mut v6_blocked = true;
    for prefix in EXIT_SPLIT_PREFIXES_V6 {
        match set_v6_reject(prefix) {
            Ok(()) => {}
            Err(e) if hub.is_ipv4() && is_ipv6_unsupported(&e) => {
                v6_blocked = false;
                break;
            }
            Err(e) => return Err(e),
        }
    }
    if v6_blocked {
        state.ipv6_blocked = true;
        save_state(&state)?;
    }
    Ok(())
}

pub fn apply_exit_routing_macos(name: &str, source: Ipv4Addr, hub_ip: Option<IpAddr>) -> io::Result<()> {
    let real = real(name)?;
    let index = if_index(&real).ok_or_else(|| io::Error::from_raw_os_error(libc::ENODEV))?;
    let prev = MacosExitState::load();
    apply_exit_routing_with(
        real.clone(),
        hub_ip,
        prev.as_ref(),
        |hub| lookup_route(hub.is_ipv4(), &hub.to_string()),
        |ipv4| read_default_gateway(ipv4, &real),
        set_host_bypass,
        delete_host_bypass,
        |prefix| set_route(index, prefix, IpAddr::V4(source), true),
        set_v6_reject_route,
        MacosExitState::save,
    )
}

#[expect(clippy::too_many_arguments, reason = "injectable macOS exit routing verification helper for unit testing")]
fn exit_routing_intact_with(
    real: &str,
    hub_ip: Option<IpAddr>,
    state: &MacosExitState,
    v4_table: &RouteTable,
    v6_table: Option<&RouteTable>,
    owns_v4: impl Fn(&RouteTable, AllowedIp) -> bool,
    current_default_gw: impl FnOnce(bool) -> Option<String>,
    lookup_hub: impl FnOnce(IpAddr) -> Option<RouteLookup>,
) -> bool {
    let Some(hub) = hub_ip else { return false };
    if state.iface != real || state.hub_ip != Some(hub) {
        return false;
    }
    if !EXIT_SPLIT_PREFIXES.iter().all(|&prefix| owns_v4(v4_table, prefix)) {
        return false;
    }
    if state.ipv6_blocked {
        let Some(v6) = v6_table else { return false };
        if !EXIT_SPLIT_PREFIXES_V6.iter().all(|&prefix| v6.has_v6_reject_route(prefix)) {
            return false;
        }
    }
    match state.gateway.as_deref() {
        Some(expected_gw) => {
            let bypass_table = if hub.is_ipv4() { Some(v4_table) } else { v6_table };
            if !bypass_table.is_some_and(|t| t.has_host_bypass(hub, expected_gw, &state.iface)) {
                return false;
            }
            if let Some(live_gw) = current_default_gw(hub.is_ipv4())
                && live_gw != expected_gw
            {
                return false;
            }
            true
        }
        None => lookup_hub(hub).is_some_and(|r| r.is_direct_on_link(&state.iface)),
    }
}

pub fn exit_routing_intact_macos(name: &str, hub_ip: Option<IpAddr>) -> bool {
    let Some(index) = link_index(name) else { return false };
    let Ok(real) = real_at(index) else { return false };
    let Some(state) = MacosExitState::load() else { return false };
    let Ok(v4_table) = route_table("inet") else { return false };
    let v6_table = route_table("inet6").ok();
    exit_routing_intact_with(
        &real,
        hub_ip,
        &state,
        &v4_table,
        v6_table.as_ref(),
        |table, prefix| owns_route(table, prefix, index),
        |ipv4| read_default_gateway(ipv4, &state.iface),
        |hub| lookup_route(hub.is_ipv4(), &hub.to_string()),
    )
}

fn record_err(slot: &mut Option<io::Error>, res: io::Result<()>) {
    if let Err(e) = res
        && slot.is_none()
    {
        *slot = Some(e);
    }
}

fn clear_exit_routing_with(
    state: &MacosExitState,
    mut del_v4_split: impl FnMut(AllowedIp, &str) -> io::Result<()>,
    mut del_v6_reject: impl FnMut(AllowedIp) -> io::Result<()>,
    mut del_bypass: impl FnMut(IpAddr) -> io::Result<()>,
    has_remaining_routes: impl FnOnce(&MacosExitState) -> bool,
    remove_state: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let mut first_err: Option<io::Error> = None;

    for prefix in EXIT_SPLIT_PREFIXES {
        record_err(&mut first_err, del_v4_split(prefix, &state.iface));
    }
    for prefix in EXIT_SPLIT_PREFIXES_V6 {
        record_err(&mut first_err, del_v6_reject(prefix));
    }
    if state.gateway.is_some()
        && let Some(hub) = state.hub_ip
    {
        record_err(&mut first_err, del_bypass(hub));
    }

    if first_err.is_none() || !has_remaining_routes(state) {
        record_err(&mut first_err, remove_state());
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn exit_routes_remaining(state: &MacosExitState) -> bool {
    let v4_table = route_table("inet").ok();
    let v6_table = route_table("inet6").ok();
    let v4_split = v4_table.as_ref().is_some_and(|t| {
        t.static_routes(true).any(|(prefix, iface)| iface == state.iface && EXIT_SPLIT_PREFIXES.contains(&prefix))
    });
    let v6_reject = v6_table.as_ref().is_some_and(|t| EXIT_SPLIT_PREFIXES_V6.iter().any(|&p| t.has_v6_reject_route(p)));
    let bypass = match (state.hub_ip, state.gateway.as_deref()) {
        (Some(hub), Some(gw)) => {
            let table = if hub.is_ipv4() { v4_table.as_ref() } else { v6_table.as_ref() };
            table.is_some_and(|t| t.has_host_bypass(hub, gw, &state.iface))
        }
        _ => false,
    };
    v4_split || v6_reject || bypass
}

pub fn clear_exit_routing_macos() -> io::Result<()> {
    let Some(state) = MacosExitState::load() else {
        return Ok(());
    };
    clear_exit_routing_with(
        &state,
        |prefix, iface| {
            let net = prefix.to_string();
            run_route_cmd("delete", &["-inet", "-net", &net, "-interface", iface])
        },
        delete_v6_reject_route,
        delete_host_bypass,
        exit_routes_remaining,
        || match std::fs::remove_file(EXIT_STATE_FILE) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADD_STDOUT: &str = "add host 10.77.0.2: gateway utun1\n";
    const CHANGE_STDOUT: &str = "change host 10.77.0.2: gateway utun1\n";
    const DELETE_STDOUT: &str = "delete host 10.77.0.2: gateway utun1\n";

    #[test]
    fn route_result_and_install_semantics() {
        for (op, stdout) in [("add", ADD_STDOUT), ("change", CHANGE_STDOUT), ("delete", DELETE_STDOUT)] {
            assert!(route_result(op, true, stdout, "").is_ok());
            assert!(route_result(op, false, stdout, "").is_err());
            assert!(route_result(op, true, stdout, "route: writing to routing socket: Permission denied\n").is_err());
        }
        let absent = "route: writing to routing socket: not in table\n";
        let denied = "route: writing to routing socket: Permission denied\n";
        for success in [true, false] {
            assert!(route_result("delete", success, DELETE_STDOUT, absent).is_ok());
            assert!(route_result("delete", success, "not in table", denied).is_err());
            assert_eq!(route_result("delete", success, "", "").is_ok(), success);
            for (stderr, changed, ok) in [
                ("route: writing to routing socket: File exists\n", true, true),
                (denied, false, false),
                ("", false, success),
            ] {
                for owned in [true, false] {
                    let mut ops = Vec::new();
                    let res = install_route(
                        |op| {
                            ops.push(op.to_owned());
                            if op == "add" {
                                route_result(op, success, ADD_STDOUT, stderr)
                            } else {
                                route_result(op, true, CHANGE_STDOUT, "")
                            }
                        },
                        || Ok(owned),
                    );
                    assert_eq!(res.is_ok(), ok && owned);
                    assert_eq!(ops, if changed { &["add", "change"][..] } else { &["add"] });
                }
            }
        }
    }

    #[test]
    fn prefixes_and_interface_lookup() {
        assert_eq!(prefix_len("255.255.0.0".parse().unwrap()), 16);
        assert_eq!(prefix_len("ffff:ffff::".parse().unwrap()), 32);
        assert_eq!(link_index("warren-test-none"), None);
        assert_eq!(real("warren-test-none").unwrap_err().raw_os_error(), Some(libc::ENODEV));
        let index = if_index("lo0").unwrap();
        let state = read_network_state("lo0", index).unwrap();
        assert!(state.up && state.mtu > 0);
        assert!(state.addresses.iter().any(|a| a.addr == IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(read_network_state("lo0", u32::MAX).is_err());
        assert!(real_at(index).is_err());
    }

    #[test]
    fn route_table_parsing_and_ownership() {
        let header = "Destination Gateway Flags Netif Expire";
        let denied = "netstat: sysctl: net.route.0.0.dump estimate: Operation not permitted\n";
        for stdout in ["Routing tables\n", header] {
            assert!(matches!(RouteTable::parse(true, stdout, denied), Err(e) if e.to_string() == denied.trim_end()));
        }
        for stdout in ["Routing tables\n", "Destination Gateway Flags Expire", "Destination Gateway Netif"] {
            assert!(matches!(RouteTable::parse(true, stdout, ""), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        }
        assert!(RouteTable::parse(false, header, "").is_err());
        assert_eq!(RouteTable::parse(true, header, "").unwrap().static_routes(true).count(), 0);

        let index = if_index("lo0").unwrap();
        let peer: AllowedIp = "192.0.2.3/32".parse().unwrap();
        // macOS 10.14 reports reference and use counts before the interface.
        let owned = RouteTable::parse(
            true,
            "Destination Gateway Flags Refs Use Netif Expire\n192.0.2.3 link#1 UHS 0 42 lo0",
            "",
        )
        .unwrap();
        assert!(owns_route(&owned, peer, index) && !owns_route(&owned, peer, u32::MAX));

        let replaced = RouteTable::parse(
            true,
            "Destination Gateway Flags Refs Use Netif Expire\n\
             192.0.2/24 link#1 USc 2 10 lo0\n192.0.2.4 link#1 UHS 0 21 lo0\n\
             192.0.2.3 link#1 UHIS 0 35 lo0\n192.0.2.3 link#2 UHS 0 0 utun1",
            "",
        )
        .unwrap();
        assert!(!owns_route(&replaced, peer, index));

        let table = RouteTable::parse(
            true,
            "Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\n\
             default 192.168.2.1 UGScg en0\n10 link#30 USc utun5\n10/8 link#31 USc utun6\n\
             10.77/16 link#18 USc utun0\n10.77.0.5 link#18 UHS utun0\n10.77.0.6/32 link#18 US utun0\n\
             172.16/12 link#18 USc utun0\n192.168.1 link#18 USc utun0\n192.168.2/24 link#18 US utun0\n\
             192.168.1.128/25 link#18 USc utun0\n192.168.10.0/24 192.168.2.1 UGS en0\n\
             192.168.20/24 link#15 UCS en0\n192.168.30/24 link#18 UScI utun0\n\
             224.0.0/4 link#15 UmCS en0\n192.168.99/24 link#1 USc lo0",
            "",
        )
        .unwrap();
        let parsed: Vec<_> = table.static_routes(true).map(|(p, i)| (p.to_string(), i)).collect();
        assert_eq!(
            parsed,
            [
                ("10.0.0.0/8".into(), "utun5"),
                ("10.0.0.0/8".into(), "utun6"),
                ("10.77.0.0/16".into(), "utun0"),
                ("10.77.0.5/32".into(), "utun0"),
                ("10.77.0.6/32".into(), "utun0"),
                ("172.16.0.0/12".into(), "utun0"),
                ("192.168.1.0/24".into(), "utun0"),
                ("192.168.2.0/24".into(), "utun0"),
                ("192.168.1.128/25".into(), "utun0"),
                ("192.168.99.0/24".into(), "lo0"),
            ]
        );
        let connected = connected_networks(&["10.77.0.2/16".parse().unwrap()]);
        let mut utun0 = BTreeMap::new();
        collect_interface_routes(&table, true, "utun0", &connected, &mut utun0);
        assert_eq!(
            utun0.keys().map(ToString::to_string).collect::<Vec<_>>(),
            ["10.77.0.5/32", "10.77.0.6/32", "172.16.0.0/12", "192.168.1.0/24", "192.168.1.128/25", "192.168.2.0/24"]
        );
        assert!(owns_route(&table, "192.168.99.0/24".parse().unwrap(), index));
        assert!(owns_route(&table, "192.168.99.42/24".parse().unwrap(), index));
        assert!(!owns_route(&table, "192.168.99.0/24".parse().unwrap(), u32::MAX));
        assert!(!owns_route(&table, "192.168.10.0/24".parse().unwrap(), index));

        let v6 = RouteTable::parse(
            true,
            "Destination Gateway Flags Netif Expire\ndefault fe80::1%en0 UGcg en0\n\
             fd00:1::/48 link#18 USc utun0\nfd00::5 link#18 UHS utun0\nfe80::%utun0/64 link#18 UScI utun0",
            "",
        )
        .unwrap();
        let v6_parsed: Vec<_> = v6.static_routes(false).map(|(p, i)| (p.to_string(), i)).collect();
        assert_eq!(v6_parsed, [("fd00:1::/48".into(), "utun0"), ("fd00::5/128".into(), "utun0")]);
    }

    #[test]
    fn route_args_distinguish_host_and_subnet_prefixes() {
        let src: IpAddr = "10.77.0.2".parse().unwrap();
        assert_eq!(
            route_args("add", "10.77.0.5/32".parse().unwrap(), "utun2", src, true),
            [
                "-q",
                "-n",
                "add",
                "-inet",
                "-host",
                "10.77.0.5",
                "-interface",
                "utun2",
                "-ifp",
                "utun2",
                "-ifa",
                "10.77.0.2"
            ]
        );
        assert_eq!(
            route_args("add", "192.168.10.99/24".parse().unwrap(), "utun2", src, true),
            [
                "-q",
                "-n",
                "add",
                "-inet",
                "-net",
                "192.168.10.0/24",
                "-interface",
                "utun2",
                "-ifp",
                "utun2",
                "-ifa",
                "10.77.0.2",
            ]
        );
        assert_eq!(
            route_args("delete", "192.168.10.0/24".parse().unwrap(), "utun2", src, false),
            ["-q", "-n", "delete", "-inet", "-net", "192.168.10.0/24", "-interface", "utun2"]
        );
    }

    #[test]
    fn parses_default_gateway_and_filters_exit_split_routes() {
        let route_out = "\
   route to: default\n\
destination: default\n\
       mask: default\n\
    gateway: 192.168.1.1\n\
  interface: en0\n\
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n";
        let v4_lookup = RouteLookup::parse(route_out, true).unwrap();
        assert_eq!(v4_lookup.gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(v4_lookup.interface, "en0");
        assert!(!v4_lookup.is_direct_on_link("utun0"));

        let v6_route_out = "\
   route to: ::\n\
destination: ::\n\
       mask: default\n\
    gateway: fe80::9c80:1ff:fe9f:f07d%en0\n\
  interface: en0\n\
      flags: <UP,GATEWAY,DONE,PRCLONING,GLOBAL>\n";
        let v6_lookup = RouteLookup::parse(v6_route_out, false).unwrap();
        assert_eq!(v6_lookup.gateway.as_deref(), Some("fe80::9c80:1ff:fe9f:f07d%en0"));
        assert_eq!(v6_lookup.interface, "en0");
        assert!(!v6_lookup.is_direct_on_link("utun0"));

        let direct_lan = RouteLookup::parse(
            "destination: 192.168.1.0\nmask: 255.255.255.0\ninterface: en0\nflags: <UP,DONE,CLONING>\n",
            true,
        )
        .unwrap();
        assert!(direct_lan.is_direct_on_link("utun0"));
        assert!(!direct_lan.is_direct_on_link("en0"));

        let split_route = RouteLookup::parse(
            "destination: 0.0.0.0\nmask: 128.0.0.0\ninterface: utun1\nflags: <UP,DONE,STATIC>\n",
            true,
        )
        .unwrap();
        assert!(!split_route.is_direct_on_link("utun0"));

        let table = RouteTable::parse(
            true,
            "Destination Gateway Flags Netif Expire\n\
             default 192.168.1.1 UGScg en0\n\
             default 10.0.0.1 UGScIg en1\n\
             0/1 link#18 USc utun0\n\
             128.0/1 link#18 USc utun0\n\
             10.77.0.5 link#18 UHS utun0\n\
             198.51.100.10 192.168.1.1 UGHS en0\n",
            "",
        )
        .unwrap();
        assert_eq!(table.default_gateway(true, "utun0"), Some(("192.168.1.1".into(), "en0".into())));
        assert_eq!(table.default_gateway(true, "en0"), None);
        assert!(table.has_host_bypass(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), "192.168.1.1", "utun0"));
        assert!(!table.has_host_bypass(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), "10.0.0.1", "utun0"));
        assert!(!table.has_host_bypass(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), "192.168.1.1", "en0"));

        let mut utun0 = BTreeMap::new();
        collect_interface_routes(&table, true, "utun0", &[], &mut utun0);
        assert_eq!(utun0.keys().map(ToString::to_string).collect::<Vec<_>>(), ["10.77.0.5/32"]);

        let idx = if_index("lo0").unwrap();
        let lo_split = RouteTable::parse(
            true,
            "Destination Gateway Flags Netif Expire\n0/1 link#1 USc lo0\n128.0/1 link#1 USc lo0\n",
            "",
        )
        .unwrap();
        assert!(EXIT_SPLIT_PREFIXES.iter().all(|&p| owns_route(&lo_split, p, idx)));

        let st = MacosExitState {
            iface: "utun3".into(),
            hub_ip: Some(IpAddr::V6("2001:db8::10".parse().unwrap())),
            gateway: Some("fe80::1%en0".into()),
            ipv6_blocked: true,
        };
        assert_eq!(MacosExitState::parse(&st.encode()), Some(st));
        assert_eq!(MacosExitState::parse(""), None);
    }

    #[test]
    fn exit_routing_apply_requires_hub_underlay() {
        use std::cell::RefCell;

        let hub_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ops = RefCell::new(Vec::new());
        let err = apply_exit_routing_with(
            "utun3".into(),
            None,
            None,
            |_| None,
            |_| Some("192.168.1.1".into()),
            |_, _| {
                ops.borrow_mut().push("bypass");
                Ok(())
            },
            |_| Ok(()),
            |_| {
                ops.borrow_mut().push("v4_split");
                Ok(())
            },
            |_| {
                ops.borrow_mut().push("v6_reject");
                Ok(())
            },
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(ops.borrow().is_empty());

        let err = apply_exit_routing_with(
            "utun3".into(),
            Some(hub_v4),
            None,
            |_| None,
            |_| None,
            |_, _| {
                ops.borrow_mut().push("bypass");
                Ok(())
            },
            |_| Ok(()),
            |_| {
                ops.borrow_mut().push("v4_split");
                Ok(())
            },
            |_| {
                ops.borrow_mut().push("v6_reject");
                Ok(())
            },
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(ops.borrow().is_empty());
    }

    #[test]
    fn exit_routing_apply_installs_ipv6_reject_and_v6_bypass() {
        use std::cell::RefCell;

        let hub_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let hub_v6 = IpAddr::V6("2001:db8::10".parse().unwrap());

        // IPv6 hub endpoint installs /128 bypass BEFORE ::/1 and 8000::/1 reject routes.
        let seq = RefCell::new(Vec::new());
        let mut saved = None;
        apply_exit_routing_with(
            "utun3".into(),
            Some(hub_v6),
            None,
            |_| None,
            |ipv4| (!ipv4).then(|| "fe80::1%en0".into()),
            |hub, gw| {
                seq.borrow_mut().push(format!("bypass:{hub}->{gw}"));
                Ok(())
            },
            |_| Ok(()),
            |p| {
                seq.borrow_mut().push(format!("v4:{p}"));
                Ok(())
            },
            |p| {
                seq.borrow_mut().push(format!("v6:{p}"));
                Ok(())
            },
            |st| {
                saved = Some(st.clone());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            *seq.borrow(),
            ["bypass:2001:db8::10->fe80::1%en0", "v4:0.0.0.0/1", "v4:128.0.0.0/1", "v6:::/1", "v6:8000::/1"]
        );
        assert_eq!(
            saved,
            Some(MacosExitState {
                iface: "utun3".into(),
                hub_ip: Some(hub_v6),
                gateway: Some("fe80::1%en0".into()),
                ipv6_blocked: true,
            })
        );

        // IPv4 hub gracefully skips IPv6 reject routes when IPv6 is disabled (EAFNOSUPPORT).
        let mut saved_no_v6 = None;
        apply_exit_routing_with(
            "utun3".into(),
            Some(hub_v4),
            None,
            |_| None,
            |ipv4| ipv4.then(|| "192.168.1.1".into()),
            |_, _| Ok(()),
            |_| Ok(()),
            |_| Ok(()),
            |_| Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT)),
            |st| {
                saved_no_v6 = Some(st.clone());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            saved_no_v6,
            Some(MacosExitState {
                iface: "utun3".into(),
                hub_ip: Some(hub_v4),
                gateway: Some("192.168.1.1".into()),
                ipv6_blocked: false,
            })
        );
    }

    #[test]
    fn exit_routing_intact_detects_missing_bypass_roaming_gateway_and_missing_v6_reject() {
        let hub_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let state = MacosExitState {
            iface: "utun3".into(),
            hub_ip: Some(hub_v4),
            gateway: Some("192.168.1.1".into()),
            ipv6_blocked: true,
        };
        let v4_ok = RouteTable::parse(
            true,
            "Destination Gateway Flags Netif Expire\n\
             default 192.168.1.1 UGScg en0\n\
             0/1 link#18 USc utun3\n\
             128.0/1 link#18 USc utun3\n\
             198.51.100.10 192.168.1.1 UGHS en0\n",
            "",
        )
        .unwrap();
        let v6_ok = RouteTable::parse(
            true,
            "Destination Gateway Flags Netif Expire\n\
             ::/1 ::1 UGRS lo0\n\
             8000::/1 ::1 UGRS lo0\n",
            "",
        )
        .unwrap();
        let owns_v4 = |t: &RouteTable, p: AllowedIp| t.static_routes(true).any(|(r, i)| r == p && i == "utun3");

        assert!(exit_routing_intact_with(
            "utun3",
            Some(hub_v4),
            &state,
            &v4_ok,
            Some(&v6_ok),
            owns_v4,
            |_| Some("192.168.1.1".into()),
            |_| None,
        ));

        // Wi-Fi roaming changes default gateway -> intact returns false to trigger heal.
        assert!(!exit_routing_intact_with(
            "utun3",
            Some(hub_v4),
            &state,
            &v4_ok,
            Some(&v6_ok),
            owns_v4,
            |_| Some("10.0.0.1".into()),
            |_| None,
        ));

        // Missing /32 bypass route -> intact returns false.
        let v4_no_bypass = RouteTable::parse(
            true,
            "Destination Gateway Flags Netif Expire\n\
             default 192.168.1.1 UGScg en0\n\
             0/1 link#18 USc utun3\n\
             128.0/1 link#18 USc utun3\n",
            "",
        )
        .unwrap();
        assert!(!exit_routing_intact_with(
            "utun3",
            Some(hub_v4),
            &state,
            &v4_no_bypass,
            Some(&v6_ok),
            owns_v4,
            |_| Some("192.168.1.1".into()),
            |_| None,
        ));

        // Missing IPv6 reject route -> intact returns false.
        let v6_partial =
            RouteTable::parse(true, "Destination Gateway Flags Netif Expire\n::/1 ::1 UGRS lo0\n", "").unwrap();
        assert!(!exit_routing_intact_with(
            "utun3",
            Some(hub_v4),
            &state,
            &v4_ok,
            Some(&v6_partial),
            owns_v4,
            |_| Some("192.168.1.1".into()),
            |_| None,
        ));
    }

    #[test]
    fn clear_exit_routing_attempts_all_deletes_and_preserves_state_when_routes_remain() {
        use std::cell::RefCell;

        let state = MacosExitState {
            iface: "utun3".into(),
            hub_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
            gateway: Some("192.168.1.1".into()),
            ipv6_blocked: true,
        };
        let attempted = RefCell::new(Vec::new());
        let mut state_removed = false;
        let err = clear_exit_routing_with(
            &state,
            |p, iface| {
                attempted.borrow_mut().push(format!("v4:{p}:{iface}"));
                if p == EXIT_SPLIT_PREFIXES[0] { Err(io::Error::other("first delete failed")) } else { Ok(()) }
            },
            |p| {
                attempted.borrow_mut().push(format!("v6:{p}"));
                Ok(())
            },
            |hub| {
                attempted.borrow_mut().push(format!("bypass:{hub}"));
                Ok(())
            },
            |_| true,
            || {
                state_removed = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "first delete failed");
        assert_eq!(
            *attempted.borrow(),
            ["v4:0.0.0.0/1:utun3", "v4:128.0.0.0/1:utun3", "v6:::/1", "v6:8000::/1", "bypass:198.51.100.10"]
        );
        assert!(!state_removed, "state file must remain when exit routes still exist");

        // When no Warren exit routes remain after partial error, state file IS removed.
        let mut state_removed_clean = false;
        let _ = clear_exit_routing_with(
            &state,
            |_, _| Err(io::Error::other("transient")),
            |_| Ok(()),
            |_| Ok(()),
            |_| false,
            || {
                state_removed_clean = true;
                Ok(())
            },
        );
        assert!(state_removed_clean);
    }
}
