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
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const RUN_DIR: &str = "/var/run/wireguard";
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

fn collect_interface_routes(
    table: &RouteTable,
    ipv4: bool,
    real: &str,
    connected: &[AllowedIp],
    out: &mut BTreeMap<AllowedIp, Option<Ipv4Addr>>,
) {
    for (prefix, iface) in table.static_routes(ipv4) {
        if iface == real && !connected.contains(&prefix) {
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
        let (destination, flags, netif) = rows
            .find_map(|line| {
                let column = |name| line.split_whitespace().position(|field| field == name);
                Some((column("Destination")?, column("Flags")?, column("Netif")?))
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing netstat routing table header"))?;
        Ok(Self { rows: rows.collect(), destination, flags, netif })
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
}
