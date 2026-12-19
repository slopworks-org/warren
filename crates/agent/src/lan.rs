//! Host private LAN subnet discovery and legacy mesh interface naming.

use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr};
use warren_proto::Ipv4Cidr;
use warren_wgctl::AllowedIp;

const MAX_ADDRESSES: usize = 8;
const VIRTUAL_PREFIXES: &[&str] = &["docker", "veth", "virbr", "vnet", "cni", "flannel", "podman", "lxc", "lxd"];

/// Legacy auxiliary mesh interface name from dual-interface agents, kept for upgrade cleanup.
pub fn interface(hub: &str) -> String {
    let hash = warren_proto::fnv64(hub.as_bytes());
    format!("wm{:012x}", hash & 0xffff_ffff_ffff)
}

fn is_virtual(name: &str) -> bool {
    // Docker names its user-defined bridges br-<12 hex digits>; OpenWrt's br-lan is real.
    let docker_bridge =
        name.strip_prefix("br-").is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    docker_bridge || VIRTUAL_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Private IPv4 addresses of this host's physical interfaces, other than `skip`.
pub fn addresses(skip: &str) -> Vec<AllowedIp> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: on success getifaddrs stores a list that is freed below.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return out;
    }
    let want = (libc::IFF_UP | libc::IFF_RUNNING).unsigned_abs();
    let refuse = (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT).unsigned_abs();
    let mut cur = head;
    while !cur.is_null() && out.len() < MAX_ADDRESSES {
        // SAFETY: `cur` is a non-null node of the list getifaddrs returned.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null()
            || ifa.ifa_netmask.is_null()
            || ifa.ifa_flags & want != want
            || ifa.ifa_flags & refuse != 0
        {
            continue;
        }
        // SAFETY: ifa_addr is non-null and points to a sockaddr.
        if i32::from(unsafe { (*ifa.ifa_addr).sa_family }) != libc::AF_INET {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated string owned by the list.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        if name == skip || is_virtual(&name) {
            continue;
        }
        // SAFETY: both point to sockaddr_in for an AF_INET entry.
        let (addr, mask) = unsafe {
            let a = &*ifa.ifa_addr.cast::<libc::sockaddr_in>();
            let m = &*ifa.ifa_netmask.cast::<libc::sockaddr_in>();
            (Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)), u32::from_be(m.sin_addr.s_addr))
        };
        if addr.is_private() {
            #[expect(clippy::cast_possible_truncation, reason = "count_ones of a u32 is at most 32")]
            let cidr = mask.count_ones() as u8;
            out.push(AllowedIp { addr: IpAddr::V4(addr), cidr });
        }
    }
    // SAFETY: `head` came from a successful getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    out
}

fn subnet_from_addr_mask(addr: Ipv4Addr, mask: u32) -> Option<Ipv4Cidr> {
    if mask == 0 || mask.leading_ones() + mask.trailing_zeros() != 32 {
        return None;
    }
    #[expect(clippy::cast_possible_truncation, reason = "leading_ones of a u32 is at most 32")]
    let prefix = mask.leading_ones() as u8;
    let network = Ipv4Addr::from(u32::from(addr) & mask);
    Ipv4Cidr::new(network, prefix).ok()
}

/// IPv4 subnets configured on active non-loopback local interfaces other than `exclude_iface`.
pub fn local_ipv4_subnets(exclude_iface: &str) -> Vec<Ipv4Cidr> {
    let mut out = Vec::new();
    let exclude_index = (!exclude_iface.is_empty()).then(|| warren_wgctl::link_index(exclude_iface)).flatten();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: on success getifaddrs stores a list that is freed below.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return out;
    }
    let up = libc::IFF_UP.unsigned_abs();
    let loopback = libc::IFF_LOOPBACK.unsigned_abs();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node of the list getifaddrs returned.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null()
            || ifa.ifa_netmask.is_null()
            || ifa.ifa_flags & up == 0
            || ifa.ifa_flags & loopback != 0
        {
            continue;
        }
        // SAFETY: ifa_addr is non-null and points to a sockaddr.
        if i32::from(unsafe { (*ifa.ifa_addr).sa_family }) != libc::AF_INET {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated string owned by the list.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        if name == exclude_iface {
            continue;
        }
        if let Some(excluded) = exclude_index {
            // SAFETY: ifa_name is a NUL-terminated string owned by the list.
            let idx = unsafe { libc::if_nametoindex(ifa.ifa_name) };
            if idx == excluded {
                continue;
            }
        }
        // SAFETY: both point to sockaddr_in for an AF_INET entry.
        let (addr, mask) = unsafe {
            let a = &*ifa.ifa_addr.cast::<libc::sockaddr_in>();
            let m = &*ifa.ifa_netmask.cast::<libc::sockaddr_in>();
            (Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)), u32::from_be(m.sin_addr.s_addr))
        };
        if let Some(cidr) = subnet_from_addr_mask(addr, mask) {
            out.push(cidr);
        }
    }
    // SAFETY: `head` came from a successful getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_interfaces() {
        for name in ["docker0", "br-3f2a9c1d7e4b", "veth12ab", "virbr0"] {
            assert!(is_virtual(name), "{name}");
        }
        for name in ["br-lan", "eth0", "en0", "wlan0", "br0"] {
            assert!(!is_virtual(name), "{name}");
        }
    }

    #[test]
    fn addresses_are_private_ipv4() {
        for a in addresses("") {
            assert!(matches!(a.addr, IpAddr::V4(v4) if v4.is_private()), "{a}");
        }
    }

    #[test]
    fn subnet_from_addr_mask_handles_valid_and_invalid_masks() {
        assert_eq!(
            subnet_from_addr_mask(Ipv4Addr::new(192, 168, 10, 42), 0xffff_ff00),
            Some("192.168.10.0/24".parse().unwrap())
        );
        assert_eq!(
            subnet_from_addr_mask(Ipv4Addr::new(10, 20, 30, 40), u32::MAX),
            Some("10.20.30.40/32".parse().unwrap())
        );
        assert_eq!(subnet_from_addr_mask(Ipv4Addr::new(192, 168, 1, 1), 0), None);
        assert_eq!(subnet_from_addr_mask(Ipv4Addr::new(192, 168, 1, 1), 0xff00_ff00), None);
    }

    #[test]
    fn local_ipv4_subnets_excludes_loopback() {
        let loopback: Ipv4Cidr = "127.0.0.0/8".parse().unwrap();
        for subnet in local_ipv4_subnets("") {
            assert!(!subnet.overlaps(loopback), "loopback subnet leaked: {subnet}");
        }
    }
}
