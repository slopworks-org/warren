//! Host private LAN subnet discovery and mesh interface route pinning.

use std::collections::BTreeSet;
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use warren_wgctl::{self as wg, AllowedIp};

const MAX_ADDRESSES: usize = 8;
const VIRTUAL_PREFIXES: &[&str] = &["docker", "veth", "virbr", "vnet", "cni", "flannel", "podman", "lxc", "lxd"];

/// Stable auxiliary interface name, within Linux's 15-byte limit.
pub fn interface(hub: &str) -> String {
    let hash = warren_proto::fnv64(hub.as_bytes());
    format!("wm{:012x}", hash & 0xffff_ffff_ffff)
}

/// Serializes route pin changes on the auxiliary mesh interface.
pub struct Links {
    pinned: BTreeSet<Ipv4Addr>,
}

static LINKS: Mutex<Links> = Mutex::new(Links { pinned: BTreeSet::new() });

/// Serializes configuration and route changes against the mesh interface.
pub fn lock() -> MutexGuard<'static, Links> {
    LINKS.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Links {
    /// Forgets routes after the direct interface disappears.
    pub fn reset(&mut self) {
        self.pinned.clear();
    }

    pub fn pin(&mut self, iface: &wg::Interface, source: Ipv4Addr, wanted: &BTreeSet<Ipv4Addr>) -> wg::Result<()> {
        for ip in self.pinned.difference(wanted).copied().collect::<Vec<_>>() {
            iface.host_route(ip.into(), source.into(), false)?;
            self.pinned.remove(&ip);
        }
        // Reinstall even an existing pin when reapplying a config after ifdown.
        for &ip in wanted {
            iface.host_route(ip.into(), source.into(), true)?;
            self.pinned.insert(ip);
        }
        Ok(())
    }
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
}
