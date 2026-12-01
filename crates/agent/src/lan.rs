//! Independent direct LAN paths with round-trip liveness and hub fallback.

use crate::{log, mesh_probe};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use warren_wgctl::{self as wg, AllowedIp, Key};

const TICK: Duration = Duration::from_secs(2);
const MAX_ADDRESSES: usize = 8;
const VIRTUAL_PREFIXES: &[&str] = &["docker", "veth", "virbr", "vnet", "cni", "flannel", "podman", "lxc", "lxd"];

/// Stable auxiliary interface name, within Linux's 15-byte limit.
pub fn interface(hub: &str) -> String {
    let hash = warren_proto::fnv64(hub.as_bytes());
    format!("wm{:012x}", hash & 0xffff_ffff_ffff)
}

struct Peer {
    ip: Ipv4Addr,
    direct: bool,
    probe: mesh_probe::Probe,
}

impl Peer {
    fn route<E>(&mut self, alive: bool, apply: impl FnOnce() -> Result<(), E>) -> Result<bool, E> {
        if alive == self.direct {
            return Ok(false);
        }
        apply()?;
        self.direct = alive;
        Ok(true)
    }
}

/// LAN peers, whose inbound authentication never changes with route choice.
pub struct Links {
    interface: Option<(wg::Interface, Ipv4Addr)>,
    socket: Option<UdpSocket>,
    bind_failed: bool,
    peers: BTreeMap<Key, Peer>,
    pinned: BTreeSet<Ipv4Addr>,
}

static LINKS: Mutex<Links> = Mutex::new(Links {
    interface: None,
    socket: None,
    bind_failed: false,
    peers: BTreeMap::new(),
    pinned: BTreeSet::new(),
});

/// Serializes configuration and route changes against the watcher.
pub fn lock() -> MutexGuard<'static, Links> {
    LINKS.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Links {
    /// Forgets routes and the listener after the direct interface disappears.
    pub fn reset(&mut self) {
        self.interface = None;
        self.socket = None;
        self.bind_failed = false;
        self.peers.clear();
        self.pinned.clear();
    }

    /// Tracks the configured direct peers and removes stale application routes.
    pub fn track(&mut self, iface: &wg::Interface, source: Ipv4Addr, peers: Vec<(Key, Ipv4Addr)>) -> wg::Result<()> {
        let reset = self.interface.as_ref().is_none_or(|(old, ip)| old != iface || *ip != source);
        if let Some((old, ip)) = &self.interface {
            for (key, peer) in &self.peers {
                if peer.direct && (reset || !peers.contains(&(*key, peer.ip))) {
                    old.host_route(peer.ip.into(), (*ip).into(), false)?;
                }
            }
        }
        if reset {
            self.peers.clear();
            self.socket = None;
            self.bind_failed = false;
        }
        self.interface = Some((iface.clone(), source));
        self.peers.retain(|key, peer| peers.contains(&(*key, peer.ip)));
        for (key, ip) in peers {
            self.peers.entry(key).or_insert(Peer { ip, direct: false, probe: mesh_probe::Probe::default() });
        }
        self.listen();
        Ok(())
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

    fn listen(&mut self) {
        if self.peers.is_empty() {
            self.socket = None;
            return;
        }
        let Some((_, source)) = self.interface else { return };
        self.listen_with(|| mesh_probe::socket(source));
    }

    fn listen_with(&mut self, bind: impl FnOnce() -> std::io::Result<UdpSocket>) {
        if self.socket.is_some() {
            return;
        }
        match bind() {
            Ok(socket) => {
                self.socket = Some(socket);
                self.bind_failed = false;
            }
            Err(error) => {
                if !self.bind_failed {
                    log!(Warn, "cannot listen for direct path probes; retrying", error = error);
                }
                self.bind_failed = true;
            }
        }
    }

    fn tick(&mut self) {
        self.listen();
        let (Some(socket), Some((iface, source))) = (&self.socket, &self.interface) else { return };
        let now = Instant::now();
        mesh_probe::drain(socket, |sender, packet| {
            if let Some(peer) = self.peers.values_mut().find(|p| sender.ip() == IpAddr::V6(mesh_probe::address(p.ip))) {
                mesh_probe::reply(socket, sender, packet);
                peer.probe.receive(packet, now);
            }
        });
        for peer in self.peers.values_mut() {
            let alive = peer.probe.alive(now);
            let ip = peer.ip;
            match peer.route(alive, || iface.host_route(ip.into(), (*source).into(), alive)) {
                Ok(true) => {
                    let msg =
                        if alive { "direct LAN path up" } else { "direct LAN path down; going through the server" };
                    log!(Info, msg, peer = peer.ip);
                }
                Ok(false) => {}
                Err(error) => log!(Warn, "cannot update direct LAN route", error = error),
            }
            peer.probe.send(socket, peer.ip, now);
        }
    }
}

/// Joins the LAN watcher before releasing its route and probe state.
pub struct Watcher {
    stop: Option<std::sync::mpsc::Sender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        lock().reset();
    }
}

pub fn spawn_watcher() -> std::io::Result<Watcher> {
    let (stop, rx) = std::sync::mpsc::channel();
    let worker = std::thread::Builder::new().name("lan".into()).spawn(move || {
        while rx.recv_timeout(TICK) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) && !crate::stopping() {
            lock().tick();
        }
    })?;
    Ok(Watcher { stop: Some(stop), worker: Some(worker) })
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
    fn listener_recovers_after_port_conflict_without_config_change() {
        let blocker = UdpSocket::bind("[::1]:0").unwrap();
        let address = blocker.local_addr().unwrap();
        let mut links = Links {
            interface: None,
            socket: None,
            bind_failed: false,
            peers: BTreeMap::new(),
            pinned: BTreeSet::new(),
        };
        links.listen_with(|| UdpSocket::bind(address));
        assert!(links.socket.is_none() && links.bind_failed);
        links.listen_with(|| UdpSocket::bind(address));
        assert!(links.socket.is_none() && links.bind_failed);
        drop(blocker);
        // A concurrent process spawn can inherit the socket until exec.
        let deadline = Instant::now() + Duration::from_secs(1);
        while links.socket.is_none() && Instant::now() < deadline {
            links.listen_with(|| UdpSocket::bind(address));
            if links.socket.is_none() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(links.socket.is_some() && !links.bind_failed);
    }

    #[test]
    fn failed_route_deletion_keeps_state_for_retry() {
        let mut peer = Peer { ip: Ipv4Addr::LOCALHOST, direct: true, probe: mesh_probe::Probe::default() };
        let failed = peer.route(false, || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)));
        assert!(failed.is_err() && peer.direct);
        assert!(peer.route(false, || Ok::<_, std::io::Error>(())).unwrap());
        assert!(!peer.direct);
    }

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
