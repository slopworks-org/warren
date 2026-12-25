//! Per-peer loopback UDP endpoints for the mesh WireGuard device. Only the
//! outer transport changes when LAN reachability changes. WireGuard's endpoint,
//! key and host route are stable throughout a path switch.

mod timer;

use crate::error::{Error, Result};
use crate::{log, mesh_probe, state, tunnel::Link};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use warren_proto::relay::{self, Direction, HEADER, Header, MAX_FRAME, Window};
use warren_wgctl::{AllowedIp, DeviceSet, Key, PeerSet};

const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const REGISTER_INTERVAL: Duration = Duration::from_secs(5);
pub const CONTROL_LEASE: Duration = Duration::from_secs(70);

/// Absolute control deadline on a monotonic clock that advances during suspend.
#[derive(Clone, Copy, Default)]
pub struct Lease(Option<Duration>);

fn boot_time() -> Option<Duration> {
    #[cfg(target_os = "linux")]
    let clock = libc::CLOCK_BOOTTIME;
    // Darwin clock_gettime(3): CLOCK_MONOTONIC continues while asleep.
    #[cfg(not(target_os = "linux"))]
    let clock = libc::CLOCK_MONOTONIC;
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: time is writable for the entire call.
    if unsafe { libc::clock_gettime(clock, &raw mut time) } != 0 {
        return None;
    }
    Some(Duration::new(time.tv_sec.try_into().ok()?, time.tv_nsec.try_into().ok()?))
}

impl Lease {
    pub fn from_poll_start() -> Self {
        Self(boot_time().and_then(|now| now.checked_add(CONTROL_LEASE)))
    }

    pub fn remaining(self) -> Duration {
        self.0.zip(boot_time()).map_or(Duration::ZERO, |(end, now)| end.saturating_sub(now))
    }

    #[cfg(test)]
    pub fn for_duration(duration: Duration) -> Self {
        Self(boot_time().and_then(|now| now.checked_add(duration)))
    }
}

pub fn status_paths(kv: &warren_proto::Kv) -> impl Iterator<Item = &str> {
    let expires = kv.get("e2ee_until_ms").and_then(|v| v.parse().ok()).map(Duration::from_millis);
    let live = !Lease(expires).remaining().is_zero();
    kv.get_all("e2ee_path").filter(move |_| live)
}

fn socket(address: &str) -> io::Result<UdpSocket> {
    let s = UdpSocket::bind(address)?;
    s.set_nonblocking(true)?;
    Ok(s)
}

#[cfg(target_os = "linux")]
fn set_socket_fwmark(sock: &UdpSocket, mark: u32) -> io::Result<()> {
    let len = libc::socklen_t::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
    // SAFETY: `mark` is a valid `u32` and `len` matches `size_of::<u32>()`.
    let ret = unsafe {
        libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, std::ptr::from_ref(&mark).cast(), len)
    };
    if ret == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(not(target_os = "linux"))]
#[expect(clippy::unnecessary_wraps, reason = "matches Linux SO_MARK helper signature")]
fn set_socket_fwmark(_sock: &UdpSocket, _mark: u32) -> io::Result<()> {
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Direct {
    pub endpoint: SocketAddr,
    pub shared: [u8; 32],
}

pub struct Target {
    pub ip: Ipv4Addr,
    pub public: Key,
    pub keepalive: u16,
    pub direct: Option<Direct>,
    pub allowed_ips: Vec<AllowedIp>,
}

pub struct MeshConfig {
    pub link: Link,
    pub ip: Ipv4Addr,
    pub wg_port: u16,
    pub server: SocketAddr,
    pub key: Key,
    pub targets: Vec<Target>,
}

struct MeshKeys {
    link: Link,
    authorized: DeviceSet,
    installed: bool,
}

impl MeshKeys {
    fn install(&mut self, lease: Lease) -> Result<()> {
        if !self.link.attached() || self.link.device()?.is_none() {
            return Err(Error::InvalidConfig("leased tunnel interface was replaced"));
        }
        if lease.remaining().is_zero() {
            return Ok(());
        }
        // A multi-message device update can fail after installing some keys.
        self.installed = true;
        self.link.set(&self.authorized)
    }

    fn remove<'a>(&self, keys: impl Iterator<Item = &'a PeerSet>) -> Result<()> {
        let peers: Vec<_> =
            keys.map(|p| PeerSet { public_key: p.public_key, remove: true, ..Default::default() }).collect();
        if !peers.is_empty() && self.link.device()?.is_some() {
            self.link.set(&DeviceSet { peers, ..Default::default() })?;
        }
        Ok(())
    }

    fn withdraw(&mut self) -> Result<()> {
        self.remove(self.authorized.peers.iter())?;
        self.installed = false;
        Ok(())
    }
}

struct Peer {
    public: Key,
    local: Arc<UdpSocket>,
    direct: Option<Direct>,
    probe: mesh_probe::Probe,
}

struct Session {
    ip: Ipv4Addr,
    server: SocketAddr,
    key: [u8; 32],
    counter: u64,
    received: Window,
    register: Option<Instant>,
}

impl Session {
    fn retarget(&mut self, server: SocketAddr) {
        if self.server != server {
            self.server = server;
            self.register = None;
        }
    }
}

struct Transport {
    v4: UdpSocket,
    v6: Option<UdpSocket>,
    fwmark: u32,
    session: Option<Session>,
    peers: BTreeMap<Ipv4Addr, Peer>,
    proof: Option<Instant>,
    lease: Lease,
    timer: Option<timer::Timer>,
    mesh: Option<MeshKeys>,
    stop: bool,
}

impl Transport {
    fn active(&self) -> bool {
        self.session.is_some() && (self.lease.0.is_some() || !self.peers.is_empty())
    }

    fn socket_for(&self, addr: SocketAddr) -> Option<&UdpSocket> {
        if addr.is_ipv4() { Some(&self.v4) } else { self.v6.as_ref() }
    }

    fn send(&mut self, dst: Ipv4Addr, data: &[u8], challenge: Option<u64>) {
        let Some(s) = &mut self.session else { return };
        let seq = if let Some(challenge) = challenge {
            challenge
        } else {
            let Some(seq) = s.counter.checked_add(1) else { return };
            s.counter = seq;
            seq
        };
        let head = Header { src: s.ip, dst, seq };
        let mut frame = [0; MAX_FRAME];
        let to = s.server;
        if let Some(n) = head.seal(&s.key, Direction::Up, data, &mut frame)
            && let Some(sock) = self.socket_for(to)
        {
            let _ = sock.send_to(&frame[..n], to);
        }
    }

    fn live(&self) -> bool {
        !self.lease.remaining().is_zero()
    }

    fn expire(&mut self) -> Result<()> {
        if !self.live()
            && let Some(mesh) = self.mesh.as_mut().filter(|m| m.installed)
        {
            mesh.withdraw()?;
            self.proof = None;
            for peer in self.peers.values_mut() {
                peer.probe = mesh_probe::Probe::default();
            }
        }
        Ok(())
    }

    fn authorize(&mut self, lease: Lease, changed: bool) -> Result<()> {
        self.lease = Lease::default();
        if !lease.remaining().is_zero() {
            if let Some(timer) = &self.timer {
                timer.arm(lease).map_err(Error::io("arming mesh lease timer"))?;
            }
            if let Some(mesh) = &mut self.mesh
                && (changed || !mesh.installed)
            {
                mesh.install(lease)?;
            }
        }
        self.lease = lease;
        self.expire()
    }

    fn incoming(&mut self, addr: SocketAddr, packet: &[u8], now: Instant) {
        if !self.live() {
            return;
        }
        let Some(s) = &mut self.session else { return };
        let local = s.ip;
        if addr == s.server {
            let Some(h) = Header::verify(packet, &s.key, Direction::Down).filter(|h| h.dst == s.ip) else { return };
            if h.src.is_unspecified() {
                self.send(h.dst, &[], Some(h.seq));
            } else if s.received.accept(h.seq)
                && let Some(peer) = self.peers.get(&h.src)
            {
                let _ = peer.local.send(&packet[HEADER..]);
            }
        } else if let Some((&ip, p)) = self.peers.iter_mut().find(|(_, p)| p.direct.is_some_and(|d| d.endpoint == addr))
            && let Some(direct) = p.direct
        {
            if packet.len() == 17 {
                if packet[0] == 1 {
                    let mut reply = [2; 17];
                    reply[1..].copy_from_slice(&relay::direct_proof(&direct.shared, ip, local, &packet[1..]));
                    let _ = self.v4.send_to(&reply, addr);
                } else {
                    p.probe.receive_with(packet, now, |nonce| relay::direct_proof(&direct.shared, local, ip, &nonce));
                }
            } else if relay::wireguard(packet) {
                let _ = p.local.send(packet);
            }
        }
    }

    fn timers(&mut self, now: Instant) {
        if !self.active() {
            return;
        }
        let interval = if self.peers.is_empty() { Duration::from_secs(25) } else { REGISTER_INTERVAL };
        if let Some(s) = &mut self.session
            && s.register.is_none_or(|t| now.duration_since(t) >= interval)
        {
            s.register = Some(now);
            self.send(Ipv4Addr::UNSPECIFIED, &[], None);
        }
        if self.live() && self.proof.is_none_or(|t| now.duration_since(t) >= PROBE_INTERVAL) {
            self.proof = Some(now);
            for p in self.peers.values_mut() {
                if let Some(to) = p.direct {
                    p.probe.send_to(&self.v4, to.endpoint, now);
                }
            }
        }
    }

    fn drain(&mut self, src: &Source, now: Instant) {
        let mut buf = [0; MAX_FRAME + 1];
        for _ in 0..64 {
            match src {
                Source::Wake | Source::Deadline => break,
                Source::Network(v6) => {
                    let socket = if *v6 { self.v6.as_ref() } else { Some(&self.v4) };
                    let Some((n, addr)) = socket.and_then(|s| s.recv_from(&mut buf).ok()) else { break };
                    self.incoming(addr, &buf[..n], now);
                }
                Source::Peer(ip, socket) => {
                    let Some(p) = self.peers.get(ip).filter(|p| Arc::ptr_eq(socket, &p.local)) else { break };
                    let Ok(n) = socket.recv(&mut buf) else { break };
                    if !self.live() || !relay::wireguard(&buf[..n]) {
                        continue;
                    }
                    if let Some(to) = p.direct.filter(|_| p.probe.alive(now)) {
                        let _ = self.v4.send_to(&buf[..n], to.endpoint);
                    } else {
                        self.send(*ip, &buf[..n], None);
                    }
                }
            }
        }
    }
}

enum Source {
    Wake,
    Deadline,
    Network(bool),
    Peer(Ipv4Addr, Arc<UdpSocket>),
}

#[derive(Default)]
struct PollSet {
    fds: Vec<libc::pollfd>,
    sources: Vec<Source>,
}

impl PollSet {
    fn prepare(&mut self, t: &Transport, wake: &UnixDatagram) {
        self.fds.clear();
        self.sources.clear();
        let mut add = |fd, src| {
            self.fds.push(libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
            self.sources.push(src);
        };
        add(wake.as_raw_fd(), Source::Wake);
        if let Some(timer) = &t.timer {
            add(timer.as_raw_fd(), Source::Deadline);
        }
        add(t.v4.as_raw_fd(), Source::Network(false));
        if let Some(v6) = &t.v6 {
            add(v6.as_raw_fd(), Source::Network(true));
        }
        for (&ip, p) in &t.peers {
            add(p.local.as_raw_fd(), Source::Peer(ip, Arc::clone(&p.local)));
        }
    }

    fn wait(&mut self, timeout: i32) -> bool {
        let Ok(count) = self.fds.len().try_into() else { return false };
        // SAFETY: the vector has count initialized entries. The worker owns the wake
        // and network sockets throughout the loop, and sources retains each peer socket.
        unsafe { libc::poll(self.fds.as_mut_ptr(), count, timeout) > 0 }
    }

    fn drain(&self, t: &mut Transport, wake: &UnixDatagram) {
        for (fd, src) in self.fds.iter().zip(&self.sources) {
            if fd.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) == 0 {
                continue;
            }
            if matches!(src, Source::Wake) {
                while wake.recv(&mut [0]).is_ok() {}
            } else if matches!(src, Source::Deadline) {
                if let Some(timer) = &t.timer {
                    timer.consume();
                }
            } else {
                // recv / recv_from consumes pending UDP errors even without POLLIN.
                t.drain(src, Instant::now());
            }
        }
    }
}

fn worker(shared: &Mutex<Transport>, wake: &UnixDatagram) {
    let mut poll = PollSet::default();
    let mut ready = false;
    loop {
        let timeout;
        {
            let mut t = shared.lock().unwrap_or_else(PoisonError::into_inner);
            if t.stop {
                return;
            }
            if let Err(error) = t.expire() {
                log!(Error, "cannot withdraw expired mesh keys; retrying", error = error);
            }
            if ready {
                poll.drain(&mut t, wake);
            }
            t.timers(Instant::now());
            let remaining = t.lease.remaining();
            timeout = if !remaining.is_zero() {
                // Kernels built without timerfd still check soon after resuming.
                let tick = if t.timer.is_some() { 1000 } else { 100 };
                i32::try_from(remaining.as_millis().clamp(1, tick)).unwrap_or(1000)
            } else if t.active() {
                1000
            } else {
                -1
            };
            poll.prepare(&t, wake);
        }
        ready = poll.wait(timeout);
    }
}

pub struct Proxy {
    inner: Arc<Mutex<Transport>>,
    wake: UnixDatagram,
    thread: Option<JoinHandle<()>>,
    pub session: String,
    pub port: u16,
}

impl Proxy {
    #[cfg(test)]
    pub fn start() -> Result<Self> {
        Self::start_with_fwmark(0)
    }

    pub fn start_with_fwmark(fwmark: u32) -> Result<Self> {
        let bind = |e| Error::io("opening peer transport")(e);
        let v4 = socket("0.0.0.0:0").map_err(bind)?;
        let v6 = socket("[::]:0").ok();
        if fwmark != 0 {
            set_socket_fwmark(&v4, fwmark).map_err(Error::io("setting peer IPv4 socket fwmark"))?;
            if let Some(ref s6) = v6 {
                set_socket_fwmark(s6, fwmark).map_err(Error::io("setting peer IPv6 socket fwmark"))?;
            }
        }
        let port = v4.local_addr().map_err(bind)?.port();
        let session = warren_proto::codec::hex_encode(&state::random_bytes::<16>()?);
        let inner = Arc::new(Mutex::new(Transport {
            v4,
            v6,
            fwmark,
            session: None,
            peers: BTreeMap::new(),
            lease: Lease::default(),
            timer: timer::Timer::open().inspect_err(|e| log!(Warn, "polling for mesh lease expiry", error = e)).ok(),
            mesh: None,
            proof: None,
            stop: false,
        }));
        let (wake, reader) = UnixDatagram::pair().map_err(bind)?;
        wake.set_nonblocking(true).map_err(bind)?;
        reader.set_nonblocking(true).map_err(bind)?;
        let transport = Arc::clone(&inner);
        let thread = std::thread::Builder::new()
            .name("peer-udp".into())
            .spawn(move || worker(&transport, &reader))
            .map_err(bind)?;
        Ok(Self { inner, wake, thread: Some(thread), session, port })
    }

    /// Updates Linux `SO_MARK` on the external underlay UDP sockets (`v4` and `v6` only;
    /// per-peer `127.0.0.1` loopback sockets are never marked).
    pub fn set_fwmark(&self, mark: u32) -> Result<()> {
        let mut t = self.lock();
        if t.fwmark == mark {
            return Ok(());
        }
        set_socket_fwmark(&t.v4, mark).map_err(Error::io("updating peer IPv4 socket fwmark"))?;
        if let Some(ref s6) = t.v6 {
            set_socket_fwmark(s6, mark).map_err(Error::io("updating peer IPv6 socket fwmark"))?;
        }
        t.fwmark = mark;
        let _ = self.wake.send(&[0]);
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Transport> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn renew(&self, lease: Lease) -> Result<()> {
        let mut t = self.lock();
        // A returning 304 can acquire the lock before the timer worker after wake.
        let result = t.expire().and_then(|()| t.authorize(lease, false));
        let _ = self.wake.send(&[0]);
        result
    }

    /// Withdraw removed identities immediately. Unchanged key/allowed-IP pairs can
    /// keep their WireGuard sessions under their original deadline during setup.
    pub fn retain(
        &self,
        policy: &warren_proto::RelayConfig,
        effective: &crate::routing::EffectiveRoutes,
    ) -> Result<BTreeSet<Key>> {
        let mut t = self.lock();
        t.expire()?;
        let Some(mesh) = t.mesh.as_mut().filter(|m| m.installed) else { return Ok(BTreeSet::new()) };
        let wanted: BTreeMap<_, _> = policy
            .peers
            .iter()
            .filter_map(|p| {
                Some((warren_proto::codec::decode_key(&p.public_key)?, effective.allowed_ips_for(p.overlay_ip()?)))
            })
            .collect();
        let keep =
            |p: &PeerSet| wanted.get(&p.public_key).is_some_and(|ips| p.allowed_ips.as_deref() == Some(ips.as_slice()));
        mesh.remove(mesh.authorized.peers.iter().filter(|p| !keep(p)))?;
        mesh.authorized.peers.retain(keep);
        let keys: BTreeSet<_> = mesh.authorized.peers.iter().map(|p| p.public_key).collect();
        t.peers.retain(|_, p| keys.contains(&p.public));
        Ok(keys)
    }

    pub fn clear(&self) -> Result<()> {
        let mut t = self.lock();
        t.lease = Lease::default();
        t.expire()?;
        t.mesh = None;
        t.peers.clear();
        let _ = self.wake.send(&[0]);
        Ok(())
    }

    pub fn with_installed<T>(&self, check: impl FnOnce(&[PeerSet]) -> T) -> T {
        let t = self.lock();
        check(t.mesh.as_ref().filter(|m| m.installed).map_or(&[], |m| &m.authorized.peers))
    }

    pub fn commit(&self, config: MeshConfig, lease: Lease) -> Result<()> {
        let mut t = self.lock();
        t.lease = Lease::default();
        let installed = t.mesh.as_ref().is_some_and(|m| m.installed);
        let authorized = t
            .configure(config.ip, config.wg_port, config.server, config.key, &config.targets)
            .map_err(Error::io("configuring peer transport"))?;
        t.mesh = Some(MeshKeys { link: config.link, authorized, installed });
        let result = t.authorize(lease, true);
        let _ = self.wake.send(&[0]);
        result
    }

    pub fn record_paths(&self, kv: &mut warren_proto::Kv) {
        let t = self.lock();
        let Some(deadline) = t.lease.0.filter(|_| t.live()) else { return };
        kv.push("e2ee_until_ms", deadline.as_millis().to_string());
        let now = Instant::now();
        for (ip, peer) in &t.peers {
            let path = if peer.direct.is_some() && peer.probe.alive(now) { "direct" } else { "relay" };
            kv.push("e2ee_path", format!("{ip} {path}"));
        }
    }

    pub fn retarget(&self, server: SocketAddr) {
        if let Some(s) = &mut self.lock().session {
            s.retarget(server);
            let _ = self.wake.send(&[0]);
        }
    }
}

impl Transport {
    fn configure(
        &mut self,
        ip: Ipv4Addr,
        wg_port: u16,
        server: SocketAddr,
        key: [u8; 32],
        peers: &[Target],
    ) -> io::Result<DeviceSet> {
        if self.socket_for(server).is_none() || wg_port == 0 {
            return Err(io::Error::other("peer UDP socket unavailable"));
        }
        if let Some(s) = &mut self.session
            && s.ip == ip
            && s.key == key
        {
            s.retarget(server);
        } else {
            self.session = Some(Session { ip, server, key, counter: 0, received: Window::default(), register: None });
        }
        let wanted: BTreeSet<_> = peers.iter().map(|p| p.ip).collect();
        self.peers.retain(|ip, _| wanted.contains(ip));
        let mut authorized = DeviceSet::default();
        for Target { ip, public, keepalive, direct, allowed_ips } in peers {
            let p = match self.peers.entry(*ip) {
                std::collections::btree_map::Entry::Vacant(slot) => slot.insert(Peer {
                    public: *public,
                    local: Arc::new(socket("127.0.0.1:0")?),
                    direct: *direct,
                    probe: mesh_probe::Probe::default(),
                }),
                std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
            };
            if p.public != *public || p.direct != *direct {
                p.public = *public;
                p.direct = *direct;
                p.probe = mesh_probe::Probe::default();
            }
            p.local.connect((Ipv4Addr::LOCALHOST, wg_port))?;
            authorized.peers.push(PeerSet {
                public_key: *public,
                endpoint: Some(p.local.local_addr()?),
                keepalive: Some(*keepalive),
                allowed_ips: Some(allowed_ips.clone()),
                remove: false,
            });
        }
        Ok(authorized)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.lock().stop = true;
        let _ = self.wake.send(&[0]);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polling_a_removed_peer_keeps_its_socket_alive_and_consumes_udp_errors() {
        let wg = socket("127.0.0.1:0").unwrap();
        let local = socket("127.0.0.1:0").unwrap();
        let addr = local.local_addr().unwrap();
        local.connect(wg.local_addr().unwrap()).unwrap();
        let ip = Ipv4Addr::new(10, 77, 0, 3);
        let peer = Peer { public: [3; 32], local: Arc::new(local), direct: None, probe: mesh_probe::Probe::default() };
        let mut transport = Transport {
            v4: socket("127.0.0.1:0").unwrap(),
            v6: None,
            fwmark: 0,
            session: None,
            peers: BTreeMap::from([(ip, peer)]),
            proof: None,
            lease: Lease::default(),
            timer: None,
            mesh: None,
            stop: false,
        };
        let (_writer, wake) = UnixDatagram::pair().unwrap();
        let mut poll = PollSet::default();
        let socket = Arc::downgrade(&transport.peers[&ip].local);
        poll.prepare(&transport, &wake);
        drop(wg);
        // A concurrent test can briefly retain the listener across fork. UDP
        // will only report an error for a datagram sent after its final close.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let _ = transport.peers[&ip].local.send(&[1]);
            if poll.wait(100) {
                break;
            }
            assert!(Instant::now() < deadline, "connected UDP reports the closed WireGuard port");
        }
        poll.drain(&mut transport, &wake);
        assert!(!poll.wait(0), "a pending socket error would keep the worker spinning");
        transport.peers.clear();
        assert!(UdpSocket::bind(addr).is_err(), "poll still owns the removed socket");
        poll.prepare(&transport, &wake);
        assert!(socket.upgrade().is_none(), "the next poll releases its socket handle");
    }

    #[test]
    fn one_loopback_endpoint_per_peer_survives_reconfiguration_and_closes_on_removal() {
        let wg = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let lan = UdpSocket::bind("127.0.0.1:0").unwrap();
        let p = Proxy::start().unwrap();
        let ip = Ipv4Addr::new(10, 77, 0, 2);
        let other = Ipv4Addr::new(10, 77, 0, 3);
        let update = |peers: &[(Ipv4Addr, Option<Direct>)]| {
            let targets: Vec<_> = peers
                .iter()
                .map(|&(ip, direct)| Target {
                    ip,
                    direct,
                    public: [3; 32],
                    keepalive: 0,
                    allowed_ips: vec![AllowedIp { addr: ip.into(), cidr: 32 }],
                })
                .collect();
            let mut t = p.lock();
            let set = t
                .configure(ip, wg.local_addr().unwrap().port(), server.local_addr().unwrap(), [7; 32], &targets)
                .unwrap();
            t.authorize(Lease::from_poll_start(), true).unwrap();
            let _ = p.wake.send(&[0]);
            set.peers.first().and_then(|p| p.endpoint)
        };
        let endpoint = update(&[(other, None)]).unwrap();
        assert_eq!(
            endpoint,
            update(&[(other, Some(Direct { endpoint: lan.local_addr().unwrap(), shared: [8; 32] }))]).unwrap()
        );
        assert!(UdpSocket::bind(endpoint).is_err());
        let mut wg_packet = [0; 32];
        wg_packet[0] = 4;
        wg.send_to(&wg_packet, endpoint).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut frame = [0; MAX_FRAME];
        let transport = loop {
            let (n, addr) = server.recv_from(&mut frame).unwrap();
            let header = Header::verify(&frame[..n], &[7; 32], Direction::Up).unwrap();
            if header.dst == other {
                assert_eq!(&frame[HEADER..n], &wg_packet);
                break addr;
            }
        };
        let down = Header { src: other, dst: ip, seq: 1 };
        let mut data = wg_packet;
        // A wrong tag must not reach WireGuard or consume the valid sequence number.
        data[4] = 1;
        let n = down.seal(&[8; 32], Direction::Down, &data, &mut frame).unwrap();
        server.send_to(&frame[..n], transport).unwrap();
        let n = down.seal(&[7; 32], Direction::Down, &wg_packet, &mut frame).unwrap();
        server.send_to(&frame[..n], transport).unwrap();
        wg.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (n, from) = wg.recv_from(&mut frame).unwrap();
        assert_eq!((from, &frame[..n]), (endpoint, wg_packet.as_slice()));
        update(&[]);
        // A concurrent fork in another test can briefly retain a kernel socket.
        let released = |addr: SocketAddr| {
            let deadline = Instant::now() + Duration::from_secs(2);
            while UdpSocket::bind(addr).is_err() {
                assert!(Instant::now() < deadline, "removed endpoint {addr} still bound");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        released(endpoint);
        let port = p.port;
        drop(p);
        released((Ipv4Addr::UNSPECIFIED, port).into());
    }

    #[test]
    fn transport_configure_preserves_multi_cidr_allowed_ips_per_gateway_peer() {
        let wg = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let p = Proxy::start().unwrap();
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let gw1 = Ipv4Addr::new(10, 77, 0, 10);
        let gw2 = Ipv4Addr::new(10, 77, 0, 11);
        let gw1_ips = vec!["10.77.0.10/32".parse().unwrap(), "192.168.10.0/24".parse().unwrap()];
        let gw2_ips =
            vec!["10.77.0.11/32".parse().unwrap(), "172.16.0.0/20".parse().unwrap(), "10.99.0.0/16".parse().unwrap()];
        let targets = vec![
            Target { ip: gw1, public: [3; 32], keepalive: 0, direct: None, allowed_ips: gw1_ips.clone() },
            Target { ip: gw2, public: [4; 32], keepalive: 10, direct: None, allowed_ips: gw2_ips.clone() },
        ];
        let set = p
            .lock()
            .configure(local_ip, wg.local_addr().unwrap().port(), server.local_addr().unwrap(), [7; 32], &targets)
            .unwrap();
        assert_eq!(set.peers.len(), 2);
        assert_eq!(set.peers[0].allowed_ips.as_ref(), Some(&gw1_ips));
        assert_eq!(set.peers[1].allowed_ips.as_ref(), Some(&gw2_ips));
        assert_eq!(p.lock().peers.keys().copied().collect::<Vec<_>>(), vec![gw1, gw2]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires CAP_NET_ADMIN for SO_MARK"]
    fn fwmark_applies_only_to_underlay_sockets_and_updates_live() {
        let get_mark = |sock: &UdpSocket| -> u32 {
            let mut val: u32 = 0;
            let mut len = libc::socklen_t::try_from(std::mem::size_of::<u32>()).unwrap();
            // SAFETY: `val` and `len` are valid writable buffers for getsockopt.
            let ret = unsafe {
                libc::getsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    std::ptr::from_mut(&mut val).cast(),
                    &raw mut len,
                )
            };
            assert_eq!(ret, 0);
            val
        };

        let wg = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let p = Proxy::start_with_fwmark(0x0020_0000).unwrap();
        let peer_ip = Ipv4Addr::new(10, 77, 0, 10);
        let targets = vec![Target {
            ip: peer_ip,
            public: [3; 32],
            keepalive: 0,
            direct: None,
            allowed_ips: vec!["10.77.0.10/32".parse().unwrap()],
        }];
        p.lock()
            .configure(
                Ipv4Addr::new(10, 77, 0, 2),
                wg.local_addr().unwrap().port(),
                server.local_addr().unwrap(),
                [7; 32],
                &targets,
            )
            .unwrap();
        {
            let t = p.lock();
            assert_eq!(get_mark(&t.v4), 0x0020_0000);
            if let Some(ref v6) = t.v6 {
                assert_eq!(get_mark(v6), 0x0020_0000);
            }
            assert_eq!(get_mark(&t.peers[&peer_ip].local), 0, "loopback peer socket must never be marked");
        }
        p.set_fwmark(0x0001_0001).unwrap();
        {
            let t = p.lock();
            assert_eq!(get_mark(&t.v4), 0x0001_0001);
            assert_eq!(get_mark(&t.peers[&peer_ip].local), 0);
        }
        p.set_fwmark(0).unwrap();
        assert_eq!(get_mark(&p.lock().v4), 0);
    }
}
