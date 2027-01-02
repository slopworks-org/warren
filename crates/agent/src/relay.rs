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
const CANDIDATE_TTL: Duration = Duration::from_secs(10);
const MAX_CANDIDATES: usize = 4;
const ROAM_TTL: Duration = Duration::from_secs(16);
const REGISTER_INTERVAL: Duration = Duration::from_secs(5);
pub const CONTROL_LEASE: Duration = Duration::from_secs(70);

fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn socket_for_pair<'a>(v4: &'a UdpSocket, v6: Option<&'a UdpSocket>, addr: SocketAddr) -> Option<&'a UdpSocket> {
    if addr.is_ipv4() { Some(v4) } else { v6 }
}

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

fn mark_underlay(v4: &UdpSocket, v6: Option<&UdpSocket>, mark: u32) -> Result<()> {
    crate::http::set_so_mark(v4.as_raw_fd(), mark).map_err(Error::io("setting peer IPv4 socket fwmark"))?;
    if let Some(s6) = v6 {
        crate::http::set_so_mark(s6.as_raw_fd(), mark).map_err(Error::io("setting peer IPv6 socket fwmark"))?;
    }
    Ok(())
}

pub struct Target {
    pub ip: Ipv4Addr,
    pub public: Key,
    pub shared: [u8; 32],
    pub keepalive: u16,
    pub direct: Option<SocketAddr>,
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

struct Candidate {
    addr: SocketAddr,
    seen: Instant,
    probe: mesh_probe::Probe,
    last_probe: Option<Instant>,
}

struct Peer {
    public: Key,
    shared: [u8; 32],
    local: Arc<UdpSocket>,
    configured: Option<SocketAddr>,
    configured_probe: mesh_probe::Probe,
    roamed: Option<SocketAddr>,
    roamed_probe: mesh_probe::Probe,
    candidates: Vec<Candidate>,
}

impl Peer {
    fn new(public: Key, shared: [u8; 32], local: Arc<UdpSocket>, configured: Option<SocketAddr>) -> Self {
        Self {
            public,
            shared,
            local,
            configured,
            configured_probe: mesh_probe::Probe::default(),
            roamed: None,
            roamed_probe: mesh_probe::Probe::default(),
            candidates: Vec::new(),
        }
    }

    fn active_direct(&self, now: Instant) -> Option<SocketAddr> {
        if let Some(ep) = self.configured
            && self.configured_probe.alive(now)
        {
            return Some(ep);
        }
        if let Some(ep) = self.roamed
            && self.roamed_probe.alive(now)
        {
            return Some(ep);
        }
        None
    }

    fn reset_direct(&mut self) {
        self.configured_probe = mesh_probe::Probe::default();
        self.roamed = None;
        self.roamed_probe = mesh_probe::Probe::default();
        self.candidates.clear();
    }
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
        let server = canonical(server);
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
    allow_wan_roaming: bool,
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
        socket_for_pair(&self.v4, self.v6.as_ref(), addr)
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
                peer.reset_direct();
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

    fn incoming(&mut self, raw_addr: SocketAddr, packet: &[u8], now: Instant) {
        if !self.live() {
            return;
        }
        let addr = canonical(raw_addr);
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
            return;
        }
        if packet.len() == mesh_probe::V2_REQ_LEN && packet[0] == mesh_probe::V2_REQ {
            self.incoming_v2_request(local, addr, packet, now);
        } else if packet.len() == mesh_probe::V2_REPLY_LEN && packet[0] == mesh_probe::V2_REPLY {
            self.incoming_v2_reply(local, addr, packet, now);
        } else if packet.len() == mesh_probe::V1_LEN
            && (packet[0] == mesh_probe::V1_REQ || packet[0] == mesh_probe::V1_REPLY)
        {
            self.incoming_v1(local, addr, packet, now);
        } else if relay::wireguard(packet) {
            self.incoming_wireguard(addr, packet, now);
        }
    }

    fn incoming_v2_request(&mut self, local: Ipv4Addr, addr: SocketAddr, packet: &[u8], now: Instant) {
        let sender_ip = Ipv4Addr::from([packet[1], packet[2], packet[3], packet[4]]);
        let Some(peer) = self.peers.get_mut(&sender_ip) else { return };
        if peer.shared == [0; 32] {
            return;
        }
        let expected = relay::direct_request_mac(&peer.shared, sender_ip, local, &packet[5..21]);
        if !warren_proto::codec::ct_eq(&packet[21..37], &expected) {
            return;
        }
        if !self.allow_wan_roaming && !relay::is_lan_endpoint(addr) {
            return;
        }
        let Some(sock) = socket_for_pair(&self.v4, self.v6.as_ref(), addr) else { return };
        let reply = mesh_probe::build_v2_reply(local, sender_ip, &peer.shared, &packet[5..21]);
        let _ = sock.send_to(&reply, addr);
        if peer.configured != Some(addr) && peer.roamed != Some(addr) {
            peer.candidates.retain(|c| now.duration_since(c.seen) < CANDIDATE_TTL);
            if let Some(candidate) = peer.candidates.iter_mut().find(|c| c.addr == addr) {
                candidate.seen = now;
                if candidate.last_probe.is_none_or(|t| now.duration_since(t) >= PROBE_INTERVAL) {
                    candidate.last_probe = Some(now);
                    candidate.probe.send_v2(sock, addr, local, sender_ip, &peer.shared, now);
                }
            } else if peer.candidates.len() < MAX_CANDIDATES {
                let mut probe = mesh_probe::Probe::default();
                probe.send_v2(sock, addr, local, sender_ip, &peer.shared, now);
                peer.candidates.push(Candidate { addr, seen: now, probe, last_probe: Some(now) });
            }
        }
    }

    fn incoming_v2_reply(&mut self, local: Ipv4Addr, addr: SocketAddr, packet: &[u8], now: Instant) {
        if !self.allow_wan_roaming && !relay::is_lan_endpoint(addr) {
            return;
        }
        let responder_ip = Ipv4Addr::from([packet[1], packet[2], packet[3], packet[4]]);
        let promoted = {
            let Some(peer) = self.peers.get_mut(&responder_ip) else { return };
            if peer.shared == [0; 32] {
                return;
            }
            let shared = peer.shared;
            if peer.configured == Some(addr) {
                peer.configured_probe
                    .receive_v2(packet, now, |nonce| relay::direct_proof(&shared, local, responder_ip, &nonce));
                false
            } else if peer.roamed == Some(addr) {
                peer.roamed_probe
                    .receive_v2(packet, now, |nonce| relay::direct_proof(&shared, local, responder_ip, &nonce));
                false
            } else if let Some(idx) =
                peer.candidates.iter().position(|c| c.addr == addr && now.duration_since(c.seen) < CANDIDATE_TTL)
            {
                let accepted = peer.candidates[idx]
                    .probe
                    .receive_v2(packet, now, |nonce| relay::direct_proof(&shared, local, responder_ip, &nonce));
                if accepted && peer.candidates[idx].probe.alive(now) {
                    let winner = peer.candidates.swap_remove(idx);
                    peer.roamed = Some(addr);
                    peer.roamed_probe = winner.probe;
                    peer.candidates.clear();
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if promoted {
            for (&other_ip, other) in &mut self.peers {
                if other_ip != responder_ip && other.roamed == Some(addr) {
                    other.roamed = None;
                    other.roamed_probe = mesh_probe::Probe::default();
                }
            }
        }
    }

    fn incoming_v1(&mut self, local: Ipv4Addr, addr: SocketAddr, packet: &[u8], now: Instant) {
        if !self.allow_wan_roaming && !relay::is_lan_endpoint(addr) {
            return;
        }
        if let Some((&ip, peer)) =
            self.peers.iter_mut().find(|(_, p)| p.configured == Some(addr) && p.shared != [0; 32])
        {
            if packet[0] == mesh_probe::V1_REQ {
                if let Some(sock) = socket_for_pair(&self.v4, self.v6.as_ref(), addr) {
                    let reply = mesh_probe::build_v1_reply(local, ip, &peer.shared, &packet[1..]);
                    let _ = sock.send_to(&reply, addr);
                }
            } else {
                let shared = peer.shared;
                peer.configured_probe.receive_v1(packet, now, |nonce| relay::direct_proof(&shared, local, ip, &nonce));
            }
        }
    }

    fn incoming_wireguard(&self, addr: SocketAddr, packet: &[u8], now: Instant) {
        if !self.allow_wan_roaming && !relay::is_lan_endpoint(addr) {
            return;
        }
        let peer = self
            .peers
            .values()
            .find(|p| {
                (p.configured == Some(addr) && p.configured_probe.alive(now))
                    || (p.roamed == Some(addr) && p.roamed_probe.alive(now))
            })
            .or_else(|| self.peers.values().find(|p| p.configured == Some(addr)))
            .or_else(|| {
                self.peers.values().find(|p| p.roamed == Some(addr) && p.roamed_probe.recently_heard(now, ROAM_TTL))
            })
            .or_else(|| {
                self.peers
                    .values()
                    .find(|p| p.candidates.iter().any(|c| c.addr == addr && now.duration_since(c.seen) < CANDIDATE_TTL))
            });
        if let Some(peer) = peer {
            let _ = peer.local.send(packet);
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
            let Some(local) = self.session.as_ref().map(|s| s.ip) else { return };
            for (&peer_ip, p) in &mut self.peers {
                if p.shared == [0; 32] {
                    continue;
                }
                p.candidates.retain(|c| now.duration_since(c.seen) < CANDIDATE_TTL);
                if p.roamed.is_some() && !p.roamed_probe.recently_heard(now, ROAM_TTL) {
                    p.roamed = None;
                    p.roamed_probe = mesh_probe::Probe::default();
                }
                let roamed_alive = p.roamed.is_some() && p.roamed_probe.alive(now);
                if let Some(ep) = p.configured
                    && (!roamed_alive || relay::is_lan_endpoint(ep))
                    && (self.allow_wan_roaming || relay::is_lan_endpoint(ep))
                    && let Some(sock) = socket_for_pair(&self.v4, self.v6.as_ref(), ep)
                {
                    if relay::is_lan_endpoint(ep) {
                        p.configured_probe.send_lan(sock, ep, local, peer_ip, &p.shared, now);
                    } else {
                        p.configured_probe.send_v2(sock, ep, local, peer_ip, &p.shared, now);
                    }
                }
                if let Some(ep) = p.roamed
                    && (self.allow_wan_roaming || relay::is_lan_endpoint(ep))
                    && let Some(sock) = socket_for_pair(&self.v4, self.v6.as_ref(), ep)
                {
                    p.roamed_probe.send_v2(sock, ep, local, peer_ip, &p.shared, now);
                }
                for candidate in &mut p.candidates {
                    if (self.allow_wan_roaming || relay::is_lan_endpoint(candidate.addr))
                        && let Some(sock) = socket_for_pair(&self.v4, self.v6.as_ref(), candidate.addr)
                    {
                        candidate.last_probe = Some(now);
                        candidate.probe.send_v2(sock, candidate.addr, local, peer_ip, &p.shared, now);
                    }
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
                    if let Some(to) = p.active_direct(now)
                        && let Some(sock) = self.socket_for(to)
                    {
                        let _ = sock.send_to(&buf[..n], to);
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
            mark_underlay(&v4, v6.as_ref(), fwmark)?;
        }
        let port = v4.local_addr().map_err(bind)?.port();
        let session = warren_proto::codec::hex_encode(&state::random_bytes::<16>()?);
        let inner = Arc::new(Mutex::new(Transport {
            v4,
            v6,
            fwmark,
            allow_wan_roaming: true,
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
        mark_underlay(&t.v4, t.v6.as_ref(), mark)?;
        t.fwmark = mark;
        let _ = self.wake.send(&[0]);
        Ok(())
    }

    /// Controls whether non-LAN (WAN) direct probing and roaming are permitted.
    /// Disabled on non-Linux hosts while an exit node is active to prevent routing loops.
    pub fn set_allow_wan_roaming(&self, allow: bool) {
        let mut t = self.lock();
        t.allow_wan_roaming = allow;
        if !allow {
            for peer in t.peers.values_mut() {
                if peer.configured.is_some_and(|ep| !relay::is_lan_endpoint(ep)) {
                    peer.configured = None;
                    peer.configured_probe = mesh_probe::Probe::default();
                }
                if peer.roamed.is_some_and(|ep| !relay::is_lan_endpoint(ep)) {
                    peer.roamed = None;
                    peer.roamed_probe = mesh_probe::Probe::default();
                }
                peer.candidates.retain(|c| relay::is_lan_endpoint(c.addr));
            }
        }
        let _ = self.wake.send(&[0]);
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
            let path = if peer.active_direct(now).is_some() { "direct" } else { "relay" };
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
        let server = canonical(server);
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
        for Target { ip, public, shared, keepalive, direct, allowed_ips } in peers {
            let configured = direct.map(canonical).filter(|&ep| self.allow_wan_roaming || relay::is_lan_endpoint(ep));
            let p = match self.peers.entry(*ip) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(Peer::new(*public, *shared, Arc::new(socket("127.0.0.1:0")?), configured))
                }
                std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
            };
            if p.public != *public || p.shared != *shared {
                p.public = *public;
                p.shared = *shared;
                p.configured = configured;
                p.reset_direct();
            } else if p.configured != configured {
                if configured.is_some() && p.roamed == configured {
                    p.configured_probe = std::mem::take(&mut p.roamed_probe);
                    p.roamed = None;
                } else {
                    p.configured_probe = mesh_probe::Probe::default();
                }
                p.configured = configured;
                p.candidates.retain(|c| Some(c.addr) != configured);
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
        let peer = Peer::new([3; 32], [8; 32], Arc::new(local), None);
        let mut transport = Transport {
            v4: socket("127.0.0.1:0").unwrap(),
            v6: None,
            fwmark: 0,
            allow_wan_roaming: true,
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
        let update = |peers: &[(Ipv4Addr, Option<SocketAddr>)]| {
            let targets: Vec<_> = peers
                .iter()
                .map(|&(ip, direct)| Target {
                    ip,
                    direct,
                    public: [3; 32],
                    shared: [8; 32],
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
        assert_eq!(endpoint, update(&[(other, Some(lan.local_addr().unwrap()))]).unwrap());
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
            Target {
                ip: gw1,
                public: [3; 32],
                shared: [8; 32],
                keepalive: 0,
                direct: None,
                allowed_ips: gw1_ips.clone(),
            },
            Target {
                ip: gw2,
                public: [4; 32],
                shared: [9; 32],
                keepalive: 10,
                direct: None,
                allowed_ips: gw2_ips.clone(),
            },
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
            shared: [8; 32],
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

    fn make_transport(
        local_ip: Ipv4Addr,
        server: SocketAddr,
        peers: Vec<(Ipv4Addr, Key, [u8; 32], Option<SocketAddr>)>,
    ) -> (Transport, UdpSocket, BTreeMap<Ipv4Addr, SocketAddr>) {
        let wg = UdpSocket::bind("127.0.0.1:0").unwrap();
        wg.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut t = Transport {
            v4: socket("127.0.0.1:0").unwrap(),
            v6: socket("[::1]:0").ok(),
            fwmark: 0,
            allow_wan_roaming: true,
            session: None,
            peers: BTreeMap::new(),
            proof: None,
            lease: Lease::from_poll_start(),
            timer: None,
            mesh: None,
            stop: false,
        };
        let targets: Vec<_> = peers
            .into_iter()
            .map(|(ip, public, shared, direct)| Target {
                ip,
                public,
                shared,
                keepalive: 0,
                direct,
                allowed_ips: vec![AllowedIp { addr: ip.into(), cidr: 32 }],
            })
            .collect();
        let set = t.configure(local_ip, wg.local_addr().unwrap().port(), server, [7; 32], &targets).unwrap();
        let endpoints = targets.iter().zip(set.peers).map(|(tg, ps)| (tg.ip, ps.endpoint.unwrap())).collect();
        (t, wg, endpoints)
    }

    #[test]
    fn probe_v2_roaming_replay_immunity_and_peer_roam_dedup() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_a = Ipv4Addr::new(10, 77, 0, 3);
        let peer_b = Ipv4Addr::new(10, 77, 0, 4);
        let shared_a = [0x42; 32];
        let shared_b = [0x43; 32];
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut t, wg, _) = make_transport(
            local_ip,
            server.local_addr().unwrap(),
            vec![(peer_a, [3; 32], shared_a, None), (peer_b, [4; 32], shared_b, None)],
        );
        let now = Instant::now();

        // Peer A initiates Probe v2 from a NAT-mapped socket (no configured endpoint on our side).
        let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock_a.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let addr_a = sock_a.local_addr().unwrap();

        // Invalid MAC must be dropped silently with no candidate recorded.
        let mut bad_req = mesh_probe::build_v2_request(peer_a, local_ip, &shared_a, &[1; 16]);
        bad_req[36] ^= 1;
        t.incoming(addr_a, &bad_req, now);
        assert!(t.peers[&peer_a].candidates.is_empty());

        // Valid Probe v2 Request from A -> sends Reply 4 AND an immediate reverse Probe v2 Request.
        let req_a = mesh_probe::build_v2_request(peer_a, local_ip, &shared_a, &[9; 16]);
        t.incoming(addr_a, &req_a, now);
        assert_eq!(t.peers[&peer_a].candidates.len(), 1);
        assert_eq!(t.peers[&peer_a].candidates[0].addr, addr_a);
        assert!(t.peers[&peer_a].roamed.is_none(), "unproven candidate must not become roamed yet");

        let mut buf = [0u8; 64];
        let (n1, _) = sock_a.recv_from(&mut buf).unwrap();
        assert_eq!((n1, buf[0]), (mesh_probe::V2_REPLY_LEN, mesh_probe::V2_REPLY));
        assert_eq!(&buf[1..5], &local_ip.octets());
        assert_eq!(&buf[5..21], &relay::direct_proof(&shared_a, peer_a, local_ip, &[9; 16]));

        let (n2, _) = sock_a.recv_from(&mut buf).unwrap();
        assert_eq!((n2, buf[0]), (mesh_probe::V2_REQ_LEN, mesh_probe::V2_REQ));
        let challenge_nonce: [u8; 16] = buf[5..21].try_into().unwrap();
        assert_eq!(&buf[21..37], &relay::direct_request_mac(&shared_a, local_ip, peer_a, &challenge_nonce));

        // First WG packet arriving from fresh candidate before Reply 4 is still delivered to WG.
        let mut wg_pkt = [0u8; 32];
        wg_pkt[0] = 4;
        wg_pkt[4] = 0xab;
        t.incoming(addr_a, &wg_pkt, now);
        let (nw, _) = wg.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..nw], &wg_pkt);

        // Peer A answers our challenge -> candidate promotes to roamed and becomes active direct!
        let reply_a = mesh_probe::build_v2_reply(peer_a, local_ip, &shared_a, &challenge_nonce);
        t.incoming(addr_a, &reply_a, now);
        assert_eq!(t.peers[&peer_a].roamed, Some(addr_a));
        assert!(t.peers[&peer_a].candidates.is_empty());
        assert_eq!(t.peers[&peer_a].active_direct(now), Some(addr_a));

        // Replay attack: attacker replays Peer A's valid Request 3 from spoofed sources C and D.
        let spoof_c = UdpSocket::bind("127.0.0.1:0").unwrap();
        spoof_c.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let spoof_d = UdpSocket::bind("127.0.0.1:0").unwrap();
        spoof_d.set_read_timeout(Some(Duration::from_millis(100))).unwrap();

        // First spoofed request inserts candidate C and sends initial probe; roamed stays at addr_a.
        t.incoming(spoof_c.local_addr().unwrap(), &req_a, now + Duration::from_millis(100));
        assert_eq!(t.peers[&peer_a].roamed, Some(addr_a), "replay must never hijack roamed");
        assert_eq!(t.peers[&peer_a].active_direct(now + Duration::from_millis(100)), Some(addr_a));
        let (nr1, _) = spoof_c.recv_from(&mut buf).unwrap();
        assert_eq!((nr1, buf[0]), (mesh_probe::V2_REPLY_LEN, mesh_probe::V2_REPLY));
        let (np1, _) = spoof_c.recv_from(&mut buf).unwrap();
        assert_eq!((np1, buf[0]), (mesh_probe::V2_REQ_LEN, mesh_probe::V2_REQ));

        // Repeated request from the same candidate within PROBE_INTERVAL is rate-limited.
        t.incoming(spoof_c.local_addr().unwrap(), &req_a, now + Duration::from_millis(200));
        let (nr2, _) = spoof_c.recv_from(&mut buf).unwrap();
        assert_eq!((nr2, buf[0]), (mesh_probe::V2_REPLY_LEN, mesh_probe::V2_REPLY));
        assert!(spoof_c.recv_from(&mut buf).is_err(), "duplicate candidate probe must be rate-limited");

        // Alternating spoofed source D after PROBE_INTERVAL still cannot promote without solving fresh nonce.
        let t_later = now + PROBE_INTERVAL;
        t.incoming(spoof_d.local_addr().unwrap(), &req_a, t_later);
        assert_eq!(t.peers[&peer_a].roamed, Some(addr_a));
        let bogus_reply = mesh_probe::build_v2_reply(peer_a, local_ip, &[0xff; 32], &[0; 16]);
        t.incoming(spoof_d.local_addr().unwrap(), &bogus_reply, t_later);
        assert_eq!(t.peers[&peer_a].roamed, Some(addr_a));

        // If Peer B later proves ownership of addr_a (e.g. NAT port reuse), Peer A's roamed is cleared!
        let req_b = mesh_probe::build_v2_request(peer_b, local_ip, &shared_b, &[5; 16]);
        t.incoming(addr_a, &req_b, t_later);
        let (_, _) = sock_a.recv_from(&mut buf).unwrap(); // Reply 4
        let (n_b_req, _) = sock_a.recv_from(&mut buf).unwrap();
        assert_eq!((n_b_req, buf[0]), (mesh_probe::V2_REQ_LEN, mesh_probe::V2_REQ));
        let b_nonce: [u8; 16] = buf[5..21].try_into().unwrap();
        let reply_b = mesh_probe::build_v2_reply(peer_b, local_ip, &shared_b, &b_nonce);
        t.incoming(addr_a, &reply_b, t_later);
        assert_eq!(t.peers[&peer_b].roamed, Some(addr_a));
        assert!(t.peers[&peer_a].roamed.is_none(), "other peer's duplicate roamed addr must be cleared");

        // Roamed slot expires after ROAM_TTL.
        t.timers(t_later + ROAM_TTL);
        assert!(t.peers[&peer_b].roamed.is_none());
    }

    #[test]
    fn replayed_request_from_spoofed_source_does_not_clobber_inflight_candidate() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_a = Ipv4Addr::new(10, 77, 0, 3);
        let shared_a = [0x42; 32];
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut t, wg, _) =
            make_transport(local_ip, server.local_addr().unwrap(), vec![(peer_a, [3; 32], shared_a, None)]);
        let now = Instant::now();

        let legit = UdpSocket::bind("127.0.0.1:0").unwrap();
        legit.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let legit_addr = legit.local_addr().unwrap();

        // Legitimate peer initiates roaming from its new NAT mapping.
        let req_a = mesh_probe::build_v2_request(peer_a, local_ip, &shared_a, &[0x11; 16]);
        t.incoming(legit_addr, &req_a, now);

        let mut buf = [0u8; 64];
        let (reply_len, _) = legit.recv_from(&mut buf).unwrap();
        assert_eq!((reply_len, buf[0]), (mesh_probe::V2_REPLY_LEN, mesh_probe::V2_REPLY));
        let (challenge_len, _) = legit.recv_from(&mut buf).unwrap();
        assert_eq!((challenge_len, buf[0]), (mesh_probe::V2_REQ_LEN, mesh_probe::V2_REQ));
        let legit_nonce: [u8; 16] = buf[5..21].try_into().unwrap();

        // Before the legitimate Reply 4 arrives, an attacker replays req_a from 5 distinct spoofed sources.
        let spoofs: Vec<_> = (0..5).map(|_| UdpSocket::bind("127.0.0.1:0").unwrap()).collect();
        for (i, spoof) in spoofs.iter().enumerate() {
            t.incoming(spoof.local_addr().unwrap(), &req_a, now + Duration::from_millis(10 * (i as u64 + 1)));
        }

        // Bounded candidate set stays capped at MAX_CANDIDATES and retains the in-flight legitimate candidate.
        assert_eq!(t.peers[&peer_a].candidates.len(), MAX_CANDIDATES);
        assert!(t.peers[&peer_a].candidates.iter().any(|c| c.addr == legit_addr));
        assert!(!t.peers[&peer_a].candidates.iter().any(|c| c.addr == spoofs[4].local_addr().unwrap()));

        // WireGuard packet from the legitimate candidate is still accepted while in-flight.
        let mut wg_pkt = [0u8; 32];
        wg_pkt[0] = 4;
        wg_pkt[5] = 0xcd;
        t.incoming(legit_addr, &wg_pkt, now + Duration::from_millis(60));
        let (nw, _) = wg.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..nw], &wg_pkt);

        // Legitimate Reply 4 arrives and promotes legit_addr to roamed, clearing all spoofed candidates.
        let reply = mesh_probe::build_v2_reply(peer_a, local_ip, &shared_a, &legit_nonce);
        t.incoming(legit_addr, &reply, now + Duration::from_millis(70));
        assert_eq!(t.peers[&peer_a].roamed, Some(legit_addr));
        assert_eq!(t.peers[&peer_a].active_direct(now + Duration::from_millis(70)), Some(legit_addr));
        assert!(t.peers[&peer_a].candidates.is_empty());
    }

    #[test]
    fn probe_v1_backwards_compatibility_only_accepts_configured_endpoint() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_ip = Ipv4Addr::new(10, 77, 0, 3);
        let shared = [0x55; 32];
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let legacy = UdpSocket::bind("127.0.0.1:0").unwrap();
        legacy.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let stray = UdpSocket::bind("127.0.0.1:0").unwrap();
        stray.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let (mut t, _, _) = make_transport(
            local_ip,
            server.local_addr().unwrap(),
            vec![(peer_ip, [3; 32], shared, Some(legacy.local_addr().unwrap()))],
        );
        let now = Instant::now();

        // Stray source sending v1 request is ignored.
        let mut req = [mesh_probe::V1_REQ; mesh_probe::V1_LEN];
        req[1..].copy_from_slice(&[0xaa; 16]);
        t.incoming(stray.local_addr().unwrap(), &req, now);
        let mut buf = [0u8; 64];
        assert!(stray.recv_from(&mut buf).is_err());

        // Configured peer sending v1 request receives v1 reply.
        t.incoming(legacy.local_addr().unwrap(), &req, now);
        let (n, _) = legacy.recv_from(&mut buf).unwrap();
        assert_eq!((n, buf[0]), (mesh_probe::V1_LEN, mesh_probe::V1_REPLY));
        assert_eq!(&buf[1..17], &relay::direct_proof(&shared, peer_ip, local_ip, &[0xaa; 16]));

        // Sending v1 probe and receiving v1 reply marks configured endpoint alive.
        t.peers.get_mut(&peer_ip).unwrap().configured_probe.send_v1(&t.v4, legacy.local_addr().unwrap(), now);
        let (n, _) = legacy.recv_from(&mut buf).unwrap();
        assert_eq!((n, buf[0]), (mesh_probe::V1_LEN, mesh_probe::V1_REQ));
        let reply = mesh_probe::build_v1_reply(peer_ip, local_ip, &shared, &buf[1..17]);
        t.incoming(legacy.local_addr().unwrap(), &reply, now);
        assert_eq!(t.peers[&peer_ip].active_direct(now), Some(legacy.local_addr().unwrap()));
    }

    #[test]
    fn ipv6_direct_path_uses_v6_socket_for_probes_and_wireguard() {
        let Ok(peer_v6) = UdpSocket::bind("[::1]:0") else { return };
        peer_v6.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_ip = Ipv4Addr::new(10, 77, 0, 3);
        let shared = [0x66; 32];
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut t, wg, endpoints) = make_transport(
            local_ip,
            server.local_addr().unwrap(),
            vec![(peer_ip, [3; 32], shared, Some(peer_v6.local_addr().unwrap()))],
        );
        if t.v6.is_none() {
            return;
        }
        let now = Instant::now();
        t.timers(now);

        let mut buf = [0u8; 64];
        let (n, from_v6) = peer_v6.recv_from(&mut buf).unwrap();
        assert!(from_v6.is_ipv6());
        assert_eq!((n, buf[0]), (mesh_probe::V2_REQ_LEN, mesh_probe::V2_REQ));
        let reply = mesh_probe::build_v2_reply(peer_ip, local_ip, &shared, &buf[5..21]);
        t.incoming(peer_v6.local_addr().unwrap(), &reply, now);
        assert_eq!(t.peers[&peer_ip].active_direct(now), Some(peer_v6.local_addr().unwrap()));

        // Outbound WG packet from local loopback peer socket is sent directly via v6 socket.
        let mut wg_pkt = [0u8; 32];
        wg_pkt[0] = 4;
        wg_pkt[8] = 0x5a;
        let (_writer, wake) = UnixDatagram::pair().unwrap();
        let mut poll = PollSet::default();
        poll.prepare(&t, &wake);
        wg.send_to(&wg_pkt, endpoints[&peer_ip]).unwrap();
        assert!(poll.wait(1000), "peer loopback socket should become readable");
        poll.drain(&mut t, &wake);
        let (n, from_v6) = peer_v6.recv_from(&mut buf).unwrap();
        assert!(from_v6.is_ipv6());
        assert_eq!(&buf[..n], &wg_pkt);
    }

    #[test]
    fn disabling_wan_roaming_blocks_wan_probes_and_clears_existing_wan_state() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_ip = Ipv4Addr::new(10, 77, 0, 3);
        let shared = [0x77; 32];
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").unwrap();
        remote.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let proxy = Proxy::start().unwrap();
        let wg = UdpSocket::bind("127.0.0.1:0").unwrap();
        {
            let mut t = proxy.lock();
            t.configure(
                local_ip,
                wg.local_addr().unwrap().port(),
                server.local_addr().unwrap(),
                [7; 32],
                &[Target {
                    ip: peer_ip,
                    public: [3; 32],
                    shared,
                    keepalive: 0,
                    direct: Some("203.0.113.5:51821".parse().unwrap()),
                    allowed_ips: vec![AllowedIp { addr: peer_ip.into(), cidr: 32 }],
                }],
            )
            .unwrap();
            t.authorize(Lease::from_poll_start(), true).unwrap();
        }

        // Turning off WAN roaming clears existing non-LAN configured endpoint and rejects non-LAN Probe v2.
        proxy.set_allow_wan_roaming(false);
        {
            let mut t = proxy.lock();
            assert!(t.peers[&peer_ip].configured.is_none());
            let req = mesh_probe::build_v2_request(peer_ip, local_ip, &shared, &[2; 16]);
            t.incoming(remote.local_addr().unwrap(), &req, Instant::now());
            assert!(t.peers[&peer_ip].candidates.is_empty());
        }
        let mut buf = [0u8; 64];
        assert!(remote.recv_from(&mut buf).is_err());
    }
}
