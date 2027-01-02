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
const DISCOVERY_WINDOW: Duration = Duration::from_secs(20);
const TRAFFIC_PROBE_WINDOW: Duration = Duration::from_secs(30);
const REGISTER_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const REGISTER_CONFIRMED_INTERVAL: Duration = Duration::from_secs(25);
const REGISTER_NO_PEERS_INTERVAL: Duration = Duration::from_secs(45);
const EXPIRE_RETRY_INTERVAL: Duration = Duration::from_millis(100);
const FALLBACK_LEASE_TICK: Duration = Duration::from_millis(100);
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
    discovery_until: Option<Instant>,
    last_traffic: Option<Instant>,
    last_probe: Option<Instant>,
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
            discovery_until: None,
            last_traffic: None,
            last_probe: None,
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

    fn has_probe_target(&self, now: Instant, allow_wan: bool) -> bool {
        self.shared != [0; 32]
            && (self.configured.is_some_and(|ep| allow_wan || relay::is_lan_endpoint(ep))
                || self.roamed.is_some_and(|ep| allow_wan || relay::is_lan_endpoint(ep))
                || self.candidates.iter().any(|c| {
                    now.duration_since(c.seen) < CANDIDATE_TTL && (allow_wan || relay::is_lan_endpoint(c.addr))
                }))
    }

    fn needs_probe(&self, now: Instant, allow_wan: bool) -> bool {
        self.has_probe_target(now, allow_wan)
            && (self.discovery_until.is_some_and(|until| now < until)
                || self.last_traffic.is_some_and(|t| now.duration_since(t) < TRAFFIC_PROBE_WINDOW)
                || self.candidates.iter().any(|c| {
                    now.duration_since(c.seen) < CANDIDATE_TTL && (allow_wan || relay::is_lan_endpoint(c.addr))
                }))
    }

    fn reset_direct(&mut self) {
        self.configured_probe = mesh_probe::Probe::default();
        self.roamed = None;
        self.roamed_probe = mesh_probe::Probe::default();
        self.candidates.clear();
        self.discovery_until = None;
        self.last_traffic = None;
        self.last_probe = None;
    }
}

fn probe_peer(
    peer: &mut Peer,
    peer_ip: Ipv4Addr,
    local: Ipv4Addr,
    v4: &UdpSocket,
    v6: Option<&UdpSocket>,
    allow_wan: bool,
    now: Instant,
) {
    if peer.shared == [0; 32] {
        return;
    }
    let roamed_alive = peer.roamed.is_some() && peer.roamed_probe.alive(now);
    if let Some(ep) = peer.configured
        && (!roamed_alive || relay::is_lan_endpoint(ep))
        && (allow_wan || relay::is_lan_endpoint(ep))
        && let Some(sock) = socket_for_pair(v4, v6, ep)
    {
        if relay::is_lan_endpoint(ep) {
            peer.configured_probe.send_lan(sock, ep, local, peer_ip, &peer.shared, now);
        } else {
            peer.configured_probe.send_v2(sock, ep, local, peer_ip, &peer.shared, now);
        }
    }
    if let Some(ep) = peer.roamed
        && (allow_wan || relay::is_lan_endpoint(ep))
        && let Some(sock) = socket_for_pair(v4, v6, ep)
    {
        peer.roamed_probe.send_v2(sock, ep, local, peer_ip, &peer.shared, now);
    }
    for candidate in &mut peer.candidates {
        if (allow_wan || relay::is_lan_endpoint(candidate.addr))
            && let Some(sock) = socket_for_pair(v4, v6, candidate.addr)
        {
            candidate.last_probe = Some(now);
            candidate.probe.send_v2(sock, candidate.addr, local, peer_ip, &peer.shared, now);
        }
    }
}

fn duration_to_poll_ms(wait: Duration) -> i32 {
    if wait.is_zero() {
        return 0;
    }
    let millis = wait.as_millis().saturating_add(u128::from(wait.subsec_nanos() % 1_000_000 != 0));
    i32::try_from(millis.max(1)).unwrap_or(i32::MAX)
}

struct Session {
    ip: Ipv4Addr,
    server: SocketAddr,
    key: [u8; 32],
    counter: u64,
    received: Window,
    register: Option<Instant>,
    confirmed: bool,
}

impl Session {
    fn retarget(&mut self, server: SocketAddr) {
        let server = canonical(server);
        if self.server != server {
            self.server = server;
            self.confirmed = false;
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

    fn register_interval(&self) -> Duration {
        let confirmed = self.session.as_ref().is_some_and(|s| s.confirmed);
        if !confirmed {
            REGISTER_RETRY_INTERVAL
        } else if self.peers.is_empty() {
            REGISTER_NO_PEERS_INTERVAL
        } else {
            REGISTER_CONFIRMED_INTERVAL
        }
    }

    fn needs_expire(&self) -> bool {
        !self.live()
            && (self.mesh.as_ref().is_some_and(|m| m.installed) || self.session.as_ref().is_some_and(|s| s.confirmed))
    }

    fn next_deadline(&self, now: Instant) -> Option<Instant> {
        if !self.active() {
            return None;
        }
        let interval = self.register_interval();
        let mut deadline = self.session.as_ref().map(|s| s.register.map_or(now, |t| t + interval));
        let mut consider = |next: Instant| {
            deadline = Some(deadline.map_or(next, |cur| cur.min(next)));
        };
        if self.live() {
            let probe_due = self.proof.map_or(now, |t| (t + PROBE_INTERVAL).max(now));
            if self.peers.values().any(|p| p.needs_probe(probe_due, self.allow_wan_roaming)) {
                consider(probe_due);
            }
            for peer in self.peers.values() {
                for candidate in &peer.candidates {
                    consider(candidate.seen + CANDIDATE_TTL);
                }
                if peer.roamed.is_some() {
                    consider(peer.roamed_probe.expiry(ROAM_TTL).unwrap_or(now));
                }
            }
        }
        deadline
    }

    fn poll_timeout(&self, now: Instant, expire_failed: bool) -> i32 {
        if expire_failed {
            return duration_to_poll_ms(EXPIRE_RETRY_INTERVAL);
        }
        if self.needs_expire() {
            return 0;
        }
        let remaining = self.lease.remaining();
        let deadline_wait = self.next_deadline(now).map(|d| d.saturating_duration_since(now));
        let mut wait = match (remaining.is_zero(), deadline_wait) {
            (false, Some(d)) => Some(remaining.min(d)),
            (false, None) => Some(remaining),
            (true, d) => d,
        };
        if !remaining.is_zero() && self.timer.is_none() {
            wait = Some(wait.map_or(FALLBACK_LEASE_TICK, |d| d.min(FALLBACK_LEASE_TICK)));
        }
        wait.map_or(-1, duration_to_poll_ms)
    }

    fn note_peer_traffic(&mut self, peer_ip: Ipv4Addr, now: Instant) {
        let allow_wan = self.allow_wan_roaming;
        let live = self.live();
        let local = self.session.as_ref().map(|s| s.ip);
        let Some(peer) = self.peers.get_mut(&peer_ip) else { return };
        peer.candidates.retain(|c| now.duration_since(c.seen) < CANDIDATE_TTL);
        if peer.roamed.is_some() && !peer.roamed_probe.recently_heard(now, ROAM_TTL) {
            peer.roamed = None;
            peer.roamed_probe = mesh_probe::Probe::default();
        }
        let was_probing = peer.needs_probe(now, allow_wan);
        peer.last_traffic = Some(now);
        if live
            && !was_probing
            && let Some(local) = local
            && peer.has_probe_target(now, allow_wan)
            && peer.last_probe.is_none_or(|t| now.duration_since(t) >= PROBE_INTERVAL)
        {
            probe_peer(peer, peer_ip, local, &self.v4, self.v6.as_ref(), allow_wan, now);
            peer.last_probe = Some(now);
            if self.proof.is_none_or(|t| now.duration_since(t) >= PROBE_INTERVAL) {
                self.proof = Some(now);
            }
        }
    }

    fn expire(&mut self) -> Result<()> {
        if !self.live() {
            if let Some(mesh) = self.mesh.as_mut().filter(|m| m.installed) {
                mesh.withdraw()?;
                self.proof = None;
                for peer in self.peers.values_mut() {
                    peer.reset_direct();
                }
                if let Some(s) = &mut self.session {
                    s.confirmed = false;
                    s.register = None;
                }
            } else if let Some(s) = self.session.as_mut().filter(|s| s.confirmed) {
                s.confirmed = false;
                s.register = None;
                self.proof = None;
                for peer in self.peers.values_mut() {
                    peer.reset_direct();
                }
            }
        }
        Ok(())
    }

    fn authorize(&mut self, lease: Lease, changed: bool) -> Result<()> {
        self.authorize_inner(lease, changed, self.live(), Instant::now())
    }

    fn authorize_inner(&mut self, lease: Lease, changed: bool, was_live: bool, now: Instant) -> Result<()> {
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
        if !was_live && self.live() {
            self.proof = None;
            for peer in self.peers.values_mut() {
                peer.discovery_until = Some(now + DISCOVERY_WINDOW);
            }
        }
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
                s.confirmed = true;
                self.send(h.dst, &[], Some(h.seq));
            } else if s.received.accept(h.seq) {
                s.confirmed = true;
                if let Some(peer) = self.peers.get(&h.src) {
                    let _ = peer.local.send(&packet[HEADER..]);
                    self.note_peer_traffic(h.src, now);
                }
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
        if peer.roamed.is_some() && !peer.roamed_probe.recently_heard(now, ROAM_TTL) {
            peer.roamed = None;
            peer.roamed_probe = mesh_probe::Probe::default();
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
            if peer.roamed.is_some() && !peer.roamed_probe.recently_heard(now, ROAM_TTL) {
                peer.roamed = None;
                peer.roamed_probe = mesh_probe::Probe::default();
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

    fn incoming_wireguard(&mut self, addr: SocketAddr, packet: &[u8], now: Instant) {
        if !self.allow_wan_roaming && !relay::is_lan_endpoint(addr) {
            return;
        }
        let matched = self
            .peers
            .iter()
            .find(|(_, p)| {
                (p.configured == Some(addr) && p.configured_probe.alive(now))
                    || (p.roamed == Some(addr) && p.roamed_probe.alive(now))
            })
            .or_else(|| self.peers.iter().find(|(_, p)| p.configured == Some(addr)))
            .or_else(|| {
                self.peers.iter().find(|(_, p)| p.roamed == Some(addr) && p.roamed_probe.recently_heard(now, ROAM_TTL))
            })
            .or_else(|| {
                self.peers.iter().find(|(_, p)| {
                    p.candidates.iter().any(|c| c.addr == addr && now.duration_since(c.seen) < CANDIDATE_TTL)
                })
            });
        if let Some((&peer_ip, peer)) = matched {
            let _ = peer.local.send(packet);
            self.note_peer_traffic(peer_ip, now);
        }
    }

    fn timers(&mut self, now: Instant) {
        if !self.active() {
            return;
        }
        let interval = self.register_interval();
        if let Some(s) = &mut self.session
            && s.register.is_none_or(|t| now.duration_since(t) >= interval)
        {
            s.register = Some(now);
            self.send(Ipv4Addr::UNSPECIFIED, &[], None);
        }
        if !self.live() {
            return;
        }
        for peer in self.peers.values_mut() {
            peer.candidates.retain(|c| now.duration_since(c.seen) < CANDIDATE_TTL);
            if peer.roamed.is_some() && !peer.roamed_probe.recently_heard(now, ROAM_TTL) {
                peer.roamed = None;
                peer.roamed_probe = mesh_probe::Probe::default();
            }
        }
        let allow_wan = self.allow_wan_roaming;
        if !self.peers.values().any(|p| p.needs_probe(now, allow_wan)) {
            self.proof = None;
            return;
        }
        if self.proof.is_none_or(|t| now.duration_since(t) >= PROBE_INTERVAL) {
            self.proof = Some(now);
            let Some(local) = self.session.as_ref().map(|s| s.ip) else { return };
            for (&peer_ip, p) in &mut self.peers {
                if !p.needs_probe(now, allow_wan) {
                    continue;
                }
                if p.last_probe.is_some_and(|t| now.duration_since(t) < PROBE_INTERVAL / 2) {
                    continue;
                }
                probe_peer(p, peer_ip, local, &self.v4, self.v6.as_ref(), allow_wan, now);
                p.last_probe = Some(now);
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
                    self.note_peer_traffic(*ip, now);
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
            let expire_failed = if let Err(error) = t.expire() {
                log!(Error, "cannot withdraw expired mesh keys; retrying", error = error);
                true
            } else {
                false
            };
            if ready {
                poll.drain(&mut t, wake);
            }
            let now = Instant::now();
            t.timers(now);
            timeout = t.poll_timeout(now, expire_failed);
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
        if let Some(s) = &mut t.session {
            s.confirmed = false;
            s.register = None;
        }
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
        if let Err(err) = t.expire() {
            let _ = self.wake.send(&[0]);
            return Err(err);
        }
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
        let before = t.peers.len();
        t.peers.retain(|_, p| keys.contains(&p.public));
        if t.peers.len() != before {
            let _ = self.wake.send(&[0]);
        }
        Ok(keys)
    }

    pub fn clear(&self) -> Result<()> {
        self.clear_with(Transport::expire)
    }

    fn clear_with(&self, expire: impl FnOnce(&mut Transport) -> Result<()>) -> Result<()> {
        let mut t = self.lock();
        t.lease = Lease::default();
        if let Err(err) = expire(&mut t) {
            let _ = self.wake.send(&[0]);
            return Err(err);
        }
        t.mesh = None;
        t.peers.clear();
        t.proof = None;
        if let Some(s) = &mut t.session {
            s.confirmed = false;
            s.register = None;
        }
        let _ = self.wake.send(&[0]);
        Ok(())
    }

    pub fn with_installed<T>(&self, check: impl FnOnce(&[PeerSet]) -> T) -> T {
        let t = self.lock();
        check(t.mesh.as_ref().filter(|m| m.installed).map_or(&[], |m| &m.authorized.peers))
    }

    pub fn commit(&self, config: MeshConfig, lease: Lease) -> Result<()> {
        let MeshConfig { link, ip, wg_port, server, key, targets } = config;
        self.commit_with(
            lease,
            |t| t.configure(ip, wg_port, server, key, &targets),
            |authorized, installed| MeshKeys { link, authorized, installed },
        )
    }

    fn commit_with(
        &self,
        lease: Lease,
        configure: impl FnOnce(&mut Transport) -> io::Result<DeviceSet>,
        mesh_keys: impl FnOnce(DeviceSet, bool) -> MeshKeys,
    ) -> Result<()> {
        let mut t = self.lock();
        let was_live = t.live();
        t.lease = Lease::default();
        let installed = t.mesh.as_ref().is_some_and(|m| m.installed);
        let authorized = match configure(&mut t).map_err(Error::io("configuring peer transport")) {
            Ok(authorized) => authorized,
            Err(err) => {
                let _ = self.wake.send(&[0]);
                return Err(err);
            }
        };
        t.mesh = Some(mesh_keys(authorized, installed));
        let result = t.authorize_inner(lease, true, was_live, Instant::now());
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
        self.configure_at(ip, wg_port, server, key, peers, Instant::now())
    }

    fn configure_at(
        &mut self,
        ip: Ipv4Addr,
        wg_port: u16,
        server: SocketAddr,
        key: [u8; 32],
        peers: &[Target],
        now: Instant,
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
            self.session = Some(Session {
                ip,
                server,
                key,
                counter: 0,
                received: Window::default(),
                register: None,
                confirmed: false,
            });
        }
        let wanted: BTreeSet<_> = peers.iter().map(|p| p.ip).collect();
        self.peers.retain(|ip, _| wanted.contains(ip));
        let mut authorized = DeviceSet::default();
        for Target { ip, public, shared, keepalive, direct, allowed_ips } in peers {
            let configured = direct.map(canonical).filter(|&ep| self.allow_wan_roaming || relay::is_lan_endpoint(ep));
            let p = match self.peers.entry(*ip) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    let mut peer = Peer::new(*public, *shared, Arc::new(socket("127.0.0.1:0")?), configured);
                    peer.discovery_until = Some(now + DISCOVERY_WINDOW);
                    slot.insert(peer)
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    let p = slot.into_mut();
                    if p.public != *public || p.shared != *shared {
                        p.public = *public;
                        p.shared = *shared;
                        p.configured = configured;
                        p.reset_direct();
                        p.discovery_until = Some(now + DISCOVERY_WINDOW);
                    } else if p.configured != configured {
                        if configured.is_some() && p.roamed == configured {
                            p.configured_probe = std::mem::take(&mut p.roamed_probe);
                            p.roamed = None;
                        } else {
                            p.configured_probe = mesh_probe::Probe::default();
                        }
                        p.configured = configured;
                        p.candidates.retain(|c| Some(c.addr) != configured);
                        if configured.is_some() {
                            p.discovery_until = Some(now + DISCOVERY_WINDOW);
                        }
                    }
                    p
                }
            };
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

    fn drain_packets(sock: &UdpSocket) -> usize {
        sock.set_nonblocking(true).unwrap();
        let mut buf = [0u8; MAX_FRAME];
        let mut count = 0;
        while sock.recv_from(&mut buf).is_ok() {
            count += 1;
        }
        count
    }

    fn recv_expected(sock: &UdpSocket, label: &str) -> usize {
        sock.set_nonblocking(false).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut buf = [0u8; MAX_FRAME];
        let (n, _) = sock.recv_from(&mut buf).unwrap_or_else(|e| panic!("expected {label} packet: {e}"));
        assert!(n > 0);
        1 + drain_packets(sock)
    }

    fn simulate_timeline(
        t: &mut Transport,
        server: &UdpSocket,
        direct: Option<&UdpSocket>,
        start: Instant,
        duration: Duration,
    ) -> (usize, usize, usize) {
        let end = start + duration;
        let mut now = start;
        let mut wakeups = 0usize;
        let mut registers = 0usize;
        let mut probes = 0usize;
        loop {
            let prev_reg = t.session.as_ref().and_then(|s| s.register);
            let prev_proof = t.proof;
            t.timers(now);
            let cur_reg = t.session.as_ref().and_then(|s| s.register);
            let cur_proof = t.proof;
            registers += if cur_reg.is_some() && cur_reg != prev_reg {
                recv_expected(server, "register")
            } else {
                drain_packets(server)
            };
            if let Some(d) = direct {
                probes += if cur_proof.is_some() && cur_proof != prev_proof {
                    recv_expected(d, "probe")
                } else {
                    drain_packets(d)
                };
            }
            let Some(next) = t.next_deadline(now) else { break };
            if next >= end {
                break;
            }
            assert!(next > now, "deadline must strictly advance to avoid busy spin");
            now = next;
            wakeups += 1;
        }
        (wakeups, registers, probes)
    }

    #[test]
    fn register_cadence_confirmation_and_resets() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_ip = Ipv4Addr::new(10, 77, 0, 3);
        let key = [7; 32];
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let other_server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut t, _wg, _) =
            make_transport(local_ip, server.local_addr().unwrap(), vec![(peer_ip, [3; 32], [8; 32], None)]);
        t.timer = Some(timer::Timer::open().unwrap());
        let t0 = Instant::now();

        // Unconfirmed session retries every 5s (12 registers in 60s).
        let (unconf_wakeups, unconf_regs, _) = simulate_timeline(&mut t, &server, None, t0, Duration::from_secs(60));
        assert_eq!(unconf_regs, 12);
        assert_eq!(unconf_wakeups, 11);
        assert_eq!(t.poll_timeout(t0 + Duration::from_secs(55), false), 5_000);

        // Confirmation via server challenge drops cadence to 25s with idle peers.
        let mut frame = [0u8; MAX_FRAME];
        let challenge = Header { src: Ipv4Addr::UNSPECIFIED, dst: local_ip, seq: 1 };
        let n = challenge.seal(&key, Direction::Down, &[], &mut frame).unwrap();
        t.incoming(server.local_addr().unwrap(), &frame[..n], t0);
        assert!(t.session.as_ref().unwrap().confirmed);
        assert_eq!(recv_expected(&server, "challenge reply"), 1);

        // Move past discovery window with register just sent at t0.
        t.session.as_mut().unwrap().register = Some(t0);
        t.peers.get_mut(&peer_ip).unwrap().discovery_until = Some(t0);
        assert_eq!(t.poll_timeout(t0, false), 25_000);
        let (peer_wakeups, peer_regs, _) = simulate_timeline(&mut t, &server, None, t0, Duration::from_secs(60));
        assert_eq!(peer_regs, 2); // fires at 25s and 50s
        assert_eq!(peer_wakeups, 2);

        // Without peers, confirmed cadence relaxes to 45s.
        t.peers.clear();
        t.session.as_mut().unwrap().register = Some(t0);
        assert_eq!(t.poll_timeout(t0, false), 45_000);
        let (empty_wakeups, empty_regs, _) = simulate_timeline(&mut t, &server, None, t0, Duration::from_secs(60));
        assert_eq!(empty_regs, 1); // fires at 45s
        assert_eq!(empty_wakeups, 1);

        // Re-add peer; confirmation via relayed peer packet (and NOT replay).
        let wg = UdpSocket::bind("127.0.0.1:0").unwrap();
        let wg_port = wg.local_addr().unwrap().port();
        t.configure_at(
            local_ip,
            wg_port,
            server.local_addr().unwrap(),
            key,
            &[Target {
                ip: peer_ip,
                public: [3; 32],
                shared: [8; 32],
                keepalive: 0,
                direct: None,
                allowed_ips: vec![AllowedIp { addr: peer_ip.into(), cidr: 32 }],
            }],
            t0,
        )
        .unwrap();
        // Reset confirmed via retarget.
        t.session.as_mut().unwrap().retarget(other_server.local_addr().unwrap());
        assert!(!t.session.as_ref().unwrap().confirmed);
        assert!(t.session.as_ref().unwrap().register.is_none());
        t.session.as_mut().unwrap().retarget(server.local_addr().unwrap());

        let mut wg_pkt = [0u8; 32];
        wg_pkt[0] = 4;
        let down = Header { src: peer_ip, dst: local_ip, seq: 10 };
        let n = down.seal(&key, Direction::Down, &wg_pkt, &mut frame).unwrap();
        t.incoming(server.local_addr().unwrap(), &frame[..n], t0);
        assert!(t.session.as_ref().unwrap().confirmed);

        // Session rotation (key change) resets confirmed and register.
        t.configure_at(local_ip, wg_port, server.local_addr().unwrap(), [9; 32], &[], t0).unwrap();
        assert!(!t.session.as_ref().unwrap().confirmed);
        assert!(t.session.as_ref().unwrap().register.is_none());

        // Replayed relayed packet must NOT confirm session.
        let new_key = [9; 32];
        let down2 = Header { src: peer_ip, dst: local_ip, seq: 1 };
        let n = down2.seal(&new_key, Direction::Down, &wg_pkt, &mut frame).unwrap();
        t.incoming(server.local_addr().unwrap(), &frame[..n], t0);
        assert!(t.session.as_ref().unwrap().confirmed);
        // Manually clear confirmed and replay same seq -> must stay unconfirmed.
        t.session.as_mut().unwrap().confirmed = false;
        t.incoming(server.local_addr().unwrap(), &frame[..n], t0);
        assert!(!t.session.as_ref().unwrap().confirmed);

        // Re-confirm, then verify edge-triggered expire() resets confirmed/register only once.
        let challenge2 = Header { src: Ipv4Addr::UNSPECIFIED, dst: local_ip, seq: 2 };
        let n = challenge2.seal(&new_key, Direction::Down, &[], &mut frame).unwrap();
        t.incoming(server.local_addr().unwrap(), &frame[..n], t0);
        assert!(t.session.as_ref().unwrap().confirmed);
        t.session.as_mut().unwrap().register = Some(t0);
        t.lease = Lease::default();
        t.expire().unwrap();
        assert!(!t.session.as_ref().unwrap().confirmed);
        assert!(t.session.as_ref().unwrap().register.is_none());
        t.session.as_mut().unwrap().register = Some(t0 + Duration::from_secs(1));
        t.expire().unwrap();
        assert_eq!(
            t.session.as_ref().unwrap().register,
            Some(t0 + Duration::from_secs(1)),
            "repeated expire() while expired must not wipe register"
        );
    }

    #[test]
    fn demand_driven_probing_lifecycle_and_idle_zero_probes() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_a = Ipv4Addr::new(10, 77, 0, 3);
        let peer_b = Ipv4Addr::new(10, 77, 0, 4);
        let shared_a = [0x42; 32];
        let shared_b = [0x43; 32];
        let key = [7; 32];
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let direct_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let direct_b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let wg = UdpSocket::bind("127.0.0.1:0").unwrap();
        let wg_port = wg.local_addr().unwrap().port();

        let mut t = Transport {
            v4: socket("127.0.0.1:0").unwrap(),
            v6: None,
            fwmark: 0,
            allow_wan_roaming: true,
            session: None,
            peers: BTreeMap::new(),
            proof: None,
            lease: Lease::from_poll_start(),
            timer: Some(timer::Timer::open().unwrap()),
            mesh: None,
            stop: false,
        };
        let t0 = Instant::now();
        let targets = vec![Target {
            ip: peer_a,
            public: [3; 32],
            shared: shared_a,
            keepalive: 0,
            direct: Some(direct_a.local_addr().unwrap()),
            allowed_ips: vec![AllowedIp { addr: peer_a.into(), cidr: 32 }],
        }];
        t.configure_at(local_ip, wg_port, server.local_addr().unwrap(), key, &targets, t0).unwrap();
        t.session.as_mut().unwrap().confirmed = true;

        // Initial 20s discovery window fires exactly 10 probes (at 0, 2, ..., 18s).
        let (_, _, disc_probes) = simulate_timeline(&mut t, &server, Some(&direct_a), t0, DISCOVERY_WINDOW);
        assert_eq!(disc_probes, 10);

        // Next 60s idle window produces 0 probes and sleeps at 25s register cadence.
        let t_idle = t0 + DISCOVERY_WINDOW;
        t.timers(t_idle);
        drain_packets(&server);
        assert_eq!(drain_packets(&direct_a), 0);
        assert!(t.proof.is_none());
        t.session.as_mut().unwrap().register = Some(t_idle);
        assert_eq!(t.poll_timeout(t_idle, false), 25_000);
        let (idle_wakeups, idle_regs, idle_probes) =
            simulate_timeline(&mut t, &server, Some(&direct_a), t_idle, Duration::from_secs(60));
        assert_eq!(idle_probes, 0);
        assert_eq!(idle_regs, 2);
        assert_eq!(idle_wakeups, 2);

        // Normal renew while live must NOT restart discovery on idle peer.
        t.authorize_inner(Lease::from_poll_start(), false, true, t_idle + Duration::from_secs(10)).unwrap();
        assert!(!t.peers[&peer_a].needs_probe(t_idle + Duration::from_secs(10), true));

        // configure_at with unchanged idle peer A and new peer B: A stays idle, B enters discovery.
        let t_cfg = t_idle + Duration::from_secs(20);
        let targets_both = vec![
            Target {
                ip: peer_a,
                public: [3; 32],
                shared: shared_a,
                keepalive: 0,
                direct: Some(direct_a.local_addr().unwrap()),
                allowed_ips: vec![AllowedIp { addr: peer_a.into(), cidr: 32 }],
            },
            Target {
                ip: peer_b,
                public: [4; 32],
                shared: shared_b,
                keepalive: 0,
                direct: Some(direct_b.local_addr().unwrap()),
                allowed_ips: vec![AllowedIp { addr: peer_b.into(), cidr: 32 }],
            },
        ];
        t.configure_at(local_ip, wg_port, server.local_addr().unwrap(), key, &targets_both, t_cfg).unwrap();
        assert!(!t.peers[&peer_a].needs_probe(t_cfg, true));
        assert!(t.peers[&peer_b].needs_probe(t_cfg, true));
        t.peers.remove(&peer_b);

        // Recovery from expired lease (was_live = false) reopens discovery.
        t.authorize_inner(Lease::from_poll_start(), false, false, t_cfg + Duration::from_secs(1)).unwrap();
        assert!(t.peers[&peer_a].needs_probe(t_cfg + Duration::from_secs(1), true));
        assert!(t.proof.is_none());
    }

    #[test]
    fn wg_traffic_wakes_idle_peer_probing_across_all_paths() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_a = Ipv4Addr::new(10, 77, 0, 3);
        let key = [7; 32];
        let shared_a = [0x42; 32];
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let direct_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut t, wg, endpoints) = make_transport(
            local_ip,
            server.local_addr().unwrap(),
            vec![(peer_a, [3; 32], shared_a, Some(direct_a.local_addr().unwrap()))],
        );
        t.timer = Some(timer::Timer::open().unwrap());
        t.session.as_mut().unwrap().confirmed = true;
        let ep_a = endpoints[&peer_a];
        let t_cfg = Instant::now() + DISCOVERY_WINDOW;
        t.timers(t_cfg);
        drain_packets(&direct_a);
        drain_packets(&server);
        assert!(!t.peers[&peer_a].needs_probe(t_cfg, true));

        // 1) Outbound WG (Source::Peer) immediately probes idle peer A and probes for 30s.
        let mut wg_pkt = [0u8; 32];
        wg_pkt[0] = 4;
        let t_wg = t_cfg + Duration::from_secs(5);
        let (_writer, wake) = UnixDatagram::pair().unwrap();
        let mut poll = PollSet::default();
        poll.prepare(&t, &wake);
        wg.send_to(&wg_pkt, ep_a).unwrap();
        assert!(poll.wait(1000), "peer loopback socket should become readable");
        let peer_sock = Arc::clone(&t.peers[&peer_a].local);
        t.drain(&Source::Peer(peer_a, peer_sock), t_wg);
        assert_eq!(recv_expected(&direct_a, "outbound WG probe"), 1, "outbound WG must immediately probe idle peer");
        assert_eq!(t.poll_timeout(t_wg, false), 2_000);
        t.timers(t_wg);
        assert_eq!(drain_packets(&direct_a), 0, "timers right after on-demand probe must not double-probe");
        let (_, _, after_out) =
            simulate_timeline(&mut t, &server, Some(&direct_a), t_wg + PROBE_INTERVAL, Duration::from_secs(28));
        assert_eq!(after_out, 14); // total 1 + 14 = 15 probes in 30s window
        let t_quiet1 = t_wg + TRAFFIC_PROBE_WINDOW;
        t.timers(t_quiet1);
        assert_eq!(drain_packets(&direct_a), 0);
        assert!(!t.peers[&peer_a].needs_probe(t_quiet1, true));

        // 2) Inbound direct WG immediately probes idle peer A.
        let t_dir = t_quiet1 + Duration::from_secs(5);
        t.incoming(direct_a.local_addr().unwrap(), &wg_pkt, t_dir);
        assert_eq!(
            recv_expected(&direct_a, "inbound direct WG probe"),
            1,
            "inbound direct WG must immediately probe idle peer"
        );
        let t_quiet2 = t_dir + TRAFFIC_PROBE_WINDOW;
        t.timers(t_quiet2);
        drain_packets(&direct_a);
        assert!(!t.peers[&peer_a].needs_probe(t_quiet2, true));

        // 3) Inbound relayed WG immediately probes idle peer A.
        let t_rel = t_quiet2 + Duration::from_secs(5);
        let mut frame = [0u8; MAX_FRAME];
        let down = Header { src: peer_a, dst: local_ip, seq: 1 };
        let n = down.seal(&key, Direction::Down, &wg_pkt, &mut frame).unwrap();
        t.incoming(server.local_addr().unwrap(), &frame[..n], t_rel);
        assert_eq!(
            recv_expected(&direct_a, "inbound relayed WG probe"),
            1,
            "inbound relayed WG must immediately probe idle peer"
        );
        let t_quiet3 = t_rel + TRAFFIC_PROBE_WINDOW;
        t.timers(t_quiet3);
        drain_packets(&direct_a);
        assert!(!t.peers[&peer_a].needs_probe(t_quiet3, true));
    }

    #[test]
    fn roamed_discovery_and_ttl_cleanup_on_idle_peer() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_a = Ipv4Addr::new(10, 77, 0, 3);
        let shared_a = [0x42; 32];
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let direct_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut t, _wg, _) = make_transport(
            local_ip,
            server.local_addr().unwrap(),
            vec![(peer_a, [3; 32], shared_a, Some(direct_a.local_addr().unwrap()))],
        );
        t.timer = Some(timer::Timer::open().unwrap());
        t.session.as_mut().unwrap().confirmed = true;
        let t_roam = Instant::now() + DISCOVERY_WINDOW;
        t.timers(t_roam);
        drain_packets(&direct_a);
        drain_packets(&server);
        assert!(!t.peers[&peer_a].needs_probe(t_roam, true));

        let roamed_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        roamed_sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let roamed_addr = roamed_sock.local_addr().unwrap();
        let req = mesh_probe::build_v2_request(peer_a, local_ip, &shared_a, &[0x33; 16]);
        t.incoming(roamed_addr, &req, t_roam);
        assert!(t.peers[&peer_a].needs_probe(t_roam, true));
        let mut buf = [0u8; 64];
        let _ = roamed_sock.recv_from(&mut buf).unwrap(); // reply
        let (n, _) = roamed_sock.recv_from(&mut buf).unwrap(); // reverse challenge
        assert_eq!((n, buf[0]), (mesh_probe::V2_REQ_LEN, mesh_probe::V2_REQ));
        let reply = mesh_probe::build_v2_reply(peer_a, local_ip, &shared_a, &buf[5..21]);
        t.incoming(roamed_addr, &reply, t_roam);
        assert_eq!(t.peers[&peer_a].roamed, Some(roamed_addr));
        assert!(!t.peers[&peer_a].needs_probe(t_roam, true), "incoming V2_REQ must not extend discovery_until");

        // After discovery expires, roamed cleanup wakes once at ROAM_TTL and then returns to 25s register sleep.
        let t_after_disc = t_roam + DISCOVERY_WINDOW;
        // Refresh roamed before ROAM_TTL (at +10s, then +18s) so ROAM_TTL expires at +34s,
        // after the 20s discovery window ends.
        let mut heard_at = t_roam;
        for offset in [10, 18] {
            heard_at = t_roam + Duration::from_secs(offset);
            {
                let Transport { peers, v4, .. } = &mut t;
                peers.get_mut(&peer_a).unwrap().roamed_probe.send_v2(
                    v4,
                    roamed_addr,
                    local_ip,
                    peer_a,
                    &shared_a,
                    heard_at,
                );
            }
            let (n, _) = roamed_sock.recv_from(&mut buf).unwrap();
            assert_eq!((n, buf[0]), (mesh_probe::V2_REQ_LEN, mesh_probe::V2_REQ));
            let fresh_reply = mesh_probe::build_v2_reply(peer_a, local_ip, &shared_a, &buf[5..21]);
            t.incoming(roamed_addr, &fresh_reply, heard_at);
        }
        t.session.as_mut().unwrap().register = Some(t_after_disc);
        t.timers(t_after_disc);
        assert_eq!(t.peers[&peer_a].roamed, Some(roamed_addr));
        let cleanup_due = t.next_deadline(t_after_disc).unwrap();
        assert_eq!(cleanup_due, heard_at + ROAM_TTL);
        t.timers(cleanup_due);
        assert!(t.peers[&peer_a].roamed.is_none());
        assert_eq!(t.next_deadline(cleanup_due), Some(t_after_disc + REGISTER_CONFIRMED_INTERVAL));
    }

    #[test]
    fn poll_timeout_safety_caps_and_rounding() {
        assert_eq!(duration_to_poll_ms(Duration::ZERO), 0);
        assert_eq!(duration_to_poll_ms(Duration::from_nanos(1)), 1);
        assert_eq!(duration_to_poll_ms(Duration::from_secs(25)), 25_000);
        assert_eq!(duration_to_poll_ms(Duration::from_micros(25_000_001)), 25_001);

        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut t, _wg, _) = make_transport(local_ip, server.local_addr().unwrap(), vec![]);
        let now = Instant::now();
        t.session.as_mut().unwrap().confirmed = true;
        t.session.as_mut().unwrap().register = Some(now);

        // Without kernel Timer, poll_timeout is strictly capped at 100ms while lease is active.
        t.timer = None;
        assert_eq!(t.poll_timeout(now, false), 100);

        // With expire_failed = true, poll_timeout is strictly 100ms even with Timer.
        t.timer = Some(timer::Timer::open().unwrap());
        assert_eq!(t.poll_timeout(now, false), 45_000);
        assert_eq!(t.poll_timeout(now, true), 100);
    }

    #[test]
    fn worker_wakes_on_short_lease_expiry_and_on_peer_wg_during_long_sleep() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_ip = Ipv4Addr::new(10, 77, 0, 3);
        let key = [7; 32];
        let shared = [0x42; 32];
        let wg = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let direct = UdpSocket::bind("127.0.0.1:0").unwrap();
        direct.set_read_timeout(Some(Duration::from_millis(500))).unwrap();

        let proxy = Proxy::start().unwrap();
        let ep = {
            let mut t = proxy.lock();
            assert!(t.timer.is_some(), "expected kernel Timer on macOS/Linux");
            let set = t
                .configure(
                    local_ip,
                    wg.local_addr().unwrap().port(),
                    server.local_addr().unwrap(),
                    key,
                    &[Target {
                        ip: peer_ip,
                        public: [3; 32],
                        shared,
                        keepalive: 0,
                        direct: Some(direct.local_addr().unwrap()),
                        allowed_ips: vec![AllowedIp { addr: peer_ip.into(), cidr: 32 }],
                    }],
                )
                .unwrap();
            let now = Instant::now();
            t.session.as_mut().unwrap().confirmed = true;
            t.session.as_mut().unwrap().register = Some(now);
            t.peers.get_mut(&peer_ip).unwrap().discovery_until = Some(now);
            t.authorize(Lease::from_poll_start(), false).unwrap();
            // Force idle again after initial authorize opened discovery.
            t.peers.get_mut(&peer_ip).unwrap().discovery_until = Some(now);
            t.proof = None;
            assert_eq!(t.poll_timeout(now, false), 25_000);
            set.peers[0].endpoint.unwrap()
        };
        let _ = proxy.wake.send(&[0]);
        // Give worker a moment to enter the 25s poll sleep.
        std::thread::sleep(Duration::from_millis(30));
        drain_packets(&direct);

        // Sending a WG packet from local loopback must wake worker immediately and send a direct probe.
        let mut wg_pkt = [0u8; 32];
        wg_pkt[0] = 4;
        let sent_at = Instant::now();
        direct.set_nonblocking(false).unwrap();
        wg.send_to(&wg_pkt, ep).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = direct.recv_from(&mut buf).unwrap();
        assert_eq!((n, buf[0]), (mesh_probe::V2_REQ_LEN, mesh_probe::V2_REQ));
        assert!(sent_at.elapsed() < Duration::from_secs(1), "probe must fire immediately, not after 25s");

        // Now arm a short lease (50ms << 25s register interval) and confirm worker wakes and expires promptly.
        {
            let mut t = proxy.lock();
            let now = Instant::now();
            t.session.as_mut().unwrap().confirmed = true;
            t.session.as_mut().unwrap().register = Some(now);
            let target_addr = direct.local_addr().unwrap();
            {
                let Transport { peers, v4, .. } = &mut *t;
                peers.get_mut(&peer_ip).unwrap().configured_probe.send_v2(
                    v4,
                    target_addr,
                    local_ip,
                    peer_ip,
                    &shared,
                    now,
                );
            }
            let (n, _) = direct.recv_from(&mut buf).unwrap();
            assert_eq!((n, buf[0]), (mesh_probe::V2_REQ_LEN, mesh_probe::V2_REQ));
            let reply = mesh_probe::build_v2_reply(peer_ip, local_ip, &shared, &buf[5..21]);
            t.incoming(target_addr, &reply, now);
            assert!(t.peers[&peer_ip].configured_probe.alive(now));
            t.peers.get_mut(&peer_ip).unwrap().discovery_until = Some(now);
            t.peers.get_mut(&peer_ip).unwrap().last_traffic = None;
            t.proof = Some(now);
            t.authorize(Lease::for_duration(Duration::from_millis(50)), false).unwrap();
            // Undo discovery reopen so the only wakeup before 25s is the 50ms Timer.
            t.peers.get_mut(&peer_ip).unwrap().discovery_until = Some(now);
            t.proof = Some(now);
        }
        let _ = proxy.wake.send(&[0]);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let t = proxy.lock();
            if !t.session.as_ref().unwrap().confirmed {
                assert!(!t.peers[&peer_ip].configured_probe.alive(Instant::now()), "expiry must reset direct state");
                assert!(t.proof.is_none(), "expiry must clear proof schedule");
                break;
            }
            drop(t);
            assert!(Instant::now() < deadline, "worker must wake on short lease expiry and reset confirmed");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn pump_pair(a: &mut Transport, b: &mut Transport, now: Instant) -> (usize, usize) {
        let mut buf = [0u8; MAX_FRAME];
        let mut probes = 0usize;
        let mut replies = 0usize;
        let mut fds = [
            libc::pollfd { fd: a.v4.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: b.v4.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        for _ in 0..128 {
            let mut moved = false;
            while let Ok((n, from)) = a.v4.recv_from(&mut buf) {
                moved = true;
                if n == mesh_probe::V2_REQ_LEN && buf[0] == mesh_probe::V2_REQ {
                    probes += 1;
                } else if n == mesh_probe::V2_REPLY_LEN && buf[0] == mesh_probe::V2_REPLY {
                    replies += 1;
                }
                a.incoming(from, &buf[..n], now);
            }
            while let Ok((n, from)) = b.v4.recv_from(&mut buf) {
                moved = true;
                if n == mesh_probe::V2_REQ_LEN && buf[0] == mesh_probe::V2_REQ {
                    probes += 1;
                } else if n == mesh_probe::V2_REPLY_LEN && buf[0] == mesh_probe::V2_REPLY {
                    replies += 1;
                }
                b.incoming(from, &buf[..n], now);
            }
            if !moved {
                // Wait briefly for in-flight loopback UDP datagrams before concluding quiescent.
                fds[0].revents = 0;
                fds[1].revents = 0;
                // SAFETY: `fds` holds two initialized entries for live sockets owned by `a` and `b`.
                if unsafe { libc::poll(fds.as_mut_ptr(), 2, 5) } <= 0 {
                    break;
                }
            }
        }
        (probes, replies)
    }

    fn simulate_pair(
        a: &mut Transport,
        b: &mut Transport,
        start: Instant,
        end: Instant,
        mut saw_direct: impl FnMut(&Transport, &Transport, Instant),
    ) -> (usize, usize) {
        let mut now = start;
        let mut total_probes = 0usize;
        let mut total_replies = 0usize;
        loop {
            // Mirror `worker()`: settle `timers(now)` and packet draining until quiescent and
            // both transports schedule strictly beyond `now`.
            for _ in 0..32 {
                a.timers(now);
                b.timers(now);
                let (p, r) = pump_pair(a, b, now);
                total_probes += p;
                total_replies += r;
                if p == 0
                    && r == 0
                    && a.next_deadline(now).is_none_or(|d| d > now)
                    && b.next_deadline(now).is_none_or(|d| d > now)
                {
                    break;
                }
            }
            saw_direct(a, b, now);
            let next_a = a.next_deadline(now);
            let next_b = b.next_deadline(now);
            let next = match (next_a, next_b) {
                (Some(da), Some(db)) => da.min(db),
                (Some(d), None) | (None, Some(d)) => d,
                (None, None) => break,
            };
            if next >= end {
                break;
            }
            assert!(
                next > now,
                "pair deadline must strictly advance (now={now:?}, next_a={next_a:?}, next_b={next_b:?})"
            );
            now = next;
        }
        (total_probes, total_replies)
    }

    fn assert_pair_converges(a_knows_b: bool, b_knows_a: bool, a_delay: Duration, b_delay: Duration, label: &str) {
        let ip_a = Ipv4Addr::new(10, 77, 0, 2);
        let ip_b = Ipv4Addr::new(10, 77, 0, 3);
        let shared = [0x42; 32];
        let server_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let wg_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let wg_b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let t0 = Instant::now();

        let new_transport = || Transport {
            v4: socket("127.0.0.1:0").unwrap(),
            v6: None,
            fwmark: 0,
            allow_wan_roaming: true,
            session: None,
            peers: BTreeMap::new(),
            proof: None,
            lease: Lease::from_poll_start(),
            timer: Some(timer::Timer::open().unwrap()),
            mesh: None,
            stop: false,
        };
        let target = |ip, public, direct| {
            vec![Target {
                ip,
                public,
                shared,
                keepalive: 0,
                direct,
                allowed_ips: vec![AllowedIp { addr: ip.into(), cidr: 32 }],
            }]
        };

        let mut a = new_transport();
        let mut b = new_transport();
        let addr_a = a.v4.local_addr().unwrap();
        let addr_b = b.v4.local_addr().unwrap();
        a.configure_at(
            ip_a,
            wg_a.local_addr().unwrap().port(),
            server_a.local_addr().unwrap(),
            [7; 32],
            &target(ip_b, [3; 32], a_knows_b.then_some(addr_b)),
            t0 + a_delay,
        )
        .unwrap();
        b.configure_at(
            ip_b,
            wg_b.local_addr().unwrap().port(),
            server_b.local_addr().unwrap(),
            [8; 32],
            &target(ip_a, [2; 32], b_knows_a.then_some(addr_a)),
            t0 + b_delay,
        )
        .unwrap();
        a.session.as_mut().unwrap().confirmed = true;
        b.session.as_mut().unwrap().confirmed = true;
        let t_both_idle = t0 + a_delay.max(b_delay) + DISCOVERY_WINDOW;
        let mut a_direct = false;
        let mut b_direct = false;
        let mut b_roamed = false;
        simulate_pair(&mut a, &mut b, t0, t_both_idle, |a, b, now| {
            a_direct |= a.peers[&ip_b].active_direct(now) == Some(addr_b);
            b_direct |= b.peers[&ip_a].active_direct(now) == Some(addr_a);
            b_roamed |= b.peers[&ip_a].roamed == Some(addr_a) && b.peers[&ip_a].active_direct(now) == Some(addr_a);
        });
        assert!(a_direct && b_direct, "{label}: both peers must establish direct paths");
        if !b_knows_a {
            assert!(b_roamed, "{label}: peer B must promote unknown NAT candidate A to roamed");
        }
        a.timers(t_both_idle);
        b.timers(t_both_idle);
        let _ = pump_pair(&mut a, &mut b, t_both_idle);
        a.timers(t_both_idle);
        b.timers(t_both_idle);
        assert!(!a.peers[&ip_b].needs_probe(t_both_idle, true), "{label}: peer A must be idle");
        assert!(!b.peers[&ip_a].needs_probe(t_both_idle, true), "{label}: peer B must be idle");
        let (idle_probes, idle_replies) =
            simulate_pair(&mut a, &mut b, t_both_idle, t_both_idle + Duration::from_secs(60), |_, _, _| {});
        assert_eq!((idle_probes, idle_replies), (0, 0), "{label}: peers must converge to zero probes/min");
    }

    #[test]
    fn two_transports_converge_to_zero_probes_without_mutual_loop() {
        let stagger = Duration::from_secs(10);
        // Configured endpoints with staggered discovery start times.
        assert_pair_converges(true, true, Duration::ZERO, stagger, "configured stagger");
        // NAT roaming candidate -> roamed promotion (B has no configured endpoint for A).
        assert_pair_converges(true, false, Duration::ZERO, stagger, "roamed stagger");
        // Reverse stagger (roaming B's discovery expires while A is still probing).
        assert_pair_converges(true, false, stagger, Duration::ZERO, "reverse roamed stagger");
    }

    #[test]
    fn needs_expire_wakes_immediately_without_mesh_and_reset_direct_clears_last_traffic() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let peer_ip = Ipv4Addr::new(10, 77, 0, 3);
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut t, _wg, _) =
            make_transport(local_ip, server.local_addr().unwrap(), vec![(peer_ip, [3; 32], [8; 32], None)]);
        t.timer = Some(timer::Timer::open().unwrap());
        let now = Instant::now();
        t.session.as_mut().unwrap().confirmed = true;
        t.session.as_mut().unwrap().register = Some(now);
        t.peers.get_mut(&peer_ip).unwrap().last_traffic = Some(now);
        t.lease = Lease::default();

        assert!(t.mesh.is_none());
        assert!(t.needs_expire());
        assert_eq!(t.poll_timeout(now, false), 0);

        t.expire().unwrap();
        assert!(!t.needs_expire());
        assert!(!t.session.as_ref().unwrap().confirmed);
        assert!(t.session.as_ref().unwrap().register.is_none());
        assert!(t.peers[&peer_ip].last_traffic.is_none(), "reset_direct must clear last_traffic");
        t.timers(now);
        assert_eq!(t.poll_timeout(now, false), 5_000);
    }

    #[test]
    fn proxy_clear_and_commit_errors_wake_worker_and_reset_session_state() {
        let local_ip = Ipv4Addr::new(10, 77, 0, 2);
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let wg = UdpSocket::bind("127.0.0.1:0").unwrap();
        let proxy = Proxy::start().unwrap();
        let arm_confirmed_sleep = || {
            let mut t = proxy.lock();
            assert!(t.timer.is_some(), "expected kernel Timer on macOS/Linux");
            t.configure(local_ip, wg.local_addr().unwrap().port(), server.local_addr().unwrap(), [7; 32], &[]).unwrap();
            let now = Instant::now();
            t.authorize(Lease::from_poll_start(), false).unwrap();
            t.session.as_mut().unwrap().confirmed = true;
            t.session.as_mut().unwrap().register = Some(now);
            assert_eq!(t.poll_timeout(now, false), 45_000);
            drop(t);
            let _ = proxy.wake.send(&[0]);
            std::thread::sleep(Duration::from_millis(30));
        };
        let wait_expired = |label: &str| {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let t = proxy.lock();
                let s = t.session.as_ref().unwrap();
                if !s.confirmed && s.register.is_none() {
                    break;
                }
                drop(t);
                assert!(Instant::now() < deadline, "{label} must wake worker to expire session");
                std::thread::sleep(Duration::from_millis(10));
            }
        };

        // Proxy::clear error path must wake worker even when expire() fails.
        arm_confirmed_sleep();
        let err = proxy.clear_with(|_| Err(Error::InvalidConfig("simulated withdraw error")));
        assert!(err.is_err());
        assert!(!proxy.lock().live());
        wait_expired("Proxy::clear error path");

        // Proxy::commit error path must wake worker even when configure() fails before authorize_inner().
        arm_confirmed_sleep();
        let err = proxy.commit_with(
            Lease::from_poll_start(),
            |t| t.configure(local_ip, 0, server.local_addr().unwrap(), [7; 32], &[]),
            |_, _| unreachable!("mesh_keys must not run when configure fails"),
        );
        assert!(err.is_err());
        assert!(!proxy.lock().live());
        wait_expired("Proxy::commit error path");

        // Proxy::clear normal path resets confirmed and register.
        arm_confirmed_sleep();
        proxy.clear().unwrap();
        {
            let t = proxy.lock();
            let s = t.session.as_ref().unwrap();
            assert!(!s.confirmed);
            assert!(s.register.is_none());
            assert!(t.peers.is_empty());
            assert!(t.proof.is_none());
        }

        // Proxy::set_fwmark resets confirmed and register when mark changes (no-op SO_MARK on non-Linux).
        #[cfg(not(target_os = "linux"))]
        {
            arm_confirmed_sleep();
            proxy.set_fwmark(1).unwrap();
            let t = proxy.lock();
            let s = t.session.as_ref().unwrap();
            assert!(!s.confirmed);
            assert!(s.register.is_none());
        }
    }
}
