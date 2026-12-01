//! Hub on boringtun and a TUN device, for hosts without the kernel module.
//!
//! The hub routes compatibility traffic in memory under the current ACL.
//! Protected pairs bypass this router and use their own WireGuard sessions.
//! Only packets addressed to the hub are written to its TUN device.

use super::packet::ipv4_flow;
use super::{HubSpec, PeerSpec, PeerStats, WgError};
use crate::acl::Acl;
use crate::state::Snapshot;
use crate::udp::{self, DatagramPath};
use crate::util::now;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use warren_wgctl::{self as wg, AllowedIp};

const BUF: usize = 65_536;
/// Idle lifetime of a connection-table entry.
const FLOW_TTL: Duration = Duration::from_secs(300);
/// Upper bound on tracked flows; new flows are refused beyond it.
const MAX_FLOWS: usize = 65_536;
/// Handshakes per second before boringtun starts answering with cookies.
const HANDSHAKE_RATE: u64 = 100;
/// WireGuard stops retrying a handshake after `REKEY_ATTEMPT_TIME`.
const PENDING_TTL: Duration = Duration::from_secs(90);

struct Peer {
    key: [u8; 32],
    ip: Ipv4Addr,
    /// Session index prefix; boringtun puts it in the top 24 bits.
    index: u32,
    session: Mutex<HubSession>,
    endpoint: Mutex<Option<DatagramPath>>,
}

impl Peer {
    fn session(&self) -> std::sync::MutexGuard<'_, HubSession> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn endpoint(&self) -> Option<DatagramPath> {
        *self.endpoint.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Default)]
struct Peers {
    keys: HashMap<[u8; 32], Arc<Peer>>,
    sessions: HashMap<u32, Arc<Peer>>,
    addresses: HashMap<Ipv4Addr, Arc<Peer>>,
}

/// (src, dst, proto, src port, dst port) of a flow the ACL allowed.
type FlowKey = (Ipv4Addr, Ipv4Addr, u8, u16, u16);

struct Pending {
    queued: Instant,
    sender: [u8; 32],
    flow: FlowKey,
    packet: Vec<u8>,
}

struct HubSession {
    tunnel: Tunn,
    /// Keep forwarded packets outside boringtun's private handshake queue so
    /// ACL edits and address reuse take effect before any delayed delivery.
    pending: VecDeque<Pending>,
}

impl HubSession {
    fn expire_pending(&mut self, now: Instant) {
        while self.pending.front().is_some_and(|p| now.duration_since(p.queued) >= PENDING_TTL) {
            self.pending.pop_front();
        }
    }

    fn forward<'a>(&mut self, sender: [u8; 32], flow: FlowKey, packet: &[u8], out: &'a mut [u8]) -> TunnResult<'a> {
        if self.tunnel.time_since_last_handshake().is_some() {
            return self.tunnel.encapsulate(packet, out);
        }
        let now = Instant::now();
        self.expire_pending(now);
        // Same per-peer queue bound as boringtun.
        if self.pending.len() < 256 {
            self.pending.push_back(Pending { queued: now, sender, flow, packet: packet.to_vec() });
        }
        self.tunnel.format_handshake_initiation(out, false)
    }

    fn ready(&mut self) -> VecDeque<Pending> {
        self.expire_pending(Instant::now());
        if !self.pending.is_empty() && self.tunnel.time_since_last_handshake().is_some() {
            std::mem::take(&mut self.pending)
        } else {
            VecDeque::new()
        }
    }
}

fn allow_flow(acl: &Acl, flows: &mut HashMap<FlowKey, Instant>, key: FlowKey, now: Instant) -> bool {
    let (src, dst, proto, sport, dport) = key;
    if acl.e2ee.contains(&(src, dst)) {
        return false;
    }
    let reverse = (dst, src, proto, dport, sport);
    // A cached reply still needs its originating direction to be authorized
    // by the current policy. Never resurrect legacy flows after an ACL edit.
    if flows.get(&reverse).is_some_and(|t| now.duration_since(*t) < FLOW_TTL)
        && acl.allows(dst, src, proto, Some(sport))
    {
        flows.insert(reverse, now);
        return true;
    }
    if !acl.allows(src, dst, proto, Some(dport)) {
        return false;
    }
    if flows.len() >= MAX_FLOWS && !flows.contains_key(&key) {
        flows.retain(|_, t| now.duration_since(*t) < FLOW_TTL);
        if flows.len() >= MAX_FLOWS {
            return false;
        }
    }
    flows.insert(key, now);
    true
}

#[derive(Default)]
struct HubPolicy {
    installed: Acl,
    published: Arc<Snapshot>,
}

impl HubPolicy {
    fn allows(&self, flows: &mut HashMap<FlowKey, Instant>, flow: FlowKey, now: Instant) -> bool {
        !self.published.acl.e2ee.contains(&(flow.0, flow.1)) && allow_flow(&self.installed, flows, flow, now)
    }
}

/// The userspace hub.
pub struct Userspace {
    iface: String,
    server_ip: Ipv4Addr,
    secret: StaticSecret,
    public: PublicKey,
    udp: Arc<UdpSocket>,
    tun: AsyncFd<OwnedFd>,
    limiter: Arc<RateLimiter>,
    peers: RwLock<Peers>,
    policy: RwLock<HubPolicy>,
    flows: Mutex<HashMap<FlowKey, Instant>>,
    next_index: AtomicU32,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

/// Opens `/dev/net/tun` and attaches a TUN interface called `name`.
fn open_tun(name: &str) -> io::Result<OwnedFd> {
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    let path = CString::new("/dev/net/tun").map_err(io::Error::other)?;
    // SAFETY: `path` is a valid NUL-terminated string.
    let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a freshly opened descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // struct ifreq: 16-byte name followed by a union whose first member is
    // the short `ifr_flags`; 40 bytes covers the whole struct.
    let mut ifr = [0u8; 40];
    let bytes = name.as_bytes();
    if bytes.len() >= 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name too long"));
    }
    ifr[..bytes.len()].copy_from_slice(bytes);
    ifr[16..18].copy_from_slice(&(IFF_TUN | IFF_NO_PI).to_ne_bytes());
    // SAFETY: TUNSETIFF reads and writes a `struct ifreq`, which `ifr` is large enough to hold.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, ifr.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn send(udp: &UdpSocket, data: &[u8], to: Option<DatagramPath>) {
    if let Some(to) = to {
        // UDP has no delivery guarantee anyway; drop on a full socket buffer.
        udp::send(udp, to, data);
    }
}

impl Userspace {
    /// Creates the TUN interface, binds the UDP port and starts the packet tasks.
    pub fn start(spec: HubSpec) -> Result<Arc<Userspace>, WgError> {
        let tun = open_tun(&spec.iface).map_err(|source| WgError::Io { what: "creating TUN device", source })?;
        let addr = AllowedIp { addr: IpAddr::V4(spec.network.server_ip()), cidr: spec.network.prefix };
        wg::ensure_address(&spec.iface, addr, spec.mtu)?;
        // Packets the kernel would forward are not ours to route.
        wg::set_forwarding(&spec.iface, false)?;
        let udp = udp::bind(spec.port).map_err(|source| WgError::Io { what: "binding WireGuard UDP port", source })?;
        // SAFETY: `tun` is an OwnedFd, so the descriptor stays open and
        // unchanged until the AsyncFd that now owns it is dropped.
        let tun = unsafe { AsyncFd::register(tun) }
            .map_err(|e| WgError::Io { what: "registering TUN device", source: e.into() })?;
        let secret = StaticSecret::from(spec.private_key);
        let public = PublicKey::from(&secret);
        let hub = Arc::new(Userspace {
            iface: spec.iface,
            server_ip: spec.network.server_ip(),
            limiter: Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE)),
            secret,
            public,
            udp: Arc::new(udp),
            tun,
            peers: RwLock::new(Peers::default()),
            policy: RwLock::default(),
            flows: Mutex::new(HashMap::new()),
            next_index: AtomicU32::new(1),
            tasks: Mutex::new(Vec::new()),
        });
        let tasks = vec![
            tokio::spawn(Arc::clone(&hub).udp_loop()),
            tokio::spawn(Arc::clone(&hub).tun_loop()),
            tokio::spawn(Arc::clone(&hub).timer_loop()),
        ];
        *hub.tasks.lock().unwrap_or_else(PoisonError::into_inner) = tasks;
        tracing::info!(iface = %hub.iface, port = spec.port, "userspace WireGuard hub up");
        Ok(hub)
    }

    fn peers(&self) -> std::sync::RwLockReadGuard<'_, Peers> {
        self.peers.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Block newly protected pairs before agents and the relay can see the snapshot.
    pub(crate) fn publish(&self, snap: Arc<Snapshot>) {
        self.policy.write().unwrap_or_else(PoisonError::into_inner).published = snap;
    }

    /// Replaces the peer set, keeping sessions of unchanged peers.
    pub fn apply(&self, specs: &[PeerSpec], acl: &Acl) {
        let mut next = Peers::default();
        {
            let old = self.peers();
            for s in specs {
                let peer = match old.keys.get(&s.key) {
                    Some(p) if p.ip == s.ip => Arc::clone(p),
                    _ => {
                        let index = self.next_index.fetch_add(1, Ordering::Relaxed) & 0x00ff_ffff;
                        let tunn = Tunn::new(
                            self.secret.clone(),
                            PublicKey::from(s.key),
                            None,
                            None,
                            index,
                            Some(Arc::clone(&self.limiter)),
                        );
                        Arc::new(Peer {
                            key: s.key,
                            ip: s.ip,
                            index,
                            session: Mutex::new(HubSession { tunnel: tunn, pending: VecDeque::new() }),
                            endpoint: Mutex::new(None),
                        })
                    }
                };
                next.sessions.insert(peer.index, Arc::clone(&peer));
                next.addresses.insert(peer.ip, Arc::clone(&peer));
                next.keys.insert(peer.key, peer);
            }
        }
        *self.peers.write().unwrap_or_else(PoisonError::into_inner) = next;
        self.policy.write().unwrap_or_else(PoisonError::into_inner).installed.clone_from(acl);
    }

    /// Per-peer handshake time and traffic counters.
    pub fn stats(&self) -> HashMap<[u8; 32], PeerStats> {
        let t = now();
        self.peers()
            .keys
            .values()
            .map(|p| {
                let (since, tx, rx, _, _) = p.session().tunnel.stats();
                let last_handshake = since.and_then(|d| i64::try_from(d.as_secs()).ok()).map(|s| t - s);
                let stats = PeerStats {
                    last_handshake,
                    rx_bytes: u64::try_from(rx).unwrap_or(u64::MAX),
                    tx_bytes: u64::try_from(tx).unwrap_or(u64::MAX),
                    endpoint: p.endpoint().map(|p| match p.remote.ip().to_canonical() {
                        IpAddr::V4(ip) => (ip, p.remote.port()).into(),
                        IpAddr::V6(_) => p.remote,
                    }),
                };
                (p.key, stats)
            })
            .collect()
    }

    /// Stops the packet tasks; the TUN interface disappears with its descriptor.
    pub fn shutdown(&self) {
        for t in self.tasks.lock().unwrap_or_else(PoisonError::into_inner).drain(..) {
            t.abort();
        }
    }

    fn find_peer(&self, datagram: &[u8]) -> Option<Arc<Peer>> {
        let peers = self.peers();
        match Tunn::parse_incoming_packet(datagram).ok()? {
            Packet::HandshakeInit(h) => {
                let half = parse_handshake_anon(&self.secret, &self.public, &h).ok()?;
                peers.keys.get(&half.peer_static_public).cloned()
            }
            Packet::HandshakeResponse(p) => peers.sessions.get(&(p.receiver_idx >> 8)).cloned(),
            Packet::PacketCookieReply(p) => peers.sessions.get(&(p.receiver_idx >> 8)).cloned(),
            Packet::PacketData(p) => peers.sessions.get(&(p.receiver_idx >> 8)).cloned(),
        }
    }

    async fn udp_loop(self: Arc<Self>) {
        let mut buf = vec![0u8; BUF];
        let mut out = vec![0u8; BUF];
        loop {
            let (n, src) = udp::next_datagram(&self.udp, &mut buf, "WireGuard").await;
            // Cheap MAC checks (and cookie replies under load) before any
            // public-key work, so forged handshakes cannot pin this loop.
            match self.limiter.verify_packet(Some(src.remote.ip()), &buf[..n], &mut out) {
                Ok(_) => {}
                Err(TunnResult::WriteToNetwork(cookie)) => {
                    send(&self.udp, cookie, Some(src));
                    continue;
                }
                Err(_) => continue,
            }
            let Some(peer) = self.find_peer(&buf[..n]) else { continue };
            let mut session = peer.session();
            let received = match session.tunnel.decapsulate(Some(src.remote.ip()), &buf[..n], &mut out) {
                TunnResult::WriteToNetwork(p) => {
                    send(&self.udp, p, Some(src));
                    // This queue contains only locally generated hub traffic.
                    while let TunnResult::WriteToNetwork(p) = session.tunnel.decapsulate(None, &[], &mut out) {
                        send(&self.udp, p, Some(src));
                    }
                    *peer.endpoint.lock().unwrap_or_else(PoisonError::into_inner) = Some(src);
                    None
                }
                TunnResult::WriteToTunnelV4(p, from) if from == peer.ip => {
                    *peer.endpoint.lock().unwrap_or_else(PoisonError::into_inner) = Some(src);
                    Some(p.to_vec())
                }
                _ => None,
            };
            let queued = session.ready();
            drop(session);
            if let Some(packet) = received {
                self.route(&peer, &packet, &mut out);
            }
            for entry in queued {
                self.forward(&peer, entry.sender, entry.flow, &entry.packet, &mut out);
            }
        }
    }

    /// Delivers a decrypted packet from an authenticated source to the hub or another peer.
    fn route(&self, from: &Peer, packet: &[u8], out: &mut [u8]) {
        let Some(flow) = ipv4_flow(packet) else { return };
        if flow.dst == self.server_ip {
            // A full TUN queue means the kernel is overloaded; drop like a router would.
            // SAFETY: `packet` is a valid buffer of `packet.len()` bytes.
            let _ = unsafe { libc::write(self.tun.get_ref().as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
            return;
        }
        let Some(to) = self.peers().addresses.get(&flow.dst).cloned() else { return };
        let (sport, dport) = flow.ports.unwrap_or((0, 0));
        let key = (flow.src, flow.dst, flow.proto, sport, dport);
        self.forward(&to, from.key, key, packet, out);
    }

    fn forward(&self, to: &Peer, sender: [u8; 32], flow: FlowKey, packet: &[u8], out: &mut [u8]) {
        let peers = self.peers();
        if peers.addresses.get(&flow.0).is_none_or(|p| p.key != sender)
            || peers.addresses.get(&flow.1).is_none_or(|p| p.key != to.key)
        {
            return;
        }
        let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
        if policy.allows(&mut self.flows.lock().unwrap_or_else(PoisonError::into_inner), flow, Instant::now())
            && let TunnResult::WriteToNetwork(p) = to.session().forward(sender, flow, packet, out)
        {
            send(&self.udp, p, to.endpoint());
        }
    }

    fn encapsulate(&self, to: &Peer, packet: &[u8], out: &mut [u8]) {
        let endpoint = to.endpoint();
        if let TunnResult::WriteToNetwork(p) = to.session().tunnel.encapsulate(packet, out) {
            send(&self.udp, p, endpoint);
        }
    }

    async fn tun_loop(self: Arc<Self>) {
        let mut buf = vec![0u8; BUF];
        let mut out = vec![0u8; BUF];
        loop {
            let Ok(mut guard) = self.tun.readable().await else { return };
            let fd = self.tun.get_ref().as_raw_fd();
            // SAFETY: `buf` is a valid writable buffer of `buf.len()` bytes.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            let Ok(n) = usize::try_from(n) else {
                let e = io::Error::last_os_error();
                guard.clear_ready();
                if e.kind() != io::ErrorKind::WouldBlock {
                    tracing::warn!(error = %e, "reading from the TUN device");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                continue;
            };
            let Some(flow) = ipv4_flow(&buf[..n]) else { continue };
            if flow.src != self.server_ip {
                continue;
            }
            let Some(peer) = self.peers().addresses.get(&flow.dst).cloned() else { continue };
            self.encapsulate(&peer, &buf[..n], &mut out);
        }
    }

    async fn timer_loop(self: Arc<Self>) {
        let mut out = vec![0u8; BUF];
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        let mut n: u32 = 0;
        loop {
            tick.tick().await;
            n = n.wrapping_add(1);
            let peers: Vec<Arc<Peer>> = self.peers().keys.values().cloned().collect();
            for p in peers {
                let endpoint = p.endpoint();
                let mut session = p.session();
                session.expire_pending(Instant::now());
                if let TunnResult::WriteToNetwork(pkt) = session.tunnel.update_timers(&mut out) {
                    send(&self.udp, pkt, endpoint);
                }
            }
            if n.is_multiple_of(4) {
                self.limiter.reset_count();
            }
            if n.is_multiple_of(120) {
                let now = Instant::now();
                self.flows
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .retain(|_, t| now.duration_since(*t) < FLOW_TTL);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_forwarding_returns_to_the_acl_after_a_real_handshake() {
        let a = StaticSecret::from([9; 32]);
        let b = StaticSecret::from([7; 32]);
        let mut hub = HubSession {
            tunnel: Tunn::new(a.clone(), PublicKey::from(&b), None, None, 1, None),
            pending: VecDeque::new(),
        };
        let mut device = Tunn::new(b, PublicKey::from(&a), None, None, 2, None);
        let flow = (Ipv4Addr::new(10, 77, 0, 2), Ipv4Addr::new(10, 77, 0, 3), 17, 1000, 8000);
        let mut acl = Acl::default();
        acl.all.insert((flow.0, flow.1));
        let mut flows = HashMap::new();
        assert!(allow_flow(&acl, &mut flows, flow, Instant::now()));
        let (mut hbuf, mut dbuf) = ([0; 256], [0; 256]);
        let expired = Instant::now().checked_sub(PENDING_TTL).unwrap();
        // An offline destination used all its slots. Fresh traffic can start a new attempt.
        for _ in 0..256 {
            hub.pending.push_back(Pending { queued: expired, sender: [0; 32], flow, packet: vec![0] });
        }
        let TunnResult::WriteToNetwork(init) = hub.forward([8; 32], flow, b"legacy packet", &mut hbuf) else {
            panic!("missing initiation");
        };
        assert_eq!(hub.pending.len(), 1);
        assert!(hub.ready().is_empty());
        // The timer may not run between a packet's expiry and the handshake response.
        hub.pending.push_front(Pending { queued: expired, sender: [0; 32], flow, packet: vec![0] });
        acl.e2ee.insert((flow.0, flow.1));
        let TunnResult::WriteToNetwork(reply) = device.decapsulate(None, init, &mut dbuf) else {
            panic!("missing handshake response");
        };
        assert!(matches!(hub.tunnel.decapsulate(None, reply, &mut hbuf), TunnResult::WriteToNetwork(_)));
        assert!(matches!(hub.tunnel.decapsulate(None, &[], &mut hbuf), TunnResult::Done));
        let mut ready = hub.ready();
        assert_eq!(ready.len(), 1);
        let delayed = ready.pop_front().unwrap();
        assert_eq!((delayed.sender, delayed.packet.as_slice()), ([8; 32], b"legacy packet".as_slice()));
        assert!(!allow_flow(&acl, &mut flows, delayed.flow, Instant::now()));
    }

    #[test]
    fn encrypted_pair_overrides_cached_flows_in_both_directions() {
        let a = Ipv4Addr::new(10, 77, 0, 2);
        let b = Ipv4Addr::new(10, 77, 0, 3);
        let mut acl = Acl::default();
        acl.all.extend([(a, b), (b, a)]);
        let mut flows = HashMap::new();
        let now = Instant::now();
        let outgoing = (a, b, 6, 12345, 80);
        let reply = (b, a, 6, 80, 12345);
        assert!(allow_flow(&acl, &mut flows, outgoing, now));
        assert!(allow_flow(&acl, &mut flows, reply, now));
        let mut policy = HubPolicy { installed: acl.clone(), ..HubPolicy::default() };
        acl.e2ee = acl.all.clone();
        policy.published = Arc::new(Snapshot { acl: acl.clone(), ..Snapshot::default() });
        assert!(!policy.allows(&mut flows, outgoing, now));
        assert!(!policy.allows(&mut flows, reply, now));
        assert!(!allow_flow(&acl, &mut flows, outgoing, now));
        assert!(!allow_flow(&acl, &mut flows, reply, now));
        assert!(!allow_flow(&Acl::default(), &mut flows, reply, now));
    }
}
