//! Hub on boringtun and a TUN device, for hosts without the kernel module.
//!
//! Only packets addressed to the hub are written to its TUN device, and only
//! packets originating from the hub are forwarded back to peers. Peer-to-peer
//! packets are never forwarded by the hub.

use super::packet::ipv4_flow;
use super::{HubSpec, PeerSpec, PeerStats, WgError};
use crate::udp::{self, DatagramPath};
use crate::util::now;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use warren_wgctl::{self as wg, AllowedIp};

const BUF: usize = 65_536;
/// Handshakes per second before boringtun starts answering with cookies.
const HANDSHAKE_RATE: u64 = 100;

struct Peer {
    key: [u8; 32],
    ip: Ipv4Addr,
    /// Session index prefix; boringtun puts it in the top 24 bits.
    index: u32,
    tunnel: Mutex<Tunn>,
    endpoint: Mutex<Option<DatagramPath>>,
}

impl Peer {
    fn tunnel(&self) -> std::sync::MutexGuard<'_, Tunn> {
        self.tunnel.lock().unwrap_or_else(PoisonError::into_inner)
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

fn accept_to_hub(server_ip: Ipv4Addr, packet: &[u8]) -> bool {
    ipv4_flow(packet).is_some_and(|flow| flow.dst == server_ip)
}

fn accept_from_hub(server_ip: Ipv4Addr, packet: &[u8]) -> Option<Ipv4Addr> {
    let flow = ipv4_flow(packet)?;
    (flow.src == server_ip).then_some(flow.dst)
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
        let addr = AllowedIp { addr: IpAddr::V4(crate::config::server_ip(spec.network)), cidr: spec.network.prefix() };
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
            server_ip: crate::config::server_ip(spec.network),
            limiter: Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE)),
            secret,
            public,
            udp: Arc::new(udp),
            tun,
            peers: RwLock::new(Peers::default()),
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

    /// Replaces the peer set, keeping sessions of unchanged peers.
    pub fn apply(&self, specs: &[PeerSpec]) {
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
                            tunnel: Mutex::new(tunn),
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
    }

    /// Per-peer handshake time and traffic counters.
    pub fn stats(&self) -> HashMap<[u8; 32], PeerStats> {
        let t = now();
        self.peers()
            .keys
            .values()
            .map(|p| {
                let (since, tx, rx, _, _) = p.tunnel().stats();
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
            let mut tunnel = peer.tunnel();
            match tunnel.decapsulate(Some(src.remote.ip()), &buf[..n], &mut out) {
                TunnResult::WriteToNetwork(p) => {
                    send(&self.udp, p, Some(src));
                    // This queue contains only locally generated hub traffic.
                    while let TunnResult::WriteToNetwork(p) = tunnel.decapsulate(None, &[], &mut out) {
                        send(&self.udp, p, Some(src));
                    }
                    *peer.endpoint.lock().unwrap_or_else(PoisonError::into_inner) = Some(src);
                }
                TunnResult::WriteToTunnelV4(p, from) if from == peer.ip => {
                    *peer.endpoint.lock().unwrap_or_else(PoisonError::into_inner) = Some(src);
                    drop(tunnel);
                    self.route(p);
                }
                _ => {}
            }
        }
    }

    /// Delivers a decrypted packet addressed to the hub to its TUN device;
    /// peer-to-peer packets are unconditionally dropped.
    fn route(&self, packet: &[u8]) {
        if accept_to_hub(self.server_ip, packet) {
            // A full TUN queue means the kernel is overloaded; drop like a router would.
            // SAFETY: `packet` is a valid buffer of `packet.len()` bytes.
            let _ = unsafe { libc::write(self.tun.get_ref().as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
        }
    }

    fn encapsulate(&self, to: &Peer, packet: &[u8], out: &mut [u8]) {
        let endpoint = to.endpoint();
        if let TunnResult::WriteToNetwork(p) = to.tunnel().encapsulate(packet, out) {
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
            let Some(dst) = accept_from_hub(self.server_ip, &buf[..n]) else { continue };
            let Some(peer) = self.peers().addresses.get(&dst).cloned() else { continue };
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
                if let TunnResult::WriteToNetwork(pkt) = p.tunnel().update_timers(&mut out) {
                    send(&self.udp, pkt, endpoint);
                }
            }
            if n.is_multiple_of(4) {
                self.limiter.reset_count();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
        p[9] = 17;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..].copy_from_slice(payload);
        p
    }

    fn dgram_pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        // SAFETY: `fds` points to 2 ints; CLOEXEC and NONBLOCK prevent leaks and test hangs.
        let rc =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", io::Error::last_os_error());
        // SAFETY: both descriptors were freshly created by `socketpair`.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn route_predicates_allow_only_server_traffic() {
        let server_ip = Ipv4Addr::new(10, 77, 0, 1);
        let peer_a = Ipv4Addr::new(10, 77, 0, 2);
        let peer_b = Ipv4Addr::new(10, 77, 0, 3);

        assert!(accept_to_hub(server_ip, &ipv4_packet(peer_a, server_ip, b"ctl")));
        assert!(!accept_to_hub(server_ip, &ipv4_packet(peer_a, peer_b, b"p2p")));
        assert!(!accept_to_hub(server_ip, &[0x60; 40]));

        assert_eq!(accept_from_hub(server_ip, &ipv4_packet(server_ip, peer_a, b"ctl")), Some(peer_a));
        assert_eq!(accept_from_hub(server_ip, &ipv4_packet(peer_a, peer_b, b"p2p")), None);
        assert_eq!(accept_from_hub(server_ip, &[0x60; 40]), None);
    }

    #[tokio::test]
    async fn hub_drops_peer_to_peer_packets_and_passes_device_to_server_traffic() {
        let server_ip = Ipv4Addr::new(10, 77, 0, 1);
        let alice_ip = Ipv4Addr::new(10, 77, 0, 2);
        let bob_ip = Ipv4Addr::new(10, 77, 0, 3);
        let hub_secret = StaticSecret::from([9; 32]);
        let hub_public = PublicKey::from(&hub_secret);
        let alice_secret = StaticSecret::from([7; 32]);
        let bob_secret = StaticSecret::from([5; 32]);
        let alice_key = PublicKey::from(&alice_secret).to_bytes();
        let bob_key = PublicKey::from(&bob_secret).to_bytes();

        let (tun_write, tun_read) = dgram_pair();
        let udp_hub = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_bob = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bob_addr: SocketAddr = udp_bob.local_addr().unwrap();

        let hub = Userspace {
            iface: "warren-test".to_string(),
            server_ip,
            limiter: Arc::new(RateLimiter::new(&hub_public, HANDSHAKE_RATE)),
            secret: hub_secret,
            public: hub_public,
            udp: udp_hub,
            // SAFETY: `tun_write` is an `OwnedFd` kept alive by the `AsyncFd` until drop.
            tun: unsafe { AsyncFd::register(tun_write) }.unwrap(),
            peers: RwLock::new(Peers::default()),
            next_index: AtomicU32::new(1),
            tasks: Mutex::new(Vec::new()),
        };
        hub.apply(&[PeerSpec { key: alice_key, ip: alice_ip }, PeerSpec { key: bob_key, ip: bob_ip }]);

        // Complete a real handshake for bob and set its endpoint so we can detect any stray forwarded packet.
        let mut client_bob = Tunn::new(bob_secret, hub_public, None, None, 2, None);
        let (mut cbuf, mut hbuf) = ([0u8; 256], [0u8; 256]);
        let TunnResult::WriteToNetwork(init) = client_bob.format_handshake_initiation(&mut cbuf, false) else {
            panic!("missing initiation");
        };
        let bob = hub.peers().keys.get(&bob_key).unwrap().clone();
        *bob.endpoint.lock().unwrap() = Some(DatagramPath { remote: bob_addr, local: IpAddr::V4(Ipv4Addr::LOCALHOST) });
        let TunnResult::WriteToNetwork(resp) = bob.tunnel().decapsulate(None, init, &mut hbuf) else {
            panic!("missing handshake response");
        };
        let TunnResult::WriteToNetwork(confirm) = client_bob.decapsulate(None, resp, &mut cbuf) else {
            panic!("missing handshake confirmation");
        };
        assert!(matches!(bob.tunnel().decapsulate(None, confirm, &mut hbuf), TunnResult::Done));

        // Peer-to-peer packet decrypted by hub must be dropped (neither written to TUN nor sent to bob).
        let p2p = ipv4_packet(alice_ip, bob_ip, b"peer-to-peer");
        hub.route(&p2p);
        let mut tun_buf = [0u8; 256];
        // SAFETY: `tun_buf` is valid for writes up to its length.
        let n = unsafe { libc::read(tun_read.as_raw_fd(), tun_buf.as_mut_ptr().cast(), tun_buf.len()) };
        assert_eq!(n, -1);
        assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(udp_bob.try_recv(&mut [0u8; 256]).unwrap_err().kind(), io::ErrorKind::WouldBlock);

        // Device -> server_ip packet is delivered to TUN.
        let to_server = ipv4_packet(alice_ip, server_ip, b"hello-server");
        hub.route(&to_server);
        // SAFETY: `tun_buf` is valid for writes up to its length.
        let n = unsafe { libc::read(tun_read.as_raw_fd(), tun_buf.as_mut_ptr().cast(), tun_buf.len()) };
        assert_eq!(usize::try_from(n).unwrap(), to_server.len());
        assert_eq!(&tun_buf[..to_server.len()], to_server.as_slice());

        // server_ip -> device packet is encapsulated and sent to bob.
        let from_server = ipv4_packet(server_ip, bob_ip, b"hello-device");
        assert_eq!(accept_from_hub(server_ip, &from_server), Some(bob_ip));
        let mut out = [0u8; 256];
        hub.encapsulate(&bob, &from_server, &mut out);
        let (udp_n, _) =
            tokio::time::timeout(Duration::from_secs(1), udp_bob.recv_from(&mut cbuf)).await.unwrap().unwrap();
        let TunnResult::WriteToTunnelV4(decrypted, src) = client_bob.decapsulate(None, &cbuf[..udp_n], &mut hbuf)
        else {
            panic!("expected decrypted packet from hub");
        };
        assert_eq!(src, server_ip);
        assert_eq!(decrypted, from_server.as_slice());
    }
}
