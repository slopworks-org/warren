//! Routes WireGuard datagrams by overlay address. Sessions contain envelope
//! credentials and NAT bindings only. A change of source requires an
//! authenticated return-path challenge before it can receive any peer data.

use crate::udp::{self, DatagramPath};

use crate::db::Device;
use crate::state::{AppState, Snapshot};
use crate::util::random;
use std::collections::{HashMap, hash_map::Entry};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use warren_proto::relay::{Direction, HEADER, Header, MAX_FRAME, Window};

const BINDING_TTL: Duration = Duration::from_secs(90);
const CHALLENGE_TTL: Duration = Duration::from_secs(10);

fn canonical_remote(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

struct Session {
    device: i64,
    public_key: String,
    client: [u8; 16],
    secret: [u8; 32],
    received: Window,
    sent: u64,
    bound: Option<(DatagramPath, Instant)>,
    pending: Option<(DatagramPath, u64, Instant)>,
}

impl Session {
    fn new(device: &Device, client: [u8; 16]) -> Self {
        Self {
            device: device.id,
            public_key: device.public_key.clone(),
            client,
            secret: random(),
            received: Window::default(),
            sent: 0,
            bound: None,
            pending: None,
        }
    }

    fn address(&self, now: Instant) -> Option<DatagramPath> {
        self.bound.filter(|(_, t)| now.duration_since(*t) < BINDING_TTL).map(|(a, _)| a)
    }
}

#[derive(Default)]
pub(crate) struct Relay {
    sessions: HashMap<Ipv4Addr, Session>,
    /// Cleared under the relay lock before the backend can change any hub peers.
    pub(crate) installed: Option<Arc<Snapshot>>,
}

impl Relay {
    pub(crate) fn retain(&mut self, snap: &Snapshot) {
        self.sessions.retain(|ip, s| {
            snap.active_device(s.device).is_some_and(|d| d.address == *ip && d.public_key == s.public_key)
        });
    }

    pub(crate) fn bound_addresses(&self, now: Instant) -> HashMap<Ipv4Addr, SocketAddr> {
        self.sessions
            .iter()
            .filter_map(|(&ip, s)| s.address(now).map(|path| (ip, canonical_remote(path.remote))))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn set_bound_for_test(&mut self, ip: Ipv4Addr, remote: SocketAddr, now: Instant) {
        if let Some(s) = self.sessions.get_mut(&ip) {
            s.bound = Some((DatagramPath { remote, local: Ipv4Addr::LOCALHOST.into() }, now));
        }
    }

    pub(crate) fn credential(&mut self, d: &Device, client: [u8; 16], new_poll: bool) -> Option<([u8; 32], bool)> {
        let session = match self.sessions.entry(d.address) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if new_poll => entry.insert(Session::new(d, client)),
            Entry::Vacant(_) => return None,
        };
        let mut binding_cleared = false;
        if session.client != client || session.public_key != d.public_key || session.device != d.id {
            // A sleeping poll from the previous process must not take its session back.
            if !new_poll {
                return None;
            }
            binding_cleared = session.bound.is_some();
            *session = Session::new(d, client);
        }
        Some((session.secret, binding_cleared))
    }

    fn process(
        &mut self,
        snap: &Snapshot,
        addr: DatagramPath,
        packet: &[u8],
        out: &mut [u8],
        now: Instant,
    ) -> (Option<(DatagramPath, usize)>, bool) {
        let Some(src) = Header::parse(packet).map(|h| h.src) else { return (None, false) };
        let Some(s) = self.sessions.get_mut(&src) else { return (None, false) };
        let Some(h) = Header::verify(packet, &s.secret, Direction::Up) else { return (None, false) };
        if h.dst == src {
            if s.pending
                .is_some_and(|(a, token, t)| a == addr && token == h.seq && now.duration_since(t) < CHALLENGE_TTL)
            {
                let prev = s.address(now).map(|p| canonical_remote(p.remote));
                let next = canonical_remote(addr.remote);
                s.bound = Some((addr, now));
                s.pending = None;
                return (None, prev != Some(next));
            }
            return (None, false);
        }
        if !s.received.accept(h.seq) {
            return (None, false);
        }
        if h.dst.is_unspecified() {
            if s.address(now) == Some(addr) {
                s.bound = Some((addr, now));
                return (None, false);
            }
            let challenge = u64::from_be_bytes(random());
            s.pending = Some((addr, challenge, now));
            let reply = Header { src: Ipv4Addr::UNSPECIFIED, dst: src, seq: challenge };
            return (reply.seal(&s.secret, Direction::Down, &[], out).map(|n| (addr, n)), false);
        }
        let pair = (src, h.dst);
        if s.address(now) != Some(addr)
            || !snap.acl.e2ee.contains(&pair)
            || self.installed.as_ref().is_none_or(|installed| !installed.same_hub_policy(snap))
        {
            return (None, false);
        }
        let Some(dest) = self.sessions.get_mut(&h.dst) else { return (None, false) };
        let Some(to) = dest.address(now) else { return (None, false) };
        let Some(seq) = dest.sent.checked_add(1) else { return (None, false) };
        dest.sent = seq;
        let reply = Header { seq, ..h };
        (reply.seal(&dest.secret, Direction::Down, &packet[HEADER..], out).map(|n| (to, n)), false)
    }
}

pub(crate) async fn serve(state: Arc<AppState>, socket: UdpSocket) {
    // One extra byte detects truncated oversized datagrams on Linux.
    let mut input = [0; MAX_FRAME + 1];
    let mut output = [0; MAX_FRAME];
    loop {
        let (n, addr) = udp::next_datagram(&socket, &mut input, "relay").await;
        // Rebuild takes this same lock across snapshot publication and session
        // invalidation. An obsolete decision can never send after revocation.
        let bound_changed = {
            let mut relay = state.relay.lock().unwrap_or_else(PoisonError::into_inner);
            let (reply, bound_changed) =
                relay.process(&state.snapshot(), addr, &input[..n], &mut output, Instant::now());
            if let Some((to, n)) = reply {
                udp::send(&socket, to, &output[..n]);
            }
            bound_changed
        };
        if bound_changed {
            state.notify_agents();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use std::net::SocketAddr;
    use warren_proto::codec;

    fn device(db: &Db, owner: i64, host: u8) -> Device {
        let ip = Ipv4Addr::new(10, 77, 0, host);
        let id = db.create_device(owner, "node", &codec::encode_key(&[host; 32]), ip).unwrap();
        db.device(id).unwrap().unwrap()
    }

    fn path(port: u16) -> DatagramPath {
        DatagramPath { remote: SocketAddr::from(([192, 0, 2, 9], port)), local: Ipv4Addr::new(192, 0, 2, 1).into() }
    }

    fn frame(src: Ipv4Addr, dst: Ipv4Addr, seq: u64, key: &[u8; 32], data: &[u8]) -> Vec<u8> {
        let mut f = vec![0; HEADER + data.len()];
        Header { src, dst, seq }.seal(key, Direction::Up, data, &mut f).unwrap();
        f
    }

    fn bind(relay: &mut Relay, snap: &Snapshot, ip: Ipv4Addr, key: &[u8; 32], at: DatagramPath, seq: u64) -> bool {
        let now = Instant::now();
        let mut out = [0; MAX_FRAME];
        let request = frame(ip, Ipv4Addr::UNSPECIFIED, seq, key, &[]);
        assert_eq!(relay.process(snap, at, &request, &mut out, now), (Some((at, HEADER)), false));
        let reply = Header::verify(&out[..HEADER], key, Direction::Down).unwrap();
        let confirm = frame(ip, ip, reply.seq, key, &[]);
        assert_eq!(relay.process(snap, path(1), &confirm, &mut out, now), (None, false));
        assert_ne!(relay.sessions[&ip].address(now), Some(path(1)));
        let (send, changed) = relay.process(snap, at, &confirm, &mut out, now);
        assert!(send.is_none());
        assert_eq!(relay.sessions[&ip].address(now), Some(at));
        assert_eq!(relay.process(snap, path(1), &request, &mut out, now), (None, false), "replayed registration");
        changed
    }

    #[test]
    fn only_a_bound_authorized_session_can_forward_and_rebind() {
        let db = Db::memory().unwrap();
        let user = db.create_user("test", "unused", "user").unwrap();
        let (a, b) = (device(&db, user.id, 2), device(&db, user.id, 3));
        let (src, dst) = (a.address, b.address);
        let mut snap = Snapshot::default();
        snap.users.insert(user.id, user);
        snap.devices.insert(a.id, a.clone());
        snap.devices.insert(b.id, b.clone());
        snap.device_by_ip.extend([(src, a.id), (dst, b.id)]);
        snap.acl.e2ee.extend([(src, dst), (dst, src)]);
        let mut r = Relay::default();
        let ((ka, cleared_a), (kb, cleared_b)) =
            (r.credential(&a, [1; 16], true).unwrap(), r.credential(&b, [2; 16], true).unwrap());
        assert!(!cleared_a && !cleared_b);
        assert_ne!(ka, kb);
        assert!(bind(&mut r, &snap, src, &ka, path(10), 1), "first bind must report change");
        assert!(bind(&mut r, &snap, dst, &kb, path(20), 1), "first bind must report change");
        let mut wg = [0; 32];
        wg[0] = 4;
        let mut out = [0; MAX_FRAME];
        let packet = |seq| frame(src, dst, seq, &ka, &wg);
        let mut pass = |r: &mut Relay, s: &Snapshot, at, p: &[u8]| r.process(s, at, p, &mut out, Instant::now()).0;
        assert!(pass(&mut r, &snap, path(10), &frame(src, dst, 2, &kb, &wg)).is_none());
        assert!(pass(&mut r, &snap, path(99), &packet(2)).is_none());
        // A newly published peer set remains unavailable with the old hub policy and throughout a retry.
        r.installed = Some(Arc::new(Snapshot {
            peers: vec![crate::wg::PeerSpec { key: [9; 32], ip: src }],
            ..Snapshot::default()
        }));
        assert!(pass(&mut r, &snap, path(10), &packet(3)).is_none());
        r.installed = None;
        assert!(pass(&mut r, &snap, path(10), &packet(4)).is_none());
        r.installed = Some(Arc::new(Snapshot::default()));
        assert_eq!(pass(&mut r, &snap, path(10), &packet(5)), Some((path(20), 64)));
        assert!(pass(&mut r, &snap, path(10), &packet(5)).is_none());
        assert_eq!(&out[HEADER..64], &wg);
        assert!(Header::verify(&out[..64], &kb, Direction::Down).is_some());
        assert!(Header::verify(&out[..64], &ka, Direction::Up).is_none());
        assert!(bind(&mut r, &snap, src, &ka, path(11), 6), "rebind to new port must report change");
        let mut send =
            |r: &mut Relay, s: &Snapshot, at, seq| r.process(s, at, &packet(seq), &mut out, Instant::now()).0;
        assert!(send(&mut r, &snap, path(10), 7).is_none());
        assert!(send(&mut r, &snap, path(11), 8).is_some());
        snap.acl.e2ee.clear();
        assert!(send(&mut r, &snap, path(11), 9).is_none(), "ACL withdrawal");
        snap.acl.e2ee.insert((src, dst));
        snap.devices.get_mut(&b.id).unwrap().enabled = false;
        snap.device_by_ip.remove(&dst);
        r.retain(&snap);
        assert_eq!(r.credential(&a, [1; 16], false), Some((ka, false)));
        assert_eq!(r.credential(&b, [2; 16], false), None);
        assert!(!r.sessions.contains_key(&dst));
        assert!(send(&mut r, &snap, path(11), 10).is_none(), "disabled destination");
        let (ka_new, cleared) = r.credential(&a, [3; 16], true).unwrap();
        assert_ne!(ka_new, ka);
        assert!(cleared, "replacing a bound session must report binding_cleared");
        assert_eq!(r.credential(&a, [1; 16], false), None);
        assert!(send(&mut r, &snap, path(11), 11).is_none(), "previous session");
    }

    #[test]
    fn bound_addresses_canonicalizes_mapped_v6_and_tracks_changes() {
        let db = Db::memory().unwrap();
        let user = db.create_user("test", "unused", "user").unwrap();
        let a = device(&db, user.id, 2);
        let mut snap = Snapshot::default();
        snap.users.insert(user.id, user);
        snap.devices.insert(a.id, a.clone());
        snap.device_by_ip.insert(a.address, a.id);

        let mut r = Relay::default();
        let (key, _) = r.credential(&a, [1; 16], true).unwrap();
        let mapped = DatagramPath {
            remote: SocketAddr::from((std::net::Ipv6Addr::from_bits(0x0000_ffff_cb00_7105), 41000)),
            local: Ipv4Addr::new(192, 0, 2, 1).into(),
        };
        let t0 = Instant::now();
        let mut out = [0; MAX_FRAME];
        let req1 = frame(a.address, Ipv4Addr::UNSPECIFIED, 1, &key, &[]);
        assert_eq!(r.process(&snap, mapped, &req1, &mut out, t0), (Some((mapped, HEADER)), false));
        let challenge = Header::verify(&out[..HEADER], &key, Direction::Down).unwrap().seq;
        let conf1 = frame(a.address, a.address, challenge, &key, &[]);
        assert_eq!(r.process(&snap, mapped, &conf1, &mut out, t0), (None, true));

        let expected: SocketAddr = "203.0.113.5:41000".parse().unwrap();
        assert_eq!(r.bound_addresses(t0), HashMap::from([(a.address, expected)]));
        assert!(r.bound_addresses(t0 + BINDING_TTL).is_empty(), "expired bindings must be omitted");

        // Routine TTL refresh from the exact same DatagramPath must NOT report bound_changed.
        let refresh = frame(a.address, Ipv4Addr::UNSPECIFIED, 2, &key, &[]);
        assert_eq!(r.process(&snap, mapped, &refresh, &mut out, t0 + Duration::from_secs(10)), (None, false));

        // Same canonical IPv4:port arriving as native V4 must NOT report bound_changed.
        let native_v4 = DatagramPath { remote: expected, local: Ipv4Addr::new(192, 0, 2, 1).into() };
        let req_same = frame(a.address, Ipv4Addr::UNSPECIFIED, 3, &key, &[]);
        assert_eq!(
            r.process(&snap, native_v4, &req_same, &mut out, t0 + Duration::from_secs(15)),
            (Some((native_v4, HEADER)), false)
        );
        let c2 = Header::verify(&out[..HEADER], &key, Direction::Down).unwrap().seq;
        let conf_same = frame(a.address, a.address, c2, &key, &[]);
        assert_eq!(r.process(&snap, native_v4, &conf_same, &mut out, t0 + Duration::from_secs(15)), (None, false));

        // Changing port MUST report bound_changed = true.
        let moved = DatagramPath { remote: "203.0.113.5:41001".parse().unwrap(), local: native_v4.local };
        let req_move = frame(a.address, Ipv4Addr::UNSPECIFIED, 4, &key, &[]);
        assert_eq!(
            r.process(&snap, moved, &req_move, &mut out, t0 + Duration::from_secs(20)),
            (Some((moved, HEADER)), false)
        );
        let c3 = Header::verify(&out[..HEADER], &key, Direction::Down).unwrap().seq;
        let conf_move = frame(a.address, a.address, c3, &key, &[]);
        assert_eq!(r.process(&snap, moved, &conf_move, &mut out, t0 + Duration::from_secs(20)), (None, true));
        assert_eq!(
            r.bound_addresses(t0 + Duration::from_secs(20)),
            HashMap::from([(a.address, "203.0.113.5:41001".parse().unwrap())])
        );
    }

    #[tokio::test]
    async fn serve_notifies_agents_when_bound_address_changes() {
        let config = crate::config::Config::from_toml("domain = 'warren.test'\n[tls]\nmode = 'self-signed'").unwrap();
        let certs = Arc::new(
            crate::tls::CertStore::new(
                crate::config::TlsMode::SelfSigned,
                std::path::PathBuf::new(),
                config.admin_host(),
                None,
                None,
            )
            .unwrap(),
        );
        let state =
            Arc::new(AppState::new(config, Db::memory().unwrap(), &[2; 32], [3; 32], certs, crate::wg::Backend::None));
        let user = state.db.create_user("alice", "unused", "user").unwrap();
        let dev = device(&state.db, user.id, 2);
        state.rebuild().unwrap();
        let (key, _) = state.relay.lock().unwrap().credential(&dev, [1; 16], true).unwrap();

        let server_sock = udp::bind(0).unwrap();
        let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, server_sock.local_addr().unwrap().port()));
        let mut rx = state.subscribe();
        let task = tokio::spawn(serve(Arc::clone(&state), server_sock));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let req = frame(dev.address, Ipv4Addr::UNSPECIFIED, 1, &key, &[]);
        client.send_to(&req, server_addr).await.unwrap();
        let mut buf = [0; MAX_FRAME];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf)).await.unwrap().unwrap();
        let challenge = Header::verify(&buf[..n], &key, Direction::Down).unwrap().seq;
        let conf = frame(dev.address, dev.address, challenge, &key, &[]);
        client.send_to(&conf, server_addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), rx.changed()).await.unwrap().unwrap();

        // Routine refresh from the same socket must NOT wake agents.
        let refresh = frame(dev.address, Ipv4Addr::UNSPECIFIED, 2, &key, &[]);
        client.send_to(&refresh, server_addr).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(100), rx.changed()).await.is_err());

        task.abort();
    }
}
