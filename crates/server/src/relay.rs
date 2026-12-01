//! Routes WireGuard datagrams by overlay address. Sessions contain envelope
//! credentials and NAT bindings only. A change of source requires an
//! authenticated return-path challenge before it can receive any peer data.

use crate::udp::{self, DatagramPath};

use crate::db::Device;
use crate::state::{AppState, Snapshot};
use crate::util::random;
use std::collections::{HashMap, hash_map::Entry};
use std::net::Ipv4Addr;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use warren_proto::relay::{Direction, HEADER, Header, MAX_FRAME, Window};

const BINDING_TTL: Duration = Duration::from_secs(90);
const CHALLENGE_TTL: Duration = Duration::from_secs(10);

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
    /// Cleared under the relay lock before the backend can change any forwarding rules.
    pub(crate) installed: Option<Arc<Snapshot>>,
}

impl Relay {
    pub(crate) fn retain(&mut self, snap: &Snapshot) {
        self.sessions.retain(|ip, s| {
            snap.active_device(s.device).is_some_and(|d| d.e2ee && d.address == *ip && d.public_key == s.public_key)
        });
    }

    pub(crate) fn credential(&mut self, d: &Device, client: [u8; 16], new_poll: bool) -> Option<[u8; 32]> {
        let session = match self.sessions.entry(d.address) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if new_poll => entry.insert(Session::new(d, client)),
            Entry::Vacant(_) => return None,
        };
        if session.client != client || session.public_key != d.public_key || session.device != d.id {
            // A sleeping poll from the previous process must not take its session back.
            if !new_poll {
                return None;
            }
            *session = Session::new(d, client);
        }
        Some(session.secret)
    }

    fn process(
        &mut self,
        snap: &Snapshot,
        addr: DatagramPath,
        packet: &[u8],
        out: &mut [u8],
        now: Instant,
    ) -> Option<(DatagramPath, usize)> {
        let src = Header::parse(packet)?.src;
        let s = self.sessions.get_mut(&src)?;
        let h = Header::verify(packet, &s.secret, Direction::Up)?;
        if h.dst == src {
            if s.pending
                .is_some_and(|(a, token, t)| a == addr && token == h.seq && now.duration_since(t) < CHALLENGE_TTL)
            {
                s.bound = Some((addr, now));
                s.pending = None;
            }
            return None;
        }
        if !s.received.accept(h.seq) {
            return None;
        }
        if h.dst.is_unspecified() {
            if s.address(now) == Some(addr) {
                s.bound = Some((addr, now));
                return None;
            }
            let challenge = u64::from_be_bytes(random());
            s.pending = Some((addr, challenge, now));
            let reply = Header { src: Ipv4Addr::UNSPECIFIED, dst: src, seq: challenge };
            return Some((addr, reply.seal(&s.secret, Direction::Down, &[], out)?));
        }
        let pair = (src, h.dst);
        if s.address(now) != Some(addr)
            || !snap.acl.e2ee.contains(&pair)
            || !self.installed.as_ref()?.acl.e2ee.contains(&pair)
        {
            return None;
        }
        let dest = self.sessions.get_mut(&h.dst)?;
        let to = dest.address(now)?;
        dest.sent = dest.sent.checked_add(1)?;
        let reply = Header { seq: dest.sent, ..h };
        Some((to, reply.seal(&dest.secret, Direction::Down, &packet[HEADER..], out)?))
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
        let mut relay = state.relay.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((to, n)) = relay.process(&state.snapshot(), addr, &input[..n], &mut output, Instant::now()) {
            udp::send(&socket, to, &output[..n]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, DeviceKind};
    use std::net::SocketAddr;
    use warren_proto::codec;

    fn device(db: &Db, owner: i64, host: u8) -> Device {
        let ip = Ipv4Addr::new(10, 77, 0, host);
        let id = db.create_device(owner, "node", &codec::encode_key(&[host; 32]), ip, DeviceKind::Agent).unwrap();
        db.enable_e2ee(id, &codec::encode_key(&[host; 32])).unwrap();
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

    fn bind(relay: &mut Relay, snap: &Snapshot, ip: Ipv4Addr, key: &[u8; 32], at: DatagramPath, seq: u64) {
        let now = Instant::now();
        let mut out = [0; MAX_FRAME];
        let request = frame(ip, Ipv4Addr::UNSPECIFIED, seq, key, &[]);
        assert_eq!(relay.process(snap, at, &request, &mut out, now), Some((at, HEADER)));
        let reply = Header::verify(&out[..HEADER], key, Direction::Down).unwrap();
        let confirm = frame(ip, ip, reply.seq, key, &[]);
        assert!(relay.process(snap, path(1), &confirm, &mut out, now).is_none());
        assert_ne!(relay.sessions[&ip].address(now), Some(path(1)));
        assert!(relay.process(snap, at, &confirm, &mut out, now).is_none());
        assert_eq!(relay.sessions[&ip].address(now), Some(at));
        assert!(relay.process(snap, path(1), &request, &mut out, now).is_none(), "replayed registration");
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
        let (ka, kb) = (r.credential(&a, [1; 16], true).unwrap(), r.credential(&b, [2; 16], true).unwrap());
        assert_ne!(ka, kb);
        bind(&mut r, &snap, src, &ka, path(10), 1);
        bind(&mut r, &snap, dst, &kb, path(20), 1);
        let mut wg = [0; 32];
        wg[0] = 4;
        let mut out = [0; MAX_FRAME];
        let packet = |seq| frame(src, dst, seq, &ka, &wg);
        let mut pass = |r: &mut Relay, s: &Snapshot, at, p: &[u8]| r.process(s, at, p, &mut out, Instant::now());
        assert!(pass(&mut r, &snap, path(10), &frame(src, dst, 2, &kb, &wg)).is_none());
        assert!(pass(&mut r, &snap, path(99), &packet(2)).is_none());
        // A newly published pair remains unavailable with the old hub policy and throughout a retry.
        r.installed = Some(Arc::new(Snapshot::default()));
        assert!(pass(&mut r, &snap, path(10), &packet(3)).is_none());
        r.installed = None;
        assert!(pass(&mut r, &snap, path(10), &packet(4)).is_none());
        r.installed = Some(Arc::new(Snapshot { acl: snap.acl.clone(), ..Snapshot::default() }));
        assert_eq!(pass(&mut r, &snap, path(10), &packet(5)), Some((path(20), 64)));
        assert!(pass(&mut r, &snap, path(10), &packet(5)).is_none());
        assert_eq!(&out[HEADER..64], &wg);
        assert!(Header::verify(&out[..64], &kb, Direction::Down).is_some());
        assert!(Header::verify(&out[..64], &ka, Direction::Up).is_none());
        bind(&mut r, &snap, src, &ka, path(11), 6);
        let mut send = |r: &mut Relay, s: &Snapshot, at, seq| r.process(s, at, &packet(seq), &mut out, Instant::now());
        assert!(send(&mut r, &snap, path(10), 7).is_none());
        assert!(send(&mut r, &snap, path(11), 8).is_some());
        snap.acl.e2ee.clear();
        assert!(send(&mut r, &snap, path(11), 9).is_none(), "ACL withdrawal");
        snap.acl.e2ee.insert((src, dst));
        snap.devices.get_mut(&b.id).unwrap().enabled = false;
        snap.device_by_ip.remove(&dst);
        r.retain(&snap);
        assert_eq!(r.credential(&a, [1; 16], false), Some(ka));
        assert_eq!(r.credential(&b, [2; 16], false), None);
        assert!(!r.sessions.contains_key(&dst));
        assert!(send(&mut r, &snap, path(11), 10).is_none(), "disabled destination");
        assert_ne!(r.credential(&a, [3; 16], true).unwrap(), ka);
        assert_eq!(r.credential(&a, [1; 16], false), None);
        assert!(send(&mut r, &snap, path(11), 11).is_none(), "previous session");
    }
}
