//! Round-trip probes for direct E2EE peer paths (Probe v2 authenticated).

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const SILENCE: Duration = Duration::from_secs(8);

pub const V2_REQ_LEN: usize = 37;
pub const V2_REPLY_LEN: usize = 21;

pub const V2_REQ: u8 = 3;
pub const V2_REPLY: u8 = 4;

/// Builds a Probe v2 request packet (`[3, local_ip[4], nonce[16], request_mac[16]]`).
pub fn build_v2_request(local: Ipv4Addr, peer: Ipv4Addr, shared: &[u8; 32], nonce: &[u8; 16]) -> [u8; V2_REQ_LEN] {
    let mut packet = [0; V2_REQ_LEN];
    packet[0] = V2_REQ;
    packet[1..5].copy_from_slice(&local.octets());
    packet[5..21].copy_from_slice(nonce);
    packet[21..37].copy_from_slice(&warren_proto::relay::direct_request_mac(shared, local, peer, nonce));
    packet
}

/// Builds a Probe v2 reply packet (`[4, local_ip[4], proof[16]]`).
pub fn build_v2_reply(local: Ipv4Addr, challenger: Ipv4Addr, shared: &[u8; 32], nonce: &[u8]) -> [u8; V2_REPLY_LEN] {
    let mut reply = [0; V2_REPLY_LEN];
    reply[0] = V2_REPLY;
    reply[1..5].copy_from_slice(&local.octets());
    reply[5..21].copy_from_slice(&warren_proto::relay::direct_proof(shared, challenger, local, nonce));
    reply
}

/// One peer path's outstanding challenge and last authenticated round trip.
#[derive(Default)]
pub struct Probe {
    pending: Option<([u8; 16], Instant)>,
    heard: Option<Instant>,
}

impl Probe {
    /// Returns whether a recent response proved both directions work.
    pub fn alive(&self, now: Instant) -> bool {
        self.heard.is_some_and(|heard| now.duration_since(heard) < SILENCE)
    }

    /// Returns whether a response was heard within `ttl`.
    pub fn recently_heard(&self, now: Instant, ttl: Duration) -> bool {
        self.heard.is_some_and(|heard| now.duration_since(heard) < ttl)
    }

    /// Returns when the last heard response expires relative to `ttl`.
    pub fn expiry(&self, ttl: Duration) -> Option<Instant> {
        self.heard.map(|heard| heard + ttl)
    }

    fn next_nonce(&self, now: Instant) -> Option<([u8; 16], Instant)> {
        // Keep the same outstanding challenge while the other watcher's
        // independently scheduled receive loop is handling it.
        if let Some(pending) = self.pending.filter(|(_, sent)| now.duration_since(*sent) < SILENCE) {
            Some(pending)
        } else {
            let nonce = crate::state::random_bytes::<16>().ok()?;
            Some((nonce, now))
        }
    }

    pub fn send_v2(
        &mut self,
        socket: &UdpSocket,
        target: SocketAddr,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        shared: &[u8; 32],
        now: Instant,
    ) {
        let Some((nonce, sent)) = self.next_nonce(now) else { return };
        let packet = build_v2_request(local, peer, shared, &nonce);
        if socket.send_to(&packet, target).is_ok() {
            self.pending = Some((nonce, sent));
        }
    }

    pub fn receive_v2(&mut self, packet: &[u8], now: Instant, proof: impl FnOnce([u8; 16]) -> [u8; 16]) -> bool {
        if packet.len() != V2_REPLY_LEN || packet[0] != V2_REPLY {
            return false;
        }
        if self.pending.is_some_and(|(nonce, sent)| {
            now.duration_since(sent) < SILENCE && warren_proto::codec::ct_eq(&packet[5..], &proof(nonce))
        }) {
            self.pending = None;
            self.heard = Some(now);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fresh_matching_responses_extend_liveness() {
        let now = Instant::now();
        let nonce = [7; 16];
        let mut p = Probe { pending: Some((nonce, now)), heard: None };
        let mut packet = vec![V2_REPLY];
        packet.extend_from_slice(&[10, 77, 0, 3]);
        packet.extend_from_slice(&[8; 16]);
        assert!(!p.receive_v2(&packet, now, |n| n));
        assert!(!p.alive(now));
        packet[5..].copy_from_slice(&nonce);
        packet[0] = V2_REQ;
        assert!(!p.receive_v2(&packet, now, |n| n));
        assert!(!p.alive(now), "requests do not prove round trips");
        packet[0] = V2_REPLY;
        assert!(p.receive_v2(&packet, now, |n| n));
        assert!(p.alive(now));
        assert!(!p.receive_v2(&packet, now + SILENCE, |n| n));
        assert!(!p.alive(now + SILENCE), "replays do not refresh liveness");
        p.pending = Some((nonce, now));
        assert!(!p.receive_v2(&packet, now + SILENCE, |n| n));
        assert!(!p.alive(now + SILENCE), "late responses do not refresh liveness");
    }

    #[test]
    fn v2_probe_request_and_reply_roundtrip() {
        let local = Ipv4Addr::new(10, 77, 0, 2);
        let peer = Ipv4Addr::new(10, 77, 0, 3);
        let shared = [0x42; 32];
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let target = rx.local_addr().unwrap();

        let mut p = Probe::default();
        let t0 = Instant::now();
        let mut buf = [0u8; 64];

        p.send_v2(&tx, target, local, peer, &shared, t0);
        let (n, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!((n, buf[0]), (V2_REQ_LEN, V2_REQ));
        assert_eq!(&buf[1..5], &local.octets());
        let nonce: [u8; 16] = buf[5..21].try_into().unwrap();
        assert_eq!(&buf[21..37], &warren_proto::relay::direct_request_mac(&shared, local, peer, &nonce));

        let v2_reply = build_v2_reply(peer, local, &shared, &buf[5..21]);
        assert!(p.receive_v2(&v2_reply, t0, |n| warren_proto::relay::direct_proof(&shared, local, peer, &n)));
        assert!(p.alive(t0));
    }
}
