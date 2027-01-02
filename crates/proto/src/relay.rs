//! Warren blind relay v1. The routing IDs are the devices' unique overlay IPv4
//! addresses. All integers are big-endian. The 32-byte header is source (4),
//! destination (4), sequence (8), and a truncated HMAC-SHA256 (16) over the
//! direction label, the first 16 bytes, and the complete WireGuard datagram.
//! Empty payloads are address registration (destination zero), return-path
//! challenge (source zero), or confirmation (source equals destination).

use crate::{AgentConfig, Error, Ipv4Cidr, Kv, PeerConfig, PeerRoute, RelayConfig, codec, mac};
use hmac::Mac;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use subtle::ConstantTimeEq;

/// Size of the routing and authentication envelope.
pub const HEADER: usize = 32;
/// Largest accepted datagram, including its envelope.
pub const MAX_FRAME: usize = HEADER + 1440;
/// Peer interface MTU, allowing for IPv6, UDP, WireGuard padding and the envelope.
pub const MTU: u32 = 1376;

/// The two authentication domains prevent reflection between relay and device.
#[derive(Clone, Copy)]
pub enum Direction {
    /// Device to relay.
    Up,
    /// Relay to device.
    Down,
}

impl Direction {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Up => b"warren-relay-v1/up",
            Self::Down => b"warren-relay-v1/down",
        }
    }
}

/// The visible routing fields. The relay never opens the inner WireGuard packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    /// Originating overlay address.
    pub src: Ipv4Addr,
    /// Destination overlay address.
    pub dst: Ipv4Addr,
    /// Per-session counter, or a one-use return-path challenge for confirmations.
    pub seq: u64,
}

fn tag(key: &[u8; 32], label: &[u8], head: &[u8], data: &[u8]) -> [u8; 32] {
    mac(key, label, &[head, data]).finalize().into_bytes().into()
}

/// Whether an IP address is a globally routable WAN address.
///
/// RFC 5737 TEST-NET ranges are accepted so documentation and test addresses
/// work without special cases. IPv6 accepts only global unicast (`2000::/3`).
#[must_use]
pub const fn is_routable_wan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(a == 0
                || a == 10
                || (a == 100 && (b & 0xc0) == 64)
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (b & 0xf0) == 16)
                || (a == 192 && b == 168)
                || a >= 224)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xe000) == 0x2000,
    }
}

/// Whether `addr` is an RFC 1918 IPv4 LAN endpoint with a non-zero port.
#[must_use]
pub const fn is_lan_endpoint(addr: SocketAddr) -> bool {
    matches!(addr, SocketAddr::V4(v4) if v4.ip().is_private() && v4.port() != 0)
}

/// Whether `addr` is an acceptable direct peer endpoint (LAN or routable WAN, non-zero port).
#[must_use]
pub const fn is_direct_endpoint(addr: SocketAddr) -> bool {
    addr.port() != 0 && (is_lan_endpoint(addr) || is_routable_wan_ip(addr.ip()))
}

/// Validate the entire routing policy before the agent changes either device.
pub(super) fn parse_config(kv: &Kv, cfg: &AgentConfig) -> Result<Option<RelayConfig>, Error> {
    if !["relay_port", "relay_secret", "e2ee_peer", "e2ee_route", "e2ee_exit"].iter().any(|key| kv.get(key).is_some()) {
        return Ok(None);
    }
    for key in ["relay_port", "relay_secret"] {
        if kv.get_all(key).nth(1).is_some() {
            return Err(Error::BadField(key));
        }
    }
    let port = kv.parse_field::<std::num::NonZeroU16>("relay_port")?.get();
    let secret = codec::hex_decode(kv.req("relay_secret")?)
        .and_then(|v| v.try_into().ok())
        .ok_or(Error::BadField("relay_secret"))?;
    let (own, _) = cfg.address.split_once('/').ok_or(Error::BadField("address"))?;
    let own: Ipv4Addr = own.parse().map_err(|_| Error::BadField("address"))?;
    let overlay = Ipv4Cidr::parse_overlay_network(&cfg.address).ok_or(Error::BadField("address"))?;
    let control = cfg.control.parse::<SocketAddrV4>().map_err(|_| Error::BadField("control"))?;
    let valid_ip = |ip: Ipv4Addr| ip != own && ip != *control.ip() && overlay.contains_ip(ip);
    let mut host_routes = BTreeSet::new();
    let mut claimed_subnets: Vec<Ipv4Cidr> = Vec::new();
    let mut peer_subnets: BTreeSet<(Ipv4Addr, Ipv4Cidr)> = BTreeSet::new();
    let mut keys: BTreeSet<_> = cfg.peers.iter().map(|p| p.public_key.clone()).collect();
    let mut peers = Vec::new();
    for row in kv.get_all("e2ee_peer") {
        let p = PeerConfig::parse(row, "e2ee_peer")?;
        let direct = p.endpoint.is_empty() || p.endpoint.parse::<SocketAddr>().is_ok_and(is_direct_endpoint);
        let Some(gw_ip) = p.overlay_ip().filter(|&ip| valid_ip(ip) && host_routes.insert(ip)) else {
            return Err(Error::BadField("e2ee_peer"));
        };
        if !direct || !keys.insert(p.public_key.clone()) {
            return Err(Error::BadField("e2ee_peer"));
        }
        let subnets = p.subnet_routes().map_err(|_| Error::BadField("e2ee_peer"))?;
        for cidr in subnets {
            if cidr.overlaps(overlay)
                || cidr.contains_ip(*control.ip())
                || cfg.gateway_routes.iter().any(|g| g.cidr.overlaps(cidr))
                || claimed_subnets.iter().any(|existing| existing.overlaps(cidr))
            {
                return Err(Error::BadField("e2ee_peer"));
            }
            claimed_subnets.push(cidr);
            peer_subnets.insert((gw_ip, cidr));
        }
        peers.push(p);
    }
    let mut routes = Vec::new();
    let mut seen_meta = BTreeSet::new();
    for row in kv.get_all("e2ee_route") {
        let route = PeerRoute::parse(row)?;
        if !peer_subnets.contains(&(route.gateway, route.cidr)) || !seen_meta.insert((route.gateway, route.cidr)) {
            return Err(Error::BadField("e2ee_route"));
        }
        routes.push(route);
    }
    Ok(Some(RelayConfig { port, secret, peers, routes }))
}

/// Authenticates a fresh direct-path challenge reply with the devices' static
/// X25519 shared secret in a separate protocol domain. Binding the challenger
/// and responder prevents a reflected request from proving the wrong direction.
#[must_use]
pub fn direct_proof(shared: &[u8; 32], challenger: Ipv4Addr, responder: Ipv4Addr, nonce: &[u8]) -> [u8; 16] {
    let mut ids = [0; 8];
    ids[..4].copy_from_slice(&challenger.octets());
    ids[4..].copy_from_slice(&responder.octets());
    let mac = tag(shared, b"warren-direct-proof-v1", &ids, nonce);
    let mut proof = [0; 16];
    proof.copy_from_slice(&mac[..16]);
    proof
}

/// Authenticates a Probe v2 direct-path request with the devices' static X25519
/// shared secret so receivers can verify the sender's overlay identity before
/// replying or tracking a roaming candidate.
#[must_use]
pub fn direct_request_mac(shared: &[u8; 32], challenger: Ipv4Addr, responder: Ipv4Addr, nonce: &[u8]) -> [u8; 16] {
    let mut ids = [0; 8];
    ids[..4].copy_from_slice(&challenger.octets());
    ids[4..].copy_from_slice(&responder.octets());
    let mac = tag(shared, b"warren-direct-req-v2", &ids, nonce);
    let mut out = [0; 16];
    out.copy_from_slice(&mac[..16]);
    out
}

/// Checks the public WireGuard message type and length before forwarding.
#[must_use]
pub fn wireguard(data: &[u8]) -> bool {
    match data.get(..4) {
        Some([1, 0, 0, 0]) => data.len() == 148,
        Some([2, 0, 0, 0]) => data.len() == 92,
        Some([3, 0, 0, 0]) => data.len() == 64,
        Some([4, 0, 0, 0]) => (32..=MAX_FRAME - HEADER).contains(&data.len()),
        _ => false,
    }
}

impl Header {
    fn valid(self, data: &[u8]) -> bool {
        if self.src.is_unspecified() || self.dst.is_unspecified() || self.src == self.dst {
            data.is_empty() && (!self.src.is_unspecified() || !self.dst.is_unspecified())
        } else {
            wireguard(data)
        }
    }

    /// Reads an untrusted routing header for key lookup. Call `verify` before use.
    #[must_use]
    pub fn parse(frame: &[u8]) -> Option<Self> {
        if !(HEADER..=MAX_FRAME).contains(&frame.len()) {
            return None;
        }
        let header = Self {
            src: Ipv4Addr::from(<[u8; 4]>::try_from(&frame[..4]).ok()?),
            dst: Ipv4Addr::from(<[u8; 4]>::try_from(&frame[4..8]).ok()?),
            seq: u64::from_be_bytes(frame[8..16].try_into().ok()?),
        };
        header.valid(&frame[HEADER..]).then_some(header)
    }

    /// Authenticates a complete frame and returns its verified header.
    #[must_use]
    pub fn verify(frame: &[u8], key: &[u8; 32], direction: Direction) -> Option<Self> {
        let header = Self::parse(frame)?;
        let mac = tag(key, direction.label(), &frame[..16], &frame[HEADER..]);
        bool::from(mac[..16].ct_eq(&frame[16..HEADER])).then_some(header)
    }

    /// Writes a frame into caller-owned storage, returning its exact length.
    #[must_use]
    pub fn seal(self, key: &[u8; 32], direction: Direction, data: &[u8], out: &mut [u8]) -> Option<usize> {
        if !self.valid(data) {
            return None;
        }
        let len = HEADER + data.len();
        let frame = out.get_mut(..len)?;
        frame[..4].copy_from_slice(&self.src.octets());
        frame[4..8].copy_from_slice(&self.dst.octets());
        frame[8..16].copy_from_slice(&self.seq.to_be_bytes());
        let mac = tag(key, direction.label(), &frame[..16], data);
        frame[16..HEADER].copy_from_slice(&mac[..16]);
        frame[HEADER..].copy_from_slice(data);
        Some(len)
    }
}

/// A 64-packet anti-replay window. Only authenticated counters may be recorded.
#[derive(Default)]
pub struct Window {
    high: u64,
    bits: u64,
}

impl Window {
    /// Admits reordered packets once. Counter zero is reserved.
    pub fn accept(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.high {
            self.bits = self.bits.checked_shl(u32::try_from(seq - self.high).unwrap_or(64)).unwrap_or(0);
            self.high = seq;
        }
        let Some(mask) = 1u64.checked_shl(u32::try_from(self.high - seq).unwrap_or(64)) else { return false };
        if self.bits & mask != 0 {
            return false;
        }
        self.bits |= mask;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authentication_covers_every_byte_and_direction() {
        let h = Header { src: [10, 0, 0, 2].into(), dst: [10, 0, 0, 3].into(), seq: 42 };
        let mut data = [0; 32];
        data[0] = 4;
        let mut frame = [0; 64];
        assert_eq!(h.seal(&[7; 32], Direction::Up, &data, &mut frame), Some(64));
        assert_eq!(crate::codec::hex_encode(&frame[16..32]), "3854f10bc5b6c8e209ff0de924dac786");
        let nonce: [u8; 16] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let proof = direct_proof(&[9; 32], h.src, h.dst, &nonce);
        assert_eq!(crate::codec::hex_encode(&proof), "233b7bc17a07a58d2ae8d0759c3d2e48");
        assert_ne!(proof, direct_proof(&[9; 32], h.dst, h.src, &nonce));
        assert_eq!(Header::verify(&frame, &[7; 32], Direction::Up), Some(h));
        assert!(Header::verify(&frame, &[6; 32], Direction::Up).is_none());
        assert!(Header::verify(&frame, &[7; 32], Direction::Down).is_none());
        for i in 0..frame.len() {
            frame[i] ^= 1;
            assert!(Header::verify(&frame, &[7; 32], Direction::Up).is_none());
            frame[i] ^= 1;
        }
        assert!(Header::parse(&[0; MAX_FRAME + 1]).is_none());
        assert!(h.seal(&[7; 32], Direction::Up, b"plaintext", &mut frame).is_none());
    }
    #[test]
    fn replay_window() {
        let mut w = Window::default();
        for n in [2, 1, 65, 3, 200] {
            assert!(w.accept(n));
        }
        for n in [0, 1, 2, 65, 200] {
            assert!(!w.accept(n));
        }
    }

    #[test]
    fn direct_request_mac_vector_and_domain_separation() {
        let shared = [0x42; 32];
        let challenger = Ipv4Addr::new(10, 77, 0, 2);
        let responder = Ipv4Addr::new(10, 77, 0, 3);
        let nonce = [7; 16];
        let mac = direct_request_mac(&shared, challenger, responder, &nonce);
        assert_eq!(crate::codec::hex_encode(&mac), "72d3b093126ce17c4f2fd375f5247354");
        assert_ne!(mac, direct_request_mac(&shared, responder, challenger, &nonce));
        assert_ne!(mac, direct_proof(&shared, challenger, responder, &nonce));
    }

    #[test]
    fn routable_wan_ip_and_direct_endpoint_rules() {
        let wan_allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.2.1",
            "198.51.100.42",
            "203.0.113.9",
            "223.255.255.255",
            "2000::1",
            "2001:db8::1",
            "2606:4700:4700::1111",
            "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ];
        for raw in wan_allowed {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_routable_wan_ip(ip), "{raw} should be routable WAN");
            assert!(is_direct_endpoint(SocketAddr::new(ip, 51821)), "{raw}:51821 should be direct");
            assert!(!is_direct_endpoint(SocketAddr::new(ip, 0)), "{raw}:0 must be rejected");
            assert!(!is_lan_endpoint(SocketAddr::new(ip, 51821)), "{raw} is not LAN");
        }

        let wan_rejected = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:203.0.113.5",
            "1fff:ffff::1",
            "4000::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
        ];
        for raw in wan_rejected {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_routable_wan_ip(ip), "{raw} must not be routable WAN");
        }

        for raw in ["10.0.0.5:41000", "172.16.5.4:41000", "192.168.1.10:41000"] {
            let addr: SocketAddr = raw.parse().unwrap();
            assert!(is_lan_endpoint(addr), "{raw} should be LAN");
            assert!(is_direct_endpoint(addr), "{raw} should be direct");
        }
        for raw in [
            "192.168.1.10:0",
            "127.0.0.1:41000",
            "100.64.0.1:41000",
            "169.254.1.2:41000",
            "0.0.0.0:41000",
            "224.0.0.1:41000",
            "[::1]:41000",
            "[fd00::1]:41000",
            "[fe80::1]:41000",
            "[::ffff:203.0.113.5]:41000",
        ] {
            let addr: SocketAddr = raw.parse().unwrap();
            assert!(!is_lan_endpoint(addr), "{raw} must not be LAN");
            assert!(!is_direct_endpoint(addr), "{raw} must not be direct");
        }
    }

    #[test]
    fn parse_config_accepts_wan_ipv4_ipv6_and_rejects_invalid_direct_endpoints() {
        let base = AgentConfig {
            version: 1,
            device_id: 2,
            name: "node".into(),
            address: "10.77.0.2/16".into(),
            control: "10.77.0.1:7180".into(),
            peers: vec![PeerConfig {
                public_key: crate::codec::encode_key(&[1; 32]),
                endpoint: "vpn.example.com:51820".into(),
                allowed_ips: vec!["10.77.0.0/16".into()],
                keepalive: 25,
            }],
            ..AgentConfig::default()
        };
        let make_kv = |endpoint: &str| {
            let mut kv = base.to_kv();
            RelayConfig {
                port: 51821,
                secret: [4; 32],
                peers: vec![PeerConfig {
                    public_key: crate::codec::encode_key(&[2; 32]),
                    endpoint: endpoint.into(),
                    allowed_ips: vec!["10.77.0.3/32".into()],
                    keepalive: 0,
                }],
                routes: Vec::new(),
            }
            .push_kv(&mut kv);
            kv
        };

        for ok in ["", "192.168.1.10:41000", "203.0.113.5:51821", "198.51.100.9:40000", "[2001:db8::1]:51821"] {
            let cfg = AgentConfig::from_kv(&make_kv(ok)).unwrap();
            assert_eq!(cfg.relay.unwrap().peers[0].endpoint, ok, "{ok}");
        }
        for bad in [
            "127.0.0.1:51821",
            "100.64.0.1:51821",
            "169.254.1.1:51821",
            "203.0.113.5:0",
            "192.168.1.10:0",
            "[::1]:51821",
            "[fd00::1]:51821",
            "[fe80::1]:51821",
            "[2001:db8::1]:0",
            "example.com:51821",
        ] {
            assert_eq!(AgentConfig::from_kv(&make_kv(bad)), Err(Error::BadField("e2ee_peer")), "{bad}");
        }
    }
}
