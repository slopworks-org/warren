//! Just enough IPv4 parsing for hub packet checks.

use std::net::Ipv4Addr;

/// Source and destination addresses of an IPv4 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
}

/// Parses an IPv4 header; `None` for IPv6 or malformed packets.
#[must_use]
pub fn ipv4_flow(p: &[u8]) -> Option<Flow> {
    let first = *p.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f) * 4;
    if ihl < 20 || p.len() < ihl {
        return None;
    }
    let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    Some(Flow { src, dst })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(ihl_words: u8, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x40 | (ihl_words & 0x0f);
        if len >= 20 {
            p[12..16].copy_from_slice(&[10, 77, 0, 2]);
            p[16..20].copy_from_slice(&[10, 77, 0, 1]);
        }
        p
    }

    #[test]
    fn parses_ipv4_addresses() {
        let f = ipv4_flow(&packet(5, 20)).unwrap();
        assert_eq!(f.src, Ipv4Addr::new(10, 77, 0, 2));
        assert_eq!(f.dst, Ipv4Addr::new(10, 77, 0, 1));

        let with_opts = ipv4_flow(&packet(6, 24)).unwrap();
        assert_eq!(with_opts, f);
    }

    #[test]
    fn rejects_ipv6_and_malformed_packets() {
        assert_eq!(ipv4_flow(&[]), None, "empty");
        assert_eq!(ipv4_flow(&[0x60; 40]), None, "IPv6");
        assert_eq!(ipv4_flow(&packet(5, 19)), None, "truncated");
        assert_eq!(ipv4_flow(&packet(4, 20)), None, "ihl below 20 bytes");
        assert_eq!(ipv4_flow(&packet(6, 20)), None, "shorter than ihl");
    }
}
