//! Canonical IPv4 CIDR parsing, subnet validation, and route label helpers.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// Special-use IPv4 ranges that cannot be advertised or installed as subnet routes.
const RESERVED_SUBNETS: &[(Ipv4Cidr, &str)] = &[
    (Ipv4Cidr { addr: Ipv4Addr::UNSPECIFIED, prefix: 8 }, "subnet overlaps unspecified range 0.0.0.0/8"),
    (Ipv4Cidr { addr: Ipv4Addr::new(127, 0, 0, 0), prefix: 8 }, "subnet overlaps loopback range 127.0.0.0/8"),
    (Ipv4Cidr { addr: Ipv4Addr::new(169, 254, 0, 0), prefix: 16 }, "subnet overlaps link-local range 169.254.0.0/16"),
    (Ipv4Cidr { addr: Ipv4Addr::new(224, 0, 0, 0), prefix: 4 }, "subnet overlaps multicast range 224.0.0.0/4"),
    (Ipv4Cidr { addr: Ipv4Addr::new(240, 0, 0, 0), prefix: 4 }, "subnet overlaps reserved range 240.0.0.0/4"),
];

/// Returns the big-endian IPv4 netmask for `prefix` bits (`0..=32`).
const fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    }
}

/// Parses a strict decimal prefix length (`0..=32`) without signs or leading zeros.
fn parse_prefix(s: &str) -> Option<u8> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u8>().ok().filter(|&p| p <= 32)
}

/// A canonical IPv4 CIDR network prefix whose host bits are always zero.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Ipv4Cidr {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Cidr {
    /// Creates a canonical CIDR after verifying `prefix <= 32` and that host bits are zero.
    ///
    /// # Errors
    /// Returns a static error description if `prefix > 32` or any host bit is set.
    pub const fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, &'static str> {
        if prefix > 32 {
            return Err("prefix length must be between 0 and 32");
        }
        let mask = prefix_mask(prefix);
        if (addr.to_bits() & !mask) != 0 {
            return Err("CIDR address must have zero host bits");
        }
        Ok(Self { addr, prefix })
    }

    /// Network address of this prefix.
    #[must_use]
    pub const fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    /// Prefix length in bits (`0..=32`).
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Bitmask with the leading `prefix` bits set.
    #[must_use]
    pub const fn mask(&self) -> u32 {
        prefix_mask(self.prefix)
    }

    /// Network address with host bits cleared.
    #[must_use]
    pub const fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.addr.to_bits() & self.mask())
    }

    /// Parses `a.b.c.d/p` (`p <= 32`) in canonical form with zero host bits.
    ///
    /// # Errors
    /// Returns a static error description if the syntax is invalid, the prefix
    /// is out of range, or host bits are non-zero.
    pub fn parse_cidr(s: &str) -> Result<Self, &'static str> {
        let (ip_str, prefix_str) = s.split_once('/').ok_or("CIDR must be in a.b.c.d/prefix form")?;
        let addr: Ipv4Addr = ip_str.parse().map_err(|_| "invalid IPv4 address")?;
        let prefix = parse_prefix(prefix_str).ok_or("prefix length must be between 0 and 32")?;
        Self::new(addr, prefix)
    }

    /// Validates that this CIDR is a safe routable subnet (`/8`..=`/32`, canonical,
    /// and disjoint from special-use IPv4 ranges).
    ///
    /// # Errors
    /// Returns a static error description if the prefix length is outside `8..=32`,
    /// host bits are non-zero, or the prefix overlaps a reserved range.
    pub fn validate_subnet(&self) -> Result<(), &'static str> {
        if !(8..=32).contains(&self.prefix) {
            return Err("subnet prefix length must be between 8 and 32");
        }
        if (self.addr.to_bits() & !self.mask()) != 0 {
            return Err("subnet address must have zero host bits");
        }
        for &(reserved, reason) in RESERVED_SUBNETS {
            if self.overlaps(reserved) {
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Parses and validates a routable IPv4 subnet CIDR.
    ///
    /// # Errors
    /// Returns a static error description if parsing or subnet validation fails.
    pub fn parse_subnet(s: &str) -> Result<Self, &'static str> {
        let cidr = Self::parse_cidr(s)?;
        cidr.validate_subnet()?;
        Ok(cidr)
    }

    /// Whether `ip` lies within this CIDR prefix.
    #[must_use]
    pub const fn contains_ip(&self, ip: Ipv4Addr) -> bool {
        let mask = self.mask();
        (ip.to_bits() & mask) == (self.addr.to_bits() & mask)
    }

    /// Whether `self` and `other` share at least one IPv4 address.
    #[must_use]
    pub const fn overlaps(&self, other: Self) -> bool {
        let min_prefix = if self.prefix < other.prefix { self.prefix } else { other.prefix };
        let mask = prefix_mask(min_prefix);
        (self.addr.to_bits() & mask) == (other.addr.to_bits() & mask)
    }

    /// Parses an interface address like `10.77.0.5/16` (`prefix` in `1..=32`) and
    /// masks its host bits to return the overlay network prefix (`10.77.0.0/16`).
    #[must_use]
    pub fn parse_overlay_network(address_cidr: &str) -> Option<Self> {
        let (ip_str, prefix_str) = address_cidr.split_once('/')?;
        let addr: Ipv4Addr = ip_str.parse().ok()?;
        let prefix = parse_prefix(prefix_str).filter(|&p| p >= 1)?;
        let mask = prefix_mask(prefix);
        Some(Self { addr: Ipv4Addr::from_bits(addr.to_bits() & mask), prefix })
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_cidr(s)
    }
}

/// Validates and trims an optional human-readable subnet route label.
///
/// Rejects control characters and labels longer than 64 characters.
///
/// # Errors
/// Returns a static error description if the label contains control characters
/// or exceeds 64 characters after trimming.
pub fn sanitize_route_label(raw: &str) -> Result<String, &'static str> {
    if raw.chars().any(char::is_control) {
        return Err("route label must not contain control characters");
    }
    let trimmed = raw.trim();
    if trimmed.chars().count() > 64 {
        return Err("route label must be at most 64 characters");
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cidr_strict_canonical_and_edges() {
        let zero: Ipv4Cidr = "0.0.0.0/0".parse().unwrap();
        assert_eq!(zero.addr(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(zero.prefix(), 0);
        assert_eq!(zero.mask(), 0);
        assert_eq!(zero.network(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(zero.to_string(), "0.0.0.0/0");
        assert!(zero.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));

        let host: Ipv4Cidr = "203.0.113.9/32".parse().unwrap();
        assert_eq!(host.mask(), u32::MAX);
        assert_eq!(host.network(), Ipv4Addr::new(203, 0, 113, 9));
        assert!(host.contains_ip(Ipv4Addr::new(203, 0, 113, 9)));
        assert!(!host.contains_ip(Ipv4Addr::new(203, 0, 113, 10)));

        let net = Ipv4Cidr::parse_cidr("192.168.10.0/24").unwrap();
        assert_eq!(net.mask(), 0xffff_ff00);
        assert!(net.contains_ip(Ipv4Addr::new(192, 168, 10, 42)));
        assert!(!net.contains_ip(Ipv4Addr::new(192, 168, 11, 1)));

        for bad in [
            "",
            "192.168.10.0",
            "192.168.10.1/24",
            "0.0.0.1/0",
            "10.0.0.0/33",
            "10.0.0.0/+24",
            "10.0.0.0/08",
            "10.0.0.0/",
            "not-an-ip/24",
        ] {
            assert!(Ipv4Cidr::parse_cidr(bad).is_err(), "expected failure for {bad:?}");
        }
    }

    #[test]
    fn subnet_validation_rejects_default_supernets_and_reserved_ranges() {
        for ok in [
            "10.0.0.0/8",
            "10.20.0.0/16",
            "172.16.0.0/12",
            "192.168.1.0/24",
            "192.168.1.128/25",
            "100.64.0.0/10",
            "203.0.113.5/32",
            "169.253.0.0/16",
            "169.255.0.0/16",
            "223.255.255.0/24",
        ] {
            assert!(Ipv4Cidr::parse_subnet(ok).is_ok(), "expected valid subnet {ok}");
        }

        for bad in [
            "0.0.0.0/0",
            "0.0.0.0/1",
            "128.0.0.0/1",
            "10.0.0.0/7",
            "192.0.0.0/7",
            "0.0.0.0/8",
            "0.1.2.0/24",
            "127.0.0.0/8",
            "127.0.0.1/32",
            "169.254.0.0/16",
            "169.254.1.0/24",
            "169.0.0.0/8",
            "224.0.0.0/8",
            "239.1.2.0/24",
            "240.0.0.0/8",
            "255.255.255.255/32",
            "192.168.1.1/24",
        ] {
            assert!(Ipv4Cidr::parse_subnet(bad).is_err(), "expected rejected subnet {bad}");
        }
    }

    #[test]
    fn overlaps_and_overlay_network_parsing() {
        let a = Ipv4Cidr::parse_subnet("192.168.0.0/16").unwrap();
        let b = Ipv4Cidr::parse_subnet("192.168.10.0/24").unwrap();
        let c = Ipv4Cidr::parse_subnet("192.169.0.0/16").unwrap();
        assert!(a.overlaps(a));
        assert!(a.overlaps(b));
        assert!(b.overlaps(a));
        assert!(!a.overlaps(c));
        assert!(!b.overlaps(c));

        assert_eq!(
            Ipv4Cidr::parse_overlay_network("10.77.0.5/16"),
            Some(Ipv4Cidr::parse_cidr("10.77.0.0/16").unwrap())
        );
        assert_eq!(
            Ipv4Cidr::parse_overlay_network("10.77.0.5/32"),
            Some(Ipv4Cidr::parse_cidr("10.77.0.5/32").unwrap())
        );
        assert_eq!(Ipv4Cidr::parse_overlay_network("10.77.0.5/0"), None);
        assert_eq!(Ipv4Cidr::parse_overlay_network("10.77.0.5/33"), None);
        assert_eq!(Ipv4Cidr::parse_overlay_network("10.77.0.5"), None);
    }

    #[test]
    fn route_label_sanitization() {
        assert_eq!(sanitize_route_label("").unwrap(), "");
        assert_eq!(sanitize_route_label("   Office LAN  ").unwrap(), "Office LAN");
        let max_label = "a".repeat(64);
        assert_eq!(sanitize_route_label(&max_label).unwrap(), max_label);
        assert!(sanitize_route_label(&"a".repeat(65)).is_err());
        assert!(sanitize_route_label("bad\nlabel").is_err());
        assert!(sanitize_route_label("bad\rlabel").is_err());
        assert!(sanitize_route_label("bad\0label").is_err());
        assert!(sanitize_route_label("bad\tlabel").is_err());
    }
}
