//! Split DNS and internal device naming types, validation, and wire codec.

use crate::{Error, Ipv4Cidr, Kv, sanitize_route_label};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};

/// Maximum number of upstream resolvers allowed per split DNS rule.
pub const MAX_DNS_NAMESERVERS: usize = 4;

/// Maximum length of a single RFC-1123 DNS label in bytes.
const MAX_LABEL_LEN: usize = 63;

/// Maximum length of a normalized DNS domain name in bytes (without trailing dot).
const MAX_DOMAIN_LEN: usize = 253;

/// Split DNS and internal device naming configuration pushed to an agent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsConfig {
    /// Internal DNS domain for device hostnames (e.g. `warren.internal`),
    /// normalized lowercase ASCII with no leading or trailing dot.
    pub domain: Option<String>,
    /// Split DNS forwarding rules, canonically sorted by `domain`.
    pub rules: Vec<DnsRule>,
    /// Internal device DNS records, canonically sorted by `(name, address)`.
    pub hosts: Vec<DnsHost>,
}

impl DnsConfig {
    /// Returns `true` when no internal domain, rules, or host records are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domain.is_none() && self.rules.is_empty() && self.hosts.is_empty()
    }

    /// Appends this DNS configuration's pairs to `kv`. Emits nothing when empty.
    pub fn push_kv(&self, kv: &mut Kv) {
        if let Some(domain) = &self.domain {
            kv.push("dns_domain", domain);
        }
        for rule in &self.rules {
            kv.push("dns_rule", rule.encode());
        }
        for host in &self.hosts {
            kv.push("dns_host", host.encode());
        }
    }
}

/// A split DNS forwarding rule matching a domain suffix to upstream IPv4 resolvers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DnsRule {
    /// Domain suffix (lowercase ASCII, 1..=253 chars, no leading/trailing dot).
    pub domain: String,
    /// 1..=4 upstream IPv4 resolvers (port 1..=65535; default 53).
    pub nameservers: Vec<SocketAddrV4>,
    /// Optional human-readable label (at most 64 chars, no control chars).
    pub label: String,
}

impl DnsRule {
    fn encode(&self) -> String {
        let ns: Vec<String> = self.nameservers.iter().map(|&addr| format_nameserver(addr)).collect();
        let label = self.label.trim();
        if label.is_empty() {
            format!("{} {}", self.domain, ns.join(","))
        } else {
            format!("{} {} {label}", self.domain, ns.join(","))
        }
    }

    fn parse(line: &str) -> Result<Self, Error> {
        let (domain_str, rest) = line.split_once(' ').ok_or(Error::BadField("dns_rule"))?;
        let domain = normalize_dns_domain(domain_str).ok_or(Error::BadField("dns_rule"))?;
        let (ns_str, raw_label) = rest.split_once(' ').map_or((rest, ""), |(n, l)| (n, l));
        let mut nameservers = Vec::new();
        let mut seen = BTreeSet::new();
        for part in ns_str.split(',') {
            let addr = parse_nameserver(part).ok_or(Error::BadField("dns_rule"))?;
            if !seen.insert(addr) || nameservers.len() >= MAX_DNS_NAMESERVERS {
                return Err(Error::BadField("dns_rule"));
            }
            nameservers.push(addr);
        }
        if nameservers.is_empty() {
            return Err(Error::BadField("dns_rule"));
        }
        let label = sanitize_route_label(raw_label).map_err(|_| Error::BadField("dns_rule"))?;
        Ok(Self { domain, nameservers, label })
    }
}

/// An internal DNS A-record mapping a device label to its overlay IPv4 address.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DnsHost {
    /// Single RFC-1123 DNS label (1..=63 chars, lowercase `[a-z0-9-]`).
    pub name: String,
    /// Device overlay IPv4 address.
    pub address: Ipv4Addr,
}

impl DnsHost {
    fn encode(&self) -> String {
        format!("{} {}", self.name, self.address)
    }

    fn parse(line: &str) -> Result<Self, Error> {
        let mut parts = line.split(' ');
        let (Some(name_str), Some(ip_str), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(Error::BadField("dns_host"));
        };
        let name = normalize_dns_label(name_str).ok_or(Error::BadField("dns_host"))?;
        let address: Ipv4Addr = ip_str.parse().map_err(|_| Error::BadField("dns_host"))?;
        Ok(Self { name, address })
    }
}

fn is_valid_label_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_LABEL_LEN {
        return false;
    }
    let Some(&first) = bytes.first() else { return false };
    let Some(&last) = bytes.last() else { return false };
    first.is_ascii_alphanumeric()
        && last.is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Normalizes and validates a single RFC-1123 DNS label (1..=63 chars, lowercase
/// `[a-z0-9-]`, starting and ending with `[a-z0-9]`).
#[must_use]
pub fn normalize_dns_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    is_valid_label_bytes(trimmed.as_bytes()).then(|| trimmed.to_ascii_lowercase())
}

/// Normalizes and validates a DNS domain suffix (trims whitespace, strips at most
/// one trailing dot, lowercases ASCII, 1..=253 chars, one or more RFC-1123 labels).
#[must_use]
pub fn normalize_dns_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() > MAX_DOMAIN_LEN {
        return None;
    }
    if !stripped.split('.').all(|label| is_valid_label_bytes(label.as_bytes())) {
        return None;
    }
    Some(stripped.to_ascii_lowercase())
}

/// Normalizes and validates an internal DNS domain, requiring at least two labels
/// (e.g. `warren.internal`) so single-label names do not interfere with OS resolvers.
#[must_use]
pub fn normalize_internal_domain(raw: &str) -> Option<String> {
    let domain = normalize_dns_domain(raw)?;
    domain.contains('.').then_some(domain)
}

/// Returns `true` when `domain` equals `parent` or is a subdomain of `parent`
/// (expects normalized lowercase ASCII domains without trailing dots).
#[must_use]
pub fn domain_matches_or_is_subdomain(domain: &str, parent: &str) -> bool {
    if domain.is_empty() || parent.is_empty() {
        return false;
    }
    domain == parent
        || (domain.len() > parent.len()
            && domain.as_bytes().get(domain.len() - parent.len() - 1) == Some(&b'.')
            && domain.ends_with(parent))
}

/// Converts an arbitrary display name into a valid RFC-1123 single DNS label.
///
/// Lowercases ASCII alphanumeric characters, collapses runs of other characters
/// into `-`, trims leading/trailing `-`, truncates to 63 bytes while trimming any
/// trailing `-`, and falls back to `"device"` if empty.
#[must_use]
pub fn slugify_dns_label(name: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    let end = trimmed.len().min(MAX_LABEL_LEN);
    let final_slug = trimmed[..end].trim_end_matches('-');
    if final_slug.is_empty() { "device".to_string() } else { final_slug.to_string() }
}

/// Whether `ip` is an allowable upstream DNS resolver address.
///
/// Rejects special-use IPv4 ranges: `0.0.0.0/8`, `127.0.0.0/8`,
/// `169.254.0.0/16`, `224.0.0.0/4`, and `240.0.0.0/4`.
#[must_use]
pub const fn is_valid_nameserver_ip(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !(a == 0 || a == 127 || (a == 169 && b == 254) || a >= 224)
}

fn parse_strict_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok().filter(|&p| p != 0)
}

/// Parses an upstream IPv4 resolver as `IPv4` (default port 53) or `IPv4:port`
/// (`1..=65535`) and verifies [`is_valid_nameserver_ip`].
#[must_use]
pub fn parse_nameserver(raw: &str) -> Option<SocketAddrV4> {
    let trimmed = raw.trim();
    let (ip, port) = if let Some((ip_str, port_str)) = trimmed.split_once(':') {
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let port = parse_strict_port(port_str)?;
        (ip, port)
    } else {
        let ip: Ipv4Addr = trimmed.parse().ok()?;
        (ip, 53)
    };
    is_valid_nameserver_ip(ip).then_some(SocketAddrV4::new(ip, port))
}

/// Formats an upstream IPv4 resolver, omitting `:53` for the default DNS port.
#[must_use]
pub fn format_nameserver(addr: SocketAddrV4) -> String {
    if addr.port() == 53 { addr.ip().to_string() } else { addr.to_string() }
}

/// Parses and validates the DNS section of an [`AgentConfig`](crate::AgentConfig).
pub(super) fn parse_config(kv: &Kv, address: &str, control: &str) -> Result<DnsConfig, Error> {
    let has_dns = ["dns_domain", "dns_rule", "dns_host"].iter().any(|k| kv.get(k).is_some());
    if !has_dns {
        return Ok(DnsConfig::default());
    }
    if kv.get_all("dns_domain").nth(1).is_some() {
        return Err(Error::BadField("dns_domain"));
    }
    let domain = kv
        .get("dns_domain")
        .map(|raw| normalize_internal_domain(raw).ok_or(Error::BadField("dns_domain")))
        .transpose()?;

    let overlay = Ipv4Cidr::parse_overlay_network(address).ok_or(Error::BadField("address"))?;
    let control_ip = control.parse::<SocketAddrV4>().ok().map(|a| *a.ip());

    let mut rules = Vec::new();
    let mut seen_domains = BTreeSet::new();
    for line in kv.get_all("dns_rule") {
        let rule = DnsRule::parse(line)?;
        if domain.as_deref().is_some_and(|d| domain_matches_or_is_subdomain(&rule.domain, d))
            || !seen_domains.insert(rule.domain.clone())
            || control_ip.is_some_and(|ip| rule.nameservers.iter().any(|ns| *ns.ip() == ip))
        {
            return Err(Error::BadField("dns_rule"));
        }
        rules.push(rule);
    }

    let mut hosts = Vec::new();
    let mut seen_hosts = BTreeSet::new();
    for line in kv.get_all("dns_host") {
        if domain.is_none() {
            return Err(Error::BadField("dns_host"));
        }
        let host = DnsHost::parse(line)?;
        if !overlay.contains_ip(host.address)
            || control_ip == Some(host.address)
            || !seen_hosts.insert(host.name.clone())
        {
            return Err(Error::BadField("dns_host"));
        }
        hosts.push(host);
    }

    Ok(DnsConfig { domain, rules, hosts })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_and_domain_normalization() {
        assert_eq!(normalize_dns_label("  Web-01  ").as_deref(), Some("web-01"));
        assert_eq!(normalize_dns_label("a").as_deref(), Some("a"));
        assert_eq!(normalize_dns_label(&"a".repeat(63)), Some("a".repeat(63)));
        for bad in ["", " ", "-abc", "abc-", "a_b", "a.b", "a b", "café", &"a".repeat(64)] {
            assert_eq!(normalize_dns_label(bad), None, "{bad:?}");
        }

        assert_eq!(normalize_dns_domain("  Corp.Example.COM. ").as_deref(), Some("corp.example.com"));
        assert_eq!(normalize_dns_domain("internal").as_deref(), Some("internal"));
        assert_eq!(normalize_internal_domain("internal"), None);
        assert_eq!(normalize_internal_domain("Warren.Internal.").as_deref(), Some("warren.internal"));
        let max_domain = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61));
        assert_eq!(max_domain.len(), 253);
        assert_eq!(normalize_dns_domain(&max_domain), Some(max_domain));
        let too_long = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(62));
        assert_eq!(too_long.len(), 254);
        assert_eq!(normalize_dns_domain(&too_long), None);
        for bad in ["", ".", "..", ".example.com", "example..com", "example.com..", "a .b", "a_b.com", "-a.com"] {
            assert_eq!(normalize_dns_domain(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn slugification_always_produces_valid_label() {
        for (input, expected) in [
            ("My Laptop", "my-laptop"),
            ("Office_GW #1!", "office-gw-1"),
            ("   ---   ", "device"),
            ("", "device"),
            ("Café Box", "caf-box"),
            ("UPPER-lower-9", "upper-lower-9"),
            ("trailing---", "trailing"),
        ] {
            let slug = slugify_dns_label(input);
            assert_eq!(slug, expected, "{input:?}");
            assert_eq!(normalize_dns_label(&slug).as_deref(), Some(slug.as_str()));
        }
        let long_with_dash = format!("{}-{}", "a".repeat(62), "b");
        assert_eq!(slugify_dns_label(&long_with_dash), "a".repeat(62));
        let long_alnum = "x".repeat(80);
        assert_eq!(slugify_dns_label(&long_alnum), "x".repeat(63));
    }

    #[test]
    fn nameserver_parsing_validation_and_formatting() {
        assert_eq!(parse_nameserver("192.168.10.53"), Some(SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 53), 53)));
        assert_eq!(parse_nameserver(" 10.77.0.5:5353 "), Some(SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 5), 5353)));
        assert_eq!(format_nameserver(SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 53), 53)), "192.168.10.53");
        assert_eq!(format_nameserver(SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 53), 5353)), "192.168.10.53:5353");

        for bad in [
            "",
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.0.0.53:53",
            "169.254.1.1",
            "224.0.0.251",
            "240.0.0.1",
            "255.255.255.255",
            "1.1.1.1:0",
            "1.1.1.1:053",
            "1.1.1.1:65536",
            "1.1.1.1:+53",
            "1.1.1.1:",
            "[::1]:53",
            "dns.example.com",
        ] {
            assert_eq!(parse_nameserver(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn subdomain_matching_and_parse_config_rejection() {
        assert!(domain_matches_or_is_subdomain("warren.internal", "warren.internal"));
        assert!(domain_matches_or_is_subdomain("sub.warren.internal", "warren.internal"));
        assert!(domain_matches_or_is_subdomain("a.b.warren.internal", "warren.internal"));
        assert!(!domain_matches_or_is_subdomain("notwarren.internal", "warren.internal"));
        assert!(!domain_matches_or_is_subdomain("internal", "warren.internal"));
        assert!(!domain_matches_or_is_subdomain("warren.internal", ""));
        assert!(!domain_matches_or_is_subdomain("", "warren.internal"));

        let mut kv = Kv::new();
        kv.push("dns_domain", "warren.internal");
        kv.push("dns_rule", "sub.warren.internal 192.168.10.53");
        assert_eq!(parse_config(&kv, "10.77.0.2/16", "10.77.0.1:8080"), Err(Error::BadField("dns_rule")));

        let mut kv_ok = Kv::new();
        kv_ok.push("dns_domain", "warren.internal");
        kv_ok.push("dns_rule", "notwarren.internal 192.168.10.53");
        let parsed = parse_config(&kv_ok, "10.77.0.2/16", "10.77.0.1:8080").unwrap();
        assert_eq!(parsed.rules.len(), 1);
        assert_eq!(parsed.rules[0].domain, "notwarren.internal");
    }
}
