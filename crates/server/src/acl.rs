//! Device-to-device access control.
//!
//! Devices of the same user reach each other when they share a device group;
//! anything else needs an administrator rule. Rules are directional ("source
//! may open connections to destination"); replies are allowed by connection
//! tracking in both tunnel backends. The compiled [`Acl`] is what the backends
//! enforce: the kernel backend turns it into an nftables ruleset, the userspace
//! one checks it per packet.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;
use thiserror::Error;

/// IP protocol numbers used by port rules.
pub const PROTO_TCP: u8 = 6;
/// UDP protocol number.
pub const PROTO_UDP: u8 = 17;

/// Who a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// Every device.
    Any,
    /// Every device of a user.
    User(i64),
    /// Every device in a device group.
    Group(i64),
    /// One device.
    Device(i64),
}

/// A malformed subject or port specification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AclParseError {
    /// Not `any`, `user:<id>`, `group:<id>` or `device:<id>`.
    #[error("invalid subject {0:?}: use any, user:<id>, group:<id> or device:<id>")]
    Subject(String),
    /// Not `tcp:<port>[-<port>]`, `udp:…` or `any:…`.
    #[error("invalid port {0:?}: use tcp:22, udp:53 or tcp:8000-8100")]
    Port(String),
}

impl FromStr for Subject {
    type Err = AclParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || AclParseError::Subject(s.to_string());
        match s.split_once(':') {
            None if s == "any" => Ok(Subject::Any),
            Some(("user", id)) => id.parse().map(Subject::User).map_err(|_| bad()),
            Some(("group", id)) => id.parse().map(Subject::Group).map_err(|_| bad()),
            Some(("device", id)) => id.parse().map(Subject::Device).map_err(|_| bad()),
            _ => Err(bad()),
        }
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Subject::Any => f.write_str("any"),
            Subject::User(id) => write!(f, "user:{id}"),
            Subject::Group(id) => write!(f, "group:{id}"),
            Subject::Device(id) => write!(f, "device:{id}"),
        }
    }
}

impl Serialize for Subject {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Subject {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// A protocol and an inclusive destination port range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortSpec {
    /// [`PROTO_TCP`] or [`PROTO_UDP`].
    pub proto: u8,
    /// First port.
    pub from: u16,
    /// Last port, inclusive.
    pub to: u16,
}

impl PortSpec {
    /// Parses a comma-separated list like `tcp:22, any:8000-8100`.
    /// `any:` expands to one TCP and one UDP entry. Empty means "all traffic".
    ///
    /// # Errors
    /// On any malformed item.
    pub fn parse_list(s: &str) -> Result<Vec<PortSpec>, AclParseError> {
        let mut out = Vec::new();
        for item in s.split(',').map(str::trim).filter(|i| !i.is_empty()) {
            let bad = || AclParseError::Port(item.to_string());
            let (proto, range) = item.split_once(':').ok_or_else(bad)?;
            let (a, b) = range.split_once('-').unwrap_or((range, range));
            let from: u16 = a.trim().parse().map_err(|_| bad())?;
            let to: u16 = b.trim().parse().map_err(|_| bad())?;
            if from == 0 || from > to {
                return Err(bad());
            }
            match proto {
                "tcp" => out.push(PortSpec { proto: PROTO_TCP, from, to }),
                "udp" => out.push(PortSpec { proto: PROTO_UDP, from, to }),
                "any" => {
                    out.push(PortSpec { proto: PROTO_TCP, from, to });
                    out.push(PortSpec { proto: PROTO_UDP, from, to });
                }
                _ => return Err(bad()),
            }
        }
        Ok(out)
    }

    /// Formats a list back into [`PortSpec::parse_list`] syntax.
    #[must_use]
    pub fn format_list(list: &[PortSpec]) -> String {
        list.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")
    }

    fn matches(self, proto: u8, port: u16) -> bool {
        self.proto == proto && (self.from..=self.to).contains(&port)
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let p = if self.proto == PROTO_TCP { "tcp" } else { "udp" };
        if self.from == self.to { write!(f, "{p}:{}", self.from) } else { write!(f, "{p}:{}-{}", self.from, self.to) }
    }
}

/// An administrator rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Devices that may open connections.
    pub src: Subject,
    /// Devices they may connect to.
    pub dst: Subject,
    /// Allowed destination ports; empty allows all traffic.
    pub ports: Vec<PortSpec>,
}

/// A device as the ACL sees it.
#[derive(Clone, Debug)]
pub struct Node {
    /// Device id.
    pub device: i64,
    /// Owner's user id.
    pub user: i64,
    /// Tunnel address.
    pub ip: Ipv4Addr,
    /// Device groups this device belongs to.
    pub groups: BTreeSet<i64>,
}

/// The compiled allow-list, keyed by (source, destination) address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acl {
    /// Pairs allowed to exchange any traffic.
    pub all: BTreeSet<(Ipv4Addr, Ipv4Addr)>,
    /// Mutually allowed pairs that must never be forwarded by the hub, including existing flows.
    pub e2ee: BTreeSet<(Ipv4Addr, Ipv4Addr)>,
    /// Pairs allowed only on specific ports.
    pub ports: BTreeMap<(Ipv4Addr, Ipv4Addr), BTreeSet<PortSpec>>,
}

fn pairs<'a>(sources: &'a [Ipv4Addr], destinations: &'a [Ipv4Addr]) -> impl Iterator<Item = (Ipv4Addr, Ipv4Addr)> + 'a {
    sources.iter().flat_map(move |&src| destinations.iter().filter(move |&&dst| src != dst).map(move |&dst| (src, dst)))
}

#[derive(Default)]
struct OwnerNodes<'a> {
    nodes: Vec<&'a Node>,
    by_group: HashMap<i64, Vec<Ipv4Addr>>,
}

impl OwnerNodes<'_> {
    fn allow_shared_groups(&self, acl: &mut Acl) {
        for source in &self.nodes {
            let groups = || source.groups.iter().map(|group| &self.by_group[group]);
            // With heavy overlap, checking each owner peer once is cheaper than
            // reinserting it through each shared membership.
            if source.groups.len() > 1 && groups().map(Vec::len).sum::<usize>() > self.nodes.len() {
                for dest in &self.nodes {
                    if dest.ip != source.ip && !source.groups.is_disjoint(&dest.groups) {
                        acl.all.insert((source.ip, dest.ip));
                    }
                }
            } else {
                for group in groups() {
                    acl.all.extend(pairs(std::slice::from_ref(&source.ip), group));
                }
            }
        }
    }
}

impl Acl {
    /// Expands shared same-user device groups and `rules` over `nodes`.
    #[must_use]
    pub fn compile(nodes: &[Node], rules: &[Rule]) -> Acl {
        let mut owners: HashMap<i64, OwnerNodes> = HashMap::new();
        // Only index subjects that an actual rule needs.
        let mut subjects: HashMap<_, Vec<_>> =
            rules.iter().flat_map(|r| [r.src, r.dst]).map(|s| (s, Vec::new())).collect();
        for n in nodes {
            let mut add = |s| {
                if let Some(ips) = subjects.get_mut(&s) {
                    ips.push(n.ip);
                }
            };
            add(Subject::Any);
            add(Subject::User(n.user));
            add(Subject::Device(n.device));
            let owner = owners.entry(n.user).or_default();
            owner.nodes.push(n);
            for &group in &n.groups {
                owner.by_group.entry(group).or_default().push(n.ip);
                add(Subject::Group(group));
            }
        }

        let mut acl = Acl::default();
        for owner in owners.values() {
            owner.allow_shared_groups(&mut acl);
        }
        // Rules and group membership independently grant access. The sets remove
        // repeated contributions, including nodes with overlapping memberships.
        for rule in rules {
            let dst = &subjects[&rule.dst];
            if dst.is_empty() {
                continue;
            }
            let allowed = pairs(&subjects[&rule.src], dst);
            if rule.ports.is_empty() {
                acl.all.extend(allowed);
            } else {
                for pair in allowed {
                    acl.ports.entry(pair).or_default().extend(rule.ports.iter().copied());
                }
            }
        }
        acl.ports.retain(|pair, _| !acl.all.contains(pair));
        acl
    }

    /// True if `src` may start a flow to `dst`. `port` is the destination
    /// port for TCP/UDP and `None` for other protocols or fragments.
    #[must_use]
    pub fn allows(&self, src: Ipv4Addr, dst: Ipv4Addr, proto: u8, port: Option<u16>) -> bool {
        if self.all.contains(&(src, dst)) {
            return true;
        }
        let Some(port) = port else { return false };
        self.ports.get(&(src, dst)).is_some_and(|specs| specs.iter().any(|s| s.matches(proto, port)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 77, 0, last)
    }

    #[test]
    fn compiled_pairs_match_the_rule_relation_for_all_small_memberships() {
        // The bit masks below specify subjects independently of the compiler.
        // Owners are A,A,B and every subset of two groups is possible per node.
        for bits in 0_u32..64 {
            let nodes: Vec<_> = (0_u8..3)
                .map(|i| Node {
                    device: i64::from(i + 1),
                    user: if i == 2 { 2 } else { 1 },
                    ip: ip(i + 2),
                    groups: (0_u8..2).filter(|g| bits & (1 << (2 * i + g)) != 0).map(|g| i64::from(g + 1)).collect(),
                })
                .collect();
            let members = |group: u8| {
                (0_u8..3).filter(|i| bits & (1 << (2 * i + group)) != 0).fold(0_u8, |mask, i| mask | (1 << i))
            };
            let subjects = [
                (Subject::Any, 7),
                (Subject::User(1), 3),
                (Subject::User(2), 4),
                (Subject::Group(1), members(0)),
                (Subject::Group(2), members(1)),
                (Subject::Device(1), 1),
            ];
            for (src, from) in subjects {
                for (dst, to) in subjects {
                    for unrestricted in [true, false] {
                        let ports =
                            if unrestricted { vec![] } else { vec![PortSpec { proto: PROTO_TCP, from: 80, to: 81 }] };
                        let acl = Acl::compile(&nodes, &[Rule { src, dst, ports }]);
                        for (i, a) in nodes.iter().enumerate() {
                            for (j, b) in nodes.iter().enumerate() {
                                let shared = i < 2 && j < 2 && ((bits >> (2 * i)) & (bits >> (2 * j)) & 3 != 0);
                                let rule = from & (1 << i) != 0 && to & (1 << j) != 0;
                                for (protocol, port) in [
                                    (PROTO_TCP, Some(79)),
                                    (PROTO_TCP, Some(80)),
                                    (PROTO_TCP, Some(81)),
                                    (PROTO_UDP, Some(80)),
                                    (1, None),
                                ] {
                                    let matches_port = protocol == PROTO_TCP && matches!(port, Some(80..=81));
                                    let expected = i != j && (shared || (rule && (unrestricted || matches_port)));
                                    assert_eq!(acl.allows(a.ip, b.ip, protocol, port), expected);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn nodes() -> Vec<Node> {
        vec![
            Node { device: 1, user: 1, ip: ip(2), groups: BTreeSet::from([1]) },
            Node { device: 2, user: 1, ip: ip(3), groups: BTreeSet::from([1]) },
            Node { device: 3, user: 2, ip: ip(4), groups: BTreeSet::from([2]) },
            Node { device: 4, user: 3, ip: ip(5), groups: BTreeSet::from([3]) },
        ]
    }

    #[test]
    fn same_user_devices_see_each_other_only() {
        let acl = Acl::compile(&nodes(), &[]);
        assert!(acl.allows(ip(2), ip(3), PROTO_TCP, Some(80)));
        assert!(acl.allows(ip(3), ip(2), 1, None));
        assert!(!acl.allows(ip(2), ip(4), PROTO_TCP, Some(80)));
        assert!(!acl.allows(ip(4), ip(2), PROTO_UDP, Some(53)));
        assert!(!acl.allows(ip(2), ip(2), PROTO_TCP, Some(1)), "no self pairs");
    }

    #[test]
    fn overlapping_groups_allow_ab_and_ac_without_bc() {
        let nodes = vec![
            Node { device: 1, user: 1, ip: ip(2), groups: BTreeSet::from([10, 20]) },
            Node { device: 2, user: 1, ip: ip(3), groups: BTreeSet::from([10]) },
            Node { device: 3, user: 1, ip: ip(4), groups: BTreeSet::from([20]) },
            Node { device: 4, user: 1, ip: ip(5), groups: BTreeSet::new() },
        ];
        let acl = Acl::compile(&nodes, &[]);
        assert!(acl.allows(ip(2), ip(3), PROTO_TCP, Some(80)));
        assert!(acl.allows(ip(3), ip(2), PROTO_TCP, Some(80)));
        assert!(acl.allows(ip(2), ip(4), PROTO_TCP, Some(80)));
        assert!(acl.allows(ip(4), ip(2), PROTO_TCP, Some(80)));
        assert!(!acl.allows(ip(3), ip(4), PROTO_TCP, Some(80)), "B must not reach C");
        assert!(!acl.allows(ip(4), ip(3), PROTO_TCP, Some(80)), "C must not reach B");
        for peer in [2, 3, 4] {
            assert!(!acl.allows(ip(5), ip(peer), PROTO_TCP, Some(80)), "ungrouped device is isolated");
            assert!(!acl.allows(ip(peer), ip(5), PROTO_TCP, Some(80)), "ungrouped device is isolated");
        }

        let rules =
            [Rule { src: Subject::Group(10), dst: Subject::Group(20), ports: PortSpec::parse_list("tcp:22").unwrap() }];
        let acl = Acl::compile(&nodes, &rules);
        assert!(acl.allows(ip(3), ip(4), PROTO_TCP, Some(22)));
        assert!(!acl.allows(ip(3), ip(4), PROTO_TCP, Some(80)));
        assert!(!acl.allows(ip(4), ip(3), PROTO_TCP, Some(22)));
    }

    #[test]
    fn rules_are_directional_and_port_scoped() {
        let rules = [
            Rule { src: Subject::User(2), dst: Subject::Device(1), ports: PortSpec::parse_list("tcp:22").unwrap() },
            Rule { src: Subject::Device(4), dst: Subject::Any, ports: vec![] },
        ];
        let acl = Acl::compile(&nodes(), &rules);
        assert!(acl.allows(ip(4), ip(2), PROTO_TCP, Some(22)));
        assert!(!acl.allows(ip(4), ip(2), PROTO_TCP, Some(23)));
        assert!(!acl.allows(ip(4), ip(2), PROTO_UDP, Some(22)));
        assert!(!acl.allows(ip(4), ip(2), 1, None), "ICMP needs an all-traffic rule");
        assert!(!acl.allows(ip(2), ip(4), PROTO_TCP, Some(22)), "rules are one-way");
        for target in [2, 3, 4] {
            assert!(acl.allows(ip(5), ip(target), 1, None));
        }
    }

    #[test]
    fn port_rules_fold_into_all_traffic_pairs() {
        let rules = [Rule { src: Subject::Any, dst: Subject::Any, ports: PortSpec::parse_list("tcp:80").unwrap() }];
        let acl = Acl::compile(&nodes(), &rules);
        assert!(!acl.ports.contains_key(&(ip(2), ip(3))), "same-user pair already allows everything");
        assert!(acl.ports.contains_key(&(ip(2), ip(4))));
    }

    #[test]
    fn parsing() {
        assert_eq!("any".parse(), Ok(Subject::Any));
        assert_eq!("user:7".parse(), Ok(Subject::User(7)));
        assert_eq!("group:5".parse(), Ok(Subject::Group(5)));
        assert_eq!("device:9".parse(), Ok(Subject::Device(9)));
        assert_eq!(Subject::Group(5).to_string(), "group:5");
        assert!("user:x".parse::<Subject>().is_err() && "all".parse::<Subject>().is_err());
        let p = PortSpec::parse_list(" tcp:22, any:8000-8100 ").unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(PortSpec::format_list(&p), "tcp:22,tcp:8000-8100,udp:8000-8100");
        for bad in ["tcp", "icmp:1", "tcp:0", "tcp:9-1", "tcp:70000"] {
            assert!(PortSpec::parse_list(bad).is_err(), "{bad}");
        }
        assert_eq!(PortSpec::parse_list("").unwrap(), Vec::new());
    }
}
