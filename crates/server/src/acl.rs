//! Device-to-device access control.
//!
//! Devices of the same user reach each other when they share a device group;
//! anything else needs an administrator rule. Rules are symmetric ("both sides
//! may reach each other"). The compiled [`Acl`] is what the backends enforce:
//! the kernel backend turns it into an nftables ruleset, the userspace one
//! checks it per packet, and the relay enforces E2EE pairs.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;
use thiserror::Error;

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

/// A malformed subject specification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AclParseError {
    /// Not `any`, `user:<id>`, `group:<id>` or `device:<id>`.
    #[error("invalid subject {0:?}: use any, user:<id>, group:<id> or device:<id>")]
    Subject(String),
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

/// A symmetric administrator rule allowing mutual peer access between matching devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// First subject.
    pub src: Subject,
    /// Second subject.
    pub dst: Subject,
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

/// The compiled allow-list, keyed by `(source, destination)` address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acl {
    /// Pairs allowed to exchange traffic.
    pub all: BTreeSet<(Ipv4Addr, Ipv4Addr)>,
    /// Mutually allowed pairs that must never be forwarded by the hub, including existing flows.
    pub e2ee: BTreeSet<(Ipv4Addr, Ipv4Addr)>,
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
    /// Expands shared same-user device groups and symmetric `rules` over `nodes`.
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
        // Rules and group membership independently grant mutual access.
        for rule in rules {
            let dst = &subjects[&rule.dst];
            if dst.is_empty() {
                continue;
            }
            for (a, b) in pairs(&subjects[&rule.src], dst) {
                acl.all.insert((a, b));
                acl.all.insert((b, a));
            }
        }
        acl
    }

    /// True if `src` and `dst` are mutually allowed to exchange traffic.
    #[must_use]
    pub fn allows(&self, src: Ipv4Addr, dst: Ipv4Addr) -> bool {
        self.all.contains(&(src, dst))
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
                    let acl = Acl::compile(&nodes, &[Rule { src, dst }]);
                    for (i, a) in nodes.iter().enumerate() {
                        for (j, b) in nodes.iter().enumerate() {
                            let shared = i < 2 && j < 2 && ((bits >> (2 * i)) & (bits >> (2 * j)) & 3 != 0);
                            let forward = from & (1 << i) != 0 && to & (1 << j) != 0;
                            let reverse = from & (1 << j) != 0 && to & (1 << i) != 0;
                            let expected = i != j && (shared || forward || reverse);
                            assert_eq!(acl.allows(a.ip, b.ip), expected);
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
        assert!(acl.allows(ip(2), ip(3)));
        assert!(acl.allows(ip(3), ip(2)));
        assert!(!acl.allows(ip(2), ip(4)));
        assert!(!acl.allows(ip(4), ip(2)));
        assert!(!acl.allows(ip(2), ip(2)), "no self pairs");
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
        assert!(acl.allows(ip(2), ip(3)));
        assert!(acl.allows(ip(3), ip(2)));
        assert!(acl.allows(ip(2), ip(4)));
        assert!(acl.allows(ip(4), ip(2)));
        assert!(!acl.allows(ip(3), ip(4)), "B must not reach C");
        assert!(!acl.allows(ip(4), ip(3)), "C must not reach B");
        for peer in [2, 3, 4] {
            assert!(!acl.allows(ip(5), ip(peer)), "ungrouped device is isolated");
            assert!(!acl.allows(ip(peer), ip(5)), "ungrouped device is isolated");
        }

        let rules = [Rule { src: Subject::Group(10), dst: Subject::Group(20) }];
        let acl = Acl::compile(&nodes, &rules);
        assert!(acl.allows(ip(3), ip(4)));
        assert!(acl.allows(ip(4), ip(3)));
    }

    #[test]
    fn rules_are_symmetric() {
        let rules = [
            Rule { src: Subject::User(2), dst: Subject::Device(1) },
            Rule { src: Subject::Device(4), dst: Subject::Any },
        ];
        let acl = Acl::compile(&nodes(), &rules);
        assert!(acl.allows(ip(4), ip(2)));
        assert!(acl.allows(ip(2), ip(4)));
        for target in [2, 3, 4] {
            assert!(acl.allows(ip(5), ip(target)));
            assert!(acl.allows(ip(target), ip(5)));
        }
    }

    #[test]
    fn parsing() {
        assert_eq!("any".parse(), Ok(Subject::Any));
        assert_eq!("user:7".parse(), Ok(Subject::User(7)));
        assert_eq!("group:5".parse(), Ok(Subject::Group(5)));
        assert_eq!("device:9".parse(), Ok(Subject::Device(9)));
        assert_eq!(Subject::Group(5).to_string(), "group:5");
        assert!("user:x".parse::<Subject>().is_err() && "all".parse::<Subject>().is_err());
    }
}
