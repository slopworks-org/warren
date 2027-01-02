//! Wire formats shared by the Warren server and agent.
//!
//! The agent is size-critical, so everything here is dependency-light: a
//! line-based `key=value` text format instead of JSON, hand-written base64/hex,
//! and HMAC-SHA256 for authenticating registration over plain HTTP.

pub mod cidr;
pub mod codec;
pub mod dns;
mod error;
pub mod kv;
pub mod register;
pub mod relay;

pub use cidr::{Ipv4Cidr, sanitize_route_label};
pub use dns::{DnsConfig, DnsHost, DnsRule};
pub use error::Error;
pub use kv::Kv;

/// Default upstream IPv4 DNS resolvers used by clients when an exit node is active
/// and the server does not push custom `exit_dns` servers.
pub const DEFAULT_EXIT_DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)];

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::{Ipv4Addr, SocketAddrV4};

#[expect(clippy::expect_used, reason = "HMAC accepts keys of every length")]
fn mac(secret: &[u8], label: &[u8], parts: &[&[u8]]) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC takes any key length");
    m.update(label);
    for p in parts {
        m.update(p);
    }
    m
}

/// Version string reported by both binaries.
pub const VERSION: &str = match option_env!("WARREN_BUILD_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// Rolling release containing the current main channel manifest.
pub const MAIN_CHANNEL_TAG: &str = "channel-main";
/// Manifest asset on the rolling main channel release.
pub const MAIN_CHANNEL_MANIFEST: &str = "channel.kv";

/// Source of executable updates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum UpdateChannel {
    /// Stable tagged releases.
    #[default]
    Release,
    /// Published builds of commits to main.
    Main,
}

impl UpdateChannel {
    /// Name used in configuration and on the wire.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Main => "main",
        }
    }

    /// Parses a channel name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "release" => Some(Self::Release),
            "main" => Some(Self::Main),
            _ => None,
        }
    }
}

impl std::fmt::Display for UpdateChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Plain-HTTP path the agent uses once, to register with a token.
pub const REGISTER_PATH: &str = "/agent/v1/register";
/// Control-channel path, served only on the server's tunnel address.
pub const CONFIG_PATH: &str = "/agent/v1/config";
/// Official release repository, where the agent gets executable updates.
pub const RELEASE_REPO: &str = "slopworks-org/warren";

/// The download URL of a release asset from the official repository.
#[must_use]
pub fn asset_url(tag: &str, file: &str) -> String {
    format!("https://github.com/{RELEASE_REPO}/releases/download/{tag}/{file}")
}

/// 64-bit FNV-1a used for stable content versions and interface names.
#[must_use]
pub fn fnv64(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}

/// Hex-encoded SHA-256 of a release asset.
#[must_use]
pub fn asset_sha256(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    codec::hex_encode(&Sha256::digest(data))
}

/// The expected SHA-256 of a file named in a release's SHA256SUMS.
#[must_use]
pub fn asset_checksum<'a>(sums: &'a str, file: &str) -> Option<&'a str> {
    sums.lines().find_map(|l| {
        let (hash, name) = l.split_once(char::is_whitespace)?;
        (name.trim_start().trim_start_matches('*') == file).then_some(hash)
    })
}
/// Release file names of the agent builds.
pub const AGENT_ASSETS: &[&str] = &[
    "warren-linux-aarch64",
    "warren-linux-armv7",
    "warren-linux-x86_64",
    "warren-macos-aarch64",
    "warren-macos-x86_64",
];

/// The release file name of this build, if releases include one.
#[must_use]
pub fn agent_asset() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "aarch64") => Some("warren-linux-aarch64"),
        ("linux", "arm") => Some("warren-linux-armv7"),
        ("linux", "x86_64") => Some("warren-linux-x86_64"),
        ("macos", "aarch64") => Some("warren-macos-aarch64"),
        ("macos", "x86_64") => Some("warren-macos-x86_64"),
        _ => None,
    }
}

/// Parses `1.2.3` or `v1.2.3`; pre-release and build suffixes are refused.
#[must_use]
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    strict_core(s.strip_prefix('v').unwrap_or(s))
}

/// Whether this is a valid release or prerelease version.
#[must_use]
pub fn valid_version(version: &str) -> bool {
    version_parts(version).is_some()
}

type VersionNumbers = (u64, u64, u64);

fn version_parts(version: &str) -> Option<(VersionNumbers, Option<&str>)> {
    let valid = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let numeric = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    let (version, build) = version.split_once('+').map_or((version, None), |(v, b)| (v, Some(b)));
    if build.is_some_and(|b| !b.split('.').all(valid)) {
        return None;
    }
    let (core, pre) = version.split_once('-').map_or((version, None), |(v, p)| (v, Some(p)));
    if pre.is_some_and(|p| !p.split('.').all(|part| valid(part) && !(numeric(part) && leading_zero(part)))) {
        return None;
    }
    let numbers = core.strip_prefix('v').unwrap_or(core);
    Some((strict_core(numbers)?, pre))
}

fn decimal(s: &str) -> bool {
    !s.is_empty() && !leading_zero(s) && s.bytes().all(|b| b.is_ascii_digit())
}

fn strict_core(s: &str) -> Option<VersionNumbers> {
    let mut parts = s.split('.');
    let number = |part: &str| if decimal(part) { part.parse::<u64>().ok() } else { None };
    let core = (number(parts.next()?)?, number(parts.next()?)?, number(parts.next()?)?);
    parts.next().is_none().then_some(core)
}

fn leading_zero(part: &str) -> bool {
    part.len() > 1 && part.starts_with('0')
}

fn compare_prereleases(left: &str, right: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let mut right = right.split('.');
    for a in left.split('.') {
        let Some(b) = right.next() else { return Ordering::Greater };
        let numeric = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        let order = match (numeric(a), numeric(b)) {
            (true, true) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => a.cmp(b),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    if right.next().is_some() { Ordering::Less } else { Ordering::Equal }
}

/// Whether `candidate` has higher `SemVer` precedence than `current`.
#[must_use]
pub fn is_newer(candidate: &str, current: &str) -> bool {
    let (Some((candidate, a)), Some((current, b))) = (version_parts(candidate), version_parts(current)) else {
        return false;
    };
    candidate > current
        || (candidate == current
            && match (a, b) {
                (None, Some(_)) => true,
                (Some(a), Some(b)) => compare_prereleases(a, b).is_gt(),
                _ => false,
            })
}

fn valid_sha(sha: &str) -> bool {
    (7..=40).contains(&sha.len()) && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses the base version, first-parent revision and abbreviated commit of a main build.
#[must_use]
pub fn parse_main_version(s: &str) -> Option<(VersionNumbers, u64, &str)> {
    let (base, suffix) = s.split_once("-main.")?;
    let (revision, sha) = suffix.split_once(".g")?;
    if !decimal(revision) || revision == "0" || !valid_sha(sha) {
        return None;
    }
    Some((strict_core(base)?, revision.parse().ok()?, sha))
}

/// Immutable build advertised by the main channel pointer.
#[derive(Debug, PartialEq, Eq)]
pub struct MainManifest {
    /// Version embedded in the executables.
    pub version: String,
    /// Immutable release tag derived from the version.
    pub tag: String,
    /// Source commit, when supplied.
    pub commit: Option<String>,
}

/// Reads a main channel manifest and verifies its release tag and optional commit.
#[must_use]
pub fn parse_main_manifest(text: &str) -> Option<MainManifest> {
    let kv = Kv::parse(text).ok()?;
    if ["version", "tag", "commit"].iter().any(|key| kv.get_all(key).nth(1).is_some()) {
        return None;
    }
    let version = kv.get("version")?;
    let (_, rev, sha) = parse_main_version(version)?;
    let tag = kv.get("tag")?;
    let commit = kv.get("commit");
    if tag != format!("main-{rev}-g{sha}") || commit.is_some_and(|s| !valid_sha(s) || !s.starts_with(sha)) {
        return None;
    }
    Some(MainManifest { version: version.into(), tag: tag.into(), commit: commit.map(str::to_string) })
}

/// Whether a candidate on the selected channel can replace the current version.
#[must_use]
pub fn is_update_available(channel: UpdateChannel, candidate: &str, current: &str) -> bool {
    match channel {
        UpdateChannel::Release => parse_version(candidate).is_some() && is_newer(candidate, current),
        UpdateChannel::Main => {
            let Some((base, rev, _)) = parse_main_version(candidate) else { return false };
            if let Some((current, revision, _)) = parse_main_version(current) {
                (base, rev) > (current, revision)
            } else {
                parse_version(current).or_else(|| version_parts(current).map(|(v, _)| v)).is_some_and(|v| base >= v)
            }
        }
    }
}

/// TCP port of the control channel on the server's tunnel address.
pub const DEFAULT_CTL_PORT: u16 = 7180;
/// Default UDP port of the WireGuard hub.
pub const DEFAULT_WG_PORT: u16 = 51820;
/// Keepalive the agent asks the kernel for, so NAT mappings stay open.
pub const DEFAULT_KEEPALIVE: u16 = 25;
/// How long the server holds a config long-poll open, in seconds.
pub const LONG_POLL_SECS: u64 = 50;

/// A WireGuard peer as the server describes it to an agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerConfig {
    /// Base64 public key.
    pub public_key: String,
    /// `host:port`; resolved by the agent. Empty when the peer has no endpoint.
    pub endpoint: String,
    /// CIDRs routed to this peer.
    pub allowed_ips: Vec<String>,
    /// Persistent keepalive interval in seconds; 0 disables it.
    pub keepalive: u16,
}

impl PeerConfig {
    /// The peer's primary overlay IPv4 host address (the first `/32` entry in `allowed_ips`).
    #[must_use]
    pub fn overlay_ip(&self) -> Option<Ipv4Addr> {
        self.allowed_ips.first()?.strip_suffix("/32")?.parse().ok()
    }

    /// Extra IPv4 subnets routed through this peer (entries after the primary `/32`).
    ///
    /// # Errors
    /// Returns a static error description when `allowed_ips` does not start with
    /// an IPv4 `/32` host address or any remaining entry is not a valid subnet CIDR.
    pub fn subnet_routes(&self) -> Result<Vec<Ipv4Cidr>, &'static str> {
        if self.overlay_ip().is_none() {
            return Err("peer must start with an IPv4 /32 overlay address");
        }
        self.allowed_ips[1..].iter().map(|entry| Ipv4Cidr::parse_subnet(entry)).collect()
    }

    /// `key endpoint ips keepalive`, with `-` for an empty endpoint.
    fn encode(&self) -> String {
        let endpoint = if self.endpoint.is_empty() { "-" } else { &self.endpoint };
        format!("{} {endpoint} {} {}", self.public_key, self.allowed_ips.join(","), self.keepalive)
    }

    fn parse(line: &str, field: &'static str) -> Result<Self, Error> {
        let mut it = line.split(' ');
        let (Some(key), Some(ep), Some(ips), Some(ka), None) = (it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            return Err(Error::BadField(field));
        };
        codec::decode_key(key).ok_or(Error::BadField(field))?;
        Ok(PeerConfig {
            public_key: key.to_string(),
            endpoint: if ep == "-" { String::new() } else { ep.to_string() },
            allowed_ips: ips.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect(),
            keepalive: ka.parse().map_err(|_| Error::BadField(field))?,
        })
    }
}

/// A subnet routed through this device as a gateway.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubnetRoute {
    /// Canonical IPv4 subnet prefix.
    pub cidr: Ipv4Cidr,
    /// Optional human-readable label for the route.
    pub label: String,
}

impl SubnetRoute {
    fn encode(&self) -> String {
        let label = self.label.trim();
        if label.is_empty() { self.cidr.to_string() } else { format!("{} {label}", self.cidr) }
    }

    fn parse(line: &str) -> Result<Self, Error> {
        let (cidr_str, raw_label) = line.split_once(' ').map_or((line, ""), |(c, l)| (c, l));
        let cidr = Ipv4Cidr::parse_subnet(cidr_str).map_err(|_| Error::BadField("gateway_route"))?;
        let label = sanitize_route_label(raw_label).map_err(|_| Error::BadField("gateway_route"))?;
        Ok(Self { cidr, label })
    }
}

/// Metadata for an external subnet reachable through a relay gateway peer.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerRoute {
    /// Overlay IPv4 address of the gateway peer.
    pub gateway: Ipv4Addr,
    /// Canonical IPv4 subnet prefix routed through `gateway`.
    pub cidr: Ipv4Cidr,
    /// Optional human-readable label for the route.
    pub label: String,
}

impl PeerRoute {
    pub(crate) fn encode(&self) -> String {
        let label = self.label.trim();
        if label.is_empty() {
            format!("{} {}", self.gateway, self.cidr)
        } else {
            format!("{} {} {label}", self.gateway, self.cidr)
        }
    }

    pub(crate) fn parse(line: &str) -> Result<Self, Error> {
        let (gw_str, rest) = line.split_once(' ').ok_or(Error::BadField("e2ee_route"))?;
        let gateway: Ipv4Addr = gw_str.parse().map_err(|_| Error::BadField("e2ee_route"))?;
        let (cidr_str, raw_label) = rest.split_once(' ').map_or((rest, ""), |(c, l)| (c, l));
        let cidr = Ipv4Cidr::parse_subnet(cidr_str).map_err(|_| Error::BadField("e2ee_route"))?;
        let label = sanitize_route_label(raw_label).map_err(|_| Error::BadField("e2ee_route"))?;
        Ok(Self { gateway, cidr, label })
    }
}

/// An authorized exit node peer reachable through the relay.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExitNode {
    /// Overlay IPv4 address of the exit node peer.
    pub overlay_ip: Ipv4Addr,
    /// Optional human-readable display name for the exit node (at most 64 chars, single line).
    pub name: String,
}

impl ExitNode {
    fn encode(&self) -> String {
        let name = self.name.trim();
        if name.is_empty() { self.overlay_ip.to_string() } else { format!("{} {name}", self.overlay_ip) }
    }

    fn parse(line: &str) -> Result<Self, Error> {
        let (ip_str, raw_name) = line.split_once(' ').map_or((line, ""), |(ip, n)| (ip, n));
        let overlay_ip: Ipv4Addr = ip_str.parse().map_err(|_| Error::BadField("e2ee_exit"))?;
        let name = sanitize_route_label(raw_name).map_err(|_| Error::BadField("e2ee_exit"))?;
        Ok(Self { overlay_ip, name })
    }
}

/// A short-lived relay credential issued only on the WireGuard control channel.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayConfig {
    /// Public UDP port on the same host as the hub.
    pub port: u16,
    /// Per-device, per-client-session envelope authentication key.
    pub secret: [u8; 32],
    /// Peer keys and pinned host/subnet routes, with an optional direct LAN endpoint.
    pub peers: Vec<PeerConfig>,
    /// Optional label metadata for external subnets routed through gateway peers.
    pub routes: Vec<PeerRoute>,
}

impl RelayConfig {
    /// Appends this relay configuration's pairs to `kv`.
    pub fn push_kv(&self, kv: &mut Kv) {
        kv.push("relay_port", self.port.to_string());
        kv.push("relay_secret", codec::hex_encode(&self.secret));
        for p in &self.peers {
            kv.push("e2ee_peer", p.encode());
        }
        for r in &self.routes {
            kv.push("e2ee_route", r.encode());
        }
    }
}

impl std::fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayConfig")
            .field("port", &self.port)
            .field("peers", &self.peers)
            .field("routes", &self.routes)
            .finish_non_exhaustive()
    }
}

/// Desired tunnel state pushed by the server over the control channel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentConfig {
    /// Identifies the content: changes whenever anything else in the config
    /// does. The agent long-polls for a config with a different version.
    pub version: u64,
    /// Server-side id of this device.
    pub device_id: u64,
    /// Display name of this device.
    pub name: String,
    /// The device's tunnel address with the network prefix, e.g. `10.77.0.5/16`.
    pub address: String,
    /// Server address inside the tunnel and control port, e.g. `10.77.0.1:7180`.
    pub control: String,
    /// Peers to configure; in the hub-and-spoke topology, only the server.
    pub peers: Vec<PeerConfig>,
    /// Blind relay configuration for negotiated end-to-end sessions.
    pub relay: Option<RelayConfig>,
    /// External IPv4 subnets this device forwards as a subnet gateway.
    pub gateway_routes: Vec<SubnetRoute>,
    /// Split DNS rules and internal device naming records.
    pub dns: DnsConfig,
    /// Whether this device is locally opted in and server-approved to act as an exit node.
    pub exit_self: bool,
    /// Authorized exit nodes reachable through the relay, sorted by `overlay_ip`.
    pub exit_nodes: Vec<ExitNode>,
    /// Optional upstream IPv4 DNS resolvers to use while routing through an exit node.
    /// Empty means clients fall back to [`DEFAULT_EXIT_DNS`].
    pub exit_dns: Vec<Ipv4Addr>,
    /// Requested agent version, empty when there is no dashboard request.
    /// This is a hint. The agent's local policy and official release decide what runs.
    pub update: String,
    /// Consent generation attached to the dashboard request, when supported.
    pub update_generation: Option<String>,
}

impl AgentConfig {
    /// Serializes into `kv` pairs; peers become repeated `peer` lines.
    #[must_use]
    pub fn to_kv(&self) -> Kv {
        let mut kv = Kv::new();
        self.write_kv(&mut kv);
        kv
    }

    /// Appends this config's pairs to `kv`.
    pub fn write_kv(&self, kv: &mut Kv) {
        kv.push("version", self.version.to_string());
        kv.push("device_id", self.device_id.to_string());
        kv.push("name", &self.name);
        kv.push("address", &self.address);
        kv.push("control", &self.control);
        for p in &self.peers {
            kv.push("peer", p.encode());
        }
        if let Some(relay) = &self.relay {
            relay.push_kv(kv);
        }
        for r in &self.gateway_routes {
            kv.push("gateway_route", r.encode());
        }
        if !self.dns.is_empty() {
            self.dns.push_kv(kv);
        }
        if self.exit_self {
            kv.push("exit_self", "1");
        }
        for exit in &self.exit_nodes {
            kv.push("e2ee_exit", exit.encode());
        }
        if !self.exit_dns.is_empty() {
            let ips: Vec<String> = self.exit_dns.iter().map(ToString::to_string).collect();
            kv.push("exit_dns", ips.join(","));
        }
        if !self.update.is_empty() {
            kv.push("update", &self.update);
            if let Some(generation) = &self.update_generation {
                kv.push("update_generation", generation);
            }
        }
    }

    /// Parses a config written by [`AgentConfig::write_kv`]; other keys are ignored.
    ///
    /// # Errors
    /// When a field is missing or malformed.
    pub fn from_kv(kv: &Kv) -> Result<Self, Error> {
        let mut cfg = AgentConfig {
            relay: None,
            version: kv.parse_field("version")?,
            device_id: kv.parse_field("device_id")?,
            name: kv.req("name")?.to_string(),
            address: kv.req("address")?.to_string(),
            control: kv.req("control")?.to_string(),
            peers: kv.get_all("peer").map(|l| PeerConfig::parse(l, "peer")).collect::<Result<Vec<_>, _>>()?,
            gateway_routes: parse_gateway_routes(kv, kv.req("address")?, kv.req("control")?)?,
            dns: dns::parse_config(kv, kv.req("address")?, kv.req("control")?)?,
            exit_self: parse_exit_self(kv)?,
            exit_nodes: Vec::new(),
            exit_dns: parse_exit_dns(kv, kv.req("control")?)?,
            update: kv.get("update").unwrap_or_default().to_string(),
            update_generation: kv.get("update_generation").map(str::to_string),
        };
        cfg.relay = relay::parse_config(kv, &cfg)?;
        cfg.exit_nodes = parse_exit_nodes(kv, cfg.relay.as_ref())?;
        Ok(cfg)
    }
}

fn parse_exit_self(kv: &Kv) -> Result<bool, Error> {
    if kv.get_all("exit_self").nth(1).is_some() {
        return Err(Error::BadField("exit_self"));
    }
    match kv.get("exit_self") {
        None => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(Error::BadField("exit_self")),
    }
}

fn parse_exit_nodes(kv: &Kv, relay: Option<&RelayConfig>) -> Result<Vec<ExitNode>, Error> {
    let raw: Vec<&str> = kv.get_all("e2ee_exit").collect();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let Some(relay) = relay else {
        return Err(Error::MissingField("relay_port"));
    };
    let peer_ips: std::collections::BTreeSet<Ipv4Addr> =
        relay.peers.iter().filter_map(PeerConfig::overlay_ip).collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut exits = Vec::with_capacity(raw.len());
    for line in raw {
        let exit = ExitNode::parse(line)?;
        if !peer_ips.contains(&exit.overlay_ip) || !seen.insert(exit.overlay_ip) {
            return Err(Error::BadField("e2ee_exit"));
        }
        exits.push(exit);
    }
    exits.sort_by_key(|e| e.overlay_ip);
    Ok(exits)
}

fn parse_exit_dns(kv: &Kv, control: &str) -> Result<Vec<Ipv4Addr>, Error> {
    if kv.get_all("exit_dns").nth(1).is_some() {
        return Err(Error::BadField("exit_dns"));
    }
    let Some(raw) = kv.get("exit_dns") else {
        return Ok(Vec::new());
    };
    if raw.is_empty() {
        return Err(Error::BadField("exit_dns"));
    }
    let control_ip = control.parse::<SocketAddrV4>().ok().map(|a| *a.ip());
    let mut seen = std::collections::BTreeSet::new();
    let mut ips = Vec::new();
    for part in raw.split(',') {
        let ip: Ipv4Addr = part.parse().map_err(|_| Error::BadField("exit_dns"))?;
        if !dns::is_valid_nameserver_ip(ip)
            || control_ip == Some(ip)
            || !seen.insert(ip)
            || ips.len() >= dns::MAX_DNS_NAMESERVERS
        {
            return Err(Error::BadField("exit_dns"));
        }
        ips.push(ip);
    }
    Ok(ips)
}

fn parse_gateway_routes(kv: &Kv, address: &str, control: &str) -> Result<Vec<SubnetRoute>, Error> {
    let raw: Vec<&str> = kv.get_all("gateway_route").collect();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let overlay = Ipv4Cidr::parse_overlay_network(address).ok_or(Error::BadField("address"))?;
    let control_ip = control.parse::<SocketAddrV4>().ok().map(|a| *a.ip());
    let mut routes: Vec<SubnetRoute> = Vec::with_capacity(raw.len());
    for line in raw {
        let route = SubnetRoute::parse(line)?;
        if route.cidr.overlaps(overlay)
            || control_ip.is_some_and(|ip| route.cidr.contains_ip(ip))
            || routes.iter().any(|existing| existing.cidr.overlaps(route.cidr))
        {
            return Err(Error::BadField("gateway_route"));
        }
        routes.push(route);
    }
    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_tags_use_the_same_decimal_grammar_as_the_update_policy() {
        for value in ["1.2.3", "v1.2.3", "1.02.3", "1.+2.3", "v01.2.3", "1.2", "1.2.3.4"] {
            assert_eq!(parse_version(value).is_some(), valid_version(value), "{value}");
        }
    }

    fn test_base_config() -> AgentConfig {
        AgentConfig {
            version: 11,
            device_id: 5,
            name: "laptop".into(),
            address: "10.77.0.5/16".into(),
            control: "10.77.0.1:7180".into(),
            peers: vec![PeerConfig {
                public_key: codec::encode_key(&[1; 32]),
                endpoint: "vpn.example.com:51820".into(),
                allowed_ips: vec!["10.77.0.0/16".into()],
                keepalive: 25,
            }],
            ..AgentConfig::default()
        }
    }

    fn peer(key: u8, ips: &[&str], keepalive: u16) -> PeerConfig {
        PeerConfig {
            public_key: codec::encode_key(&[key; 32]),
            endpoint: String::new(),
            allowed_ips: ips.iter().map(|s| (*s).into()).collect(),
            keepalive,
        }
    }

    #[test]
    fn agent_config_roundtrip() {
        let cfg = test_base_config();
        let text = cfg.to_kv().encode();
        for absent in ["update", "gateway_route", "e2ee_route", "dns_", "exit_self", "e2ee_exit", "exit_dns"] {
            assert!(!text.contains(absent));
        }
        assert_eq!(cfg, AgentConfig::from_kv(&Kv::parse(&text).unwrap()).unwrap());
        let peer_line = peer(9, &["10.77.0.7/32"], 10);
        let encrypted = AgentConfig {
            relay: Some(RelayConfig {
                port: 51821,
                secret: [9; 32],
                peers: vec![peer_line.clone()],
                routes: Vec::new(),
            }),
            ..cfg.clone()
        };
        assert_eq!(AgentConfig::from_kv(&encrypted.to_kv()).unwrap(), encrypted);
        let mut overlap = encrypted.to_kv();
        overlap.push("e2ee_peer", PeerConfig { public_key: codec::encode_key(&[8; 32]), ..peer_line }.encode());
        assert_eq!(AgentConfig::from_kv(&overlap), Err(Error::BadField("e2ee_peer")));
        let mut duplicate = encrypted.to_kv();
        duplicate.push("relay_secret", codec::hex_encode(&[0; 32]));
        assert_eq!(AgentConfig::from_kv(&duplicate), Err(Error::BadField("relay_secret")));
        let mut partial = cfg.to_kv();
        partial.push("relay_secret", codec::hex_encode(&[0; 32]));
        assert_eq!(AgentConfig::from_kv(&partial), Err(Error::MissingField("relay_port")));
        let mut with_unknown = encrypted.to_kv();
        with_unknown.push("unknown_field", "ignored");
        with_unknown.push("future_option", "value");
        assert_eq!(AgentConfig::from_kv(&with_unknown).unwrap(), encrypted);
        let with_update = AgentConfig { update: "0.2.0".into(), ..cfg.clone() };
        assert_eq!(AgentConfig::from_kv(&with_update.to_kv()).unwrap(), with_update);
        let numbered = AgentConfig { update_generation: Some("epoch:1".into()), ..with_update };
        assert_eq!(AgentConfig::from_kv(&numbered.to_kv()).unwrap(), numbered);
        let mut kv = Kv::parse(&text).unwrap();
        kv.push("peer", "notakey - x 1");
        assert_eq!(AgentConfig::from_kv(&kv), Err(Error::BadField("peer")));
        assert_eq!(AgentConfig::from_kv(&Kv::new()), Err(Error::MissingField("version")));
    }

    #[test]
    fn subnet_routes_and_multi_cidr_relay_peers_roundtrip() {
        let base = test_base_config();
        let gw_peer = peer(2, &["10.77.0.10/32", "192.168.10.0/24", "172.16.0.0/20"], 0);
        assert_eq!(gw_peer.overlay_ip(), Some(Ipv4Addr::new(10, 77, 0, 10)));
        assert_eq!(
            gw_peer.subnet_routes().unwrap(),
            vec!["192.168.10.0/24".parse().unwrap(), "172.16.0.0/20".parse().unwrap()]
        );

        let full = AgentConfig {
            gateway_routes: vec![
                SubnetRoute { cidr: "192.168.50.0/24".parse().unwrap(), label: "Home LAN".into() },
                SubnetRoute { cidr: "10.99.0.0/16".parse().unwrap(), label: String::new() },
            ],
            relay: Some(RelayConfig {
                port: 51821,
                secret: [4; 32],
                peers: vec![gw_peer],
                routes: vec![
                    PeerRoute {
                        gateway: Ipv4Addr::new(10, 77, 0, 10),
                        cidr: "192.168.10.0/24".parse().unwrap(),
                        label: "Office LAN".into(),
                    },
                    PeerRoute {
                        gateway: Ipv4Addr::new(10, 77, 0, 10),
                        cidr: "172.16.0.0/20".parse().unwrap(),
                        label: String::new(),
                    },
                ],
            }),
            ..base
        };
        let encoded = full.to_kv().encode();
        for expected in [
            "gateway_route=192.168.50.0/24 Home LAN\n",
            "gateway_route=10.99.0.0/16\n",
            "e2ee_route=10.77.0.10 192.168.10.0/24 Office LAN\n",
            "e2ee_route=10.77.0.10 172.16.0.0/20\n",
        ] {
            assert!(encoded.contains(expected), "{expected}");
        }
        assert_eq!(AgentConfig::from_kv(&Kv::parse(&encoded).unwrap()).unwrap(), full);
    }

    #[test]
    fn subnet_routes_and_multi_cidr_relay_peers_reject_invalid_configs() {
        let base = test_base_config();
        let gw_peer = peer(2, &["10.77.0.10/32", "192.168.10.0/24"], 0);

        for bad in ["0.0.0.0/0", "10.0.0.0/7", "127.0.0.0/8", "169.254.0.0/16", "192.168.1.1/24", "10.77.1.0/24"] {
            let mut kv = base.to_kv();
            kv.push("gateway_route", bad);
            assert_eq!(AgentConfig::from_kv(&kv), Err(Error::BadField("gateway_route")), "{bad}");
        }
        let mut dup_gw = base.to_kv();
        dup_gw.push("gateway_route", "192.168.10.0/24");
        dup_gw.push("gateway_route", "192.168.10.128/25");
        assert_eq!(AgentConfig::from_kv(&dup_gw), Err(Error::BadField("gateway_route")));

        let make_relay = |peers: Vec<PeerConfig>| {
            let mut kv = base.to_kv();
            RelayConfig { port: 51821, secret: [4; 32], peers, routes: Vec::new() }.push_kv(&mut kv);
            kv
        };
        for bad_cidr in [
            "0.0.0.0/0",
            "10.0.0.0/7",
            "127.0.0.0/8",
            "224.0.0.0/8",
            "240.0.0.0/8",
            "192.168.20.1/24",
            "10.77.2.0/24",
            "10.0.0.0/8",
        ] {
            let kv = make_relay(vec![peer(2, &["10.77.0.10/32", bad_cidr], 0)]);
            assert_eq!(AgentConfig::from_kv(&kv), Err(Error::BadField("e2ee_peer")), "{bad_cidr}");
        }

        let cross_overlap = make_relay(vec![
            peer(2, &["10.77.0.10/32", "192.168.0.0/16"], 0),
            peer(3, &["10.77.0.11/32", "192.168.10.0/24"], 0),
        ]);
        assert_eq!(AgentConfig::from_kv(&cross_overlap), Err(Error::BadField("e2ee_peer")));

        let mut self_loop = make_relay(vec![gw_peer.clone()]);
        self_loop.push("gateway_route", "192.168.10.0/24");
        assert_eq!(AgentConfig::from_kv(&self_loop), Err(Error::BadField("e2ee_peer")));

        let mut unmatched = make_relay(vec![gw_peer.clone()]);
        unmatched.push("e2ee_route", "10.77.0.10 192.168.99.0/24 Nope");
        assert_eq!(AgentConfig::from_kv(&unmatched), Err(Error::BadField("e2ee_route")));

        let mut dup_meta = make_relay(vec![gw_peer]);
        dup_meta.push("e2ee_route", "10.77.0.10 192.168.10.0/24 First");
        dup_meta.push("e2ee_route", "10.77.0.10 192.168.10.0/24 Second");
        assert_eq!(AgentConfig::from_kv(&dup_meta), Err(Error::BadField("e2ee_route")));

        let mut dangling = base.to_kv();
        dangling.push("e2ee_route", "10.77.0.10 192.168.10.0/24 Office");
        assert_eq!(AgentConfig::from_kv(&dangling), Err(Error::MissingField("relay_port")));
    }

    #[test]
    fn empty_optional_fields_emit_minimal_wire_format_and_stable_hash() {
        let cfg = AgentConfig {
            version: 0,
            device_id: 2,
            name: "node".into(),
            address: "10.77.0.2/16".into(),
            relay: Some(RelayConfig {
                port: 51821,
                secret: [9; 32],
                peers: vec![peer(2, &["10.77.0.3/32"], 0)],
                routes: Vec::new(),
            }),
            ..test_base_config()
        };
        let expected = format!(
            "version=0\ndevice_id=2\nname=node\naddress=10.77.0.2/16\ncontrol=10.77.0.1:7180\npeer={} vpn.example.com:51820 10.77.0.0/16 25\nrelay_port=51821\nrelay_secret={}\ne2ee_peer={} - 10.77.0.3/32 0\n",
            codec::encode_key(&[1; 32]),
            codec::hex_encode(&[9; 32]),
            codec::encode_key(&[2; 32]),
        );
        let actual = cfg.to_kv().encode();
        assert_eq!(actual, expected);
        assert_eq!(fnv64(actual.as_bytes()), fnv64(expected.as_bytes()));
    }

    #[test]
    fn dns_config_roundtrip_and_validation() {
        let base = test_base_config();
        let full = AgentConfig {
            dns: DnsConfig {
                domain: Some("warren.internal".into()),
                rules: vec![
                    DnsRule {
                        domain: "corp.example.com".into(),
                        nameservers: vec![
                            SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 53), 53),
                            SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 54), 5353),
                        ],
                        label: "Office DNS".into(),
                    },
                    DnsRule {
                        domain: "lab".into(),
                        nameservers: vec![SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 9), 53)],
                        label: String::new(),
                    },
                ],
                hosts: vec![
                    DnsHost { name: "laptop".into(), address: Ipv4Addr::new(10, 77, 0, 5) },
                    DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 9) },
                ],
            },
            ..base.clone()
        };
        assert!(!full.dns.is_empty());
        let encoded = full.to_kv().encode();
        assert!(encoded.contains("dns_domain=warren.internal\n"));
        assert!(encoded.contains("dns_rule=corp.example.com 192.168.10.53,192.168.10.54:5353 Office DNS\n"));
        assert!(encoded.contains("dns_rule=lab 10.77.0.9\n"));
        assert!(encoded.contains("dns_host=laptop 10.77.0.5\n"));
        assert!(encoded.contains("dns_host=nas 10.77.0.9\n"));
        let decoded = AgentConfig::from_kv(&Kv::parse(&encoded).unwrap()).unwrap();
        assert_eq!(decoded, full);

        // Single-label or duplicate dns_domain rejected.
        for bad_domain in ["single", ".warren.internal", "bad_label.internal"] {
            let mut kv = base.to_kv();
            kv.push("dns_domain", bad_domain);
            assert_eq!(AgentConfig::from_kv(&kv), Err(Error::BadField("dns_domain")), "{bad_domain}");
        }
        let mut dup_domain = base.to_kv();
        dup_domain.push("dns_domain", "warren.internal");
        dup_domain.push("dns_domain", "mesh.internal");
        assert_eq!(AgentConfig::from_kv(&dup_domain), Err(Error::BadField("dns_domain")));

        // Invalid dns_rule cases: loopback, duplicate ns, >4 ns, control IP, duplicate rule, matches dns_domain.
        for bad_rule in [
            "corp.example.com",
            "corp.example.com 127.0.0.1",
            "corp.example.com 0.0.0.0",
            "corp.example.com 169.254.1.1",
            "corp.example.com 224.0.0.251",
            "corp.example.com 10.77.0.1",
            "corp.example.com 1.1.1.1,1.1.1.1",
            "corp.example.com 1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9",
            "corp.example.com 1.1.1.1:0",
            ".corp.example.com 1.1.1.1",
            &format!("corp.example.com 1.1.1.1 {}", "x".repeat(65)),
        ] {
            let mut kv = base.to_kv();
            kv.push("dns_rule", bad_rule);
            assert_eq!(AgentConfig::from_kv(&kv), Err(Error::BadField("dns_rule")), "{bad_rule}");
        }
        let mut dup_rule = base.to_kv();
        dup_rule.push("dns_rule", "corp.example.com 192.168.10.53");
        dup_rule.push("dns_rule", "CORP.EXAMPLE.COM 192.168.10.54");
        assert_eq!(AgentConfig::from_kv(&dup_rule), Err(Error::BadField("dns_rule")));

        let mut collision_rule = base.to_kv();
        collision_rule.push("dns_domain", "warren.internal");
        collision_rule.push("dns_rule", "warren.internal 192.168.10.53");
        assert_eq!(AgentConfig::from_kv(&collision_rule), Err(Error::BadField("dns_rule")));

        // dns_host without dns_domain, duplicate label, control IP, outside overlay, or invalid label rejected.
        let mut orphan_host = base.to_kv();
        orphan_host.push("dns_host", "laptop 10.77.0.5");
        assert_eq!(AgentConfig::from_kv(&orphan_host), Err(Error::BadField("dns_host")));

        for bad_host in ["bad.label 10.77.0.5", "-bad 10.77.0.5", "ctrl 10.77.0.1", "ext 192.168.1.5", "onlyname"] {
            let mut kv = base.to_kv();
            kv.push("dns_domain", "warren.internal");
            kv.push("dns_host", bad_host);
            assert_eq!(AgentConfig::from_kv(&kv), Err(Error::BadField("dns_host")), "{bad_host}");
        }
        let mut dup_host = base.to_kv();
        dup_host.push("dns_domain", "warren.internal");
        dup_host.push("dns_host", "laptop 10.77.0.5");
        dup_host.push("dns_host", "LAPTOP 10.77.0.6");
        assert_eq!(AgentConfig::from_kv(&dup_host), Err(Error::BadField("dns_host")));
    }

    #[test]
    fn exit_nodes_roundtrip_validation_and_hash_stability() {
        assert_eq!(DEFAULT_EXIT_DNS, [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]);

        let base = test_base_config();
        let empty_encoded = base.to_kv().encode();
        assert!(
            !empty_encoded.contains("exit_self")
                && !empty_encoded.contains("e2ee_exit")
                && !empty_encoded.contains("exit_dns")
        );
        assert_eq!(fnv64(empty_encoded.as_bytes()), fnv64(test_base_config().to_kv().encode().as_bytes()));
        let peer_a = peer(2, &["10.77.0.10/32"], 0);
        let peer_b = peer(3, &["10.77.0.11/32"], 0);
        let full = AgentConfig {
            relay: Some(RelayConfig {
                port: 51821,
                secret: [4; 32],
                peers: vec![peer_a.clone(), peer_b.clone()],
                routes: Vec::new(),
            }),
            exit_self: true,
            exit_nodes: vec![
                ExitNode { overlay_ip: Ipv4Addr::new(10, 77, 0, 10), name: "Home Exit".into() },
                ExitNode { overlay_ip: Ipv4Addr::new(10, 77, 0, 11), name: String::new() },
            ],
            exit_dns: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)],
            ..base.clone()
        };
        let encoded = full.to_kv().encode();
        assert!(encoded.contains("exit_self=1\n"));
        assert!(encoded.contains("e2ee_exit=10.77.0.10 Home Exit\n"));
        assert!(encoded.contains("e2ee_exit=10.77.0.11\n"));
        assert!(encoded.contains("exit_dns=1.1.1.1,9.9.9.9\n"));
        assert_eq!(AgentConfig::from_kv(&Kv::parse(&encoded).unwrap()).unwrap(), full);

        // Unsorted e2ee_exit lines normalize into deterministic overlay_ip order.
        let mut unsorted = base.to_kv();
        RelayConfig { port: 51821, secret: [4; 32], peers: vec![peer_a.clone(), peer_b.clone()], routes: Vec::new() }
            .push_kv(&mut unsorted);
        unsorted.push("e2ee_exit", "10.77.0.11 Second");
        unsorted.push("e2ee_exit", "10.77.0.10 First");
        let parsed_sorted = AgentConfig::from_kv(&unsorted).unwrap();
        assert_eq!(
            parsed_sorted.exit_nodes,
            vec![
                ExitNode { overlay_ip: Ipv4Addr::new(10, 77, 0, 10), name: "First".into() },
                ExitNode { overlay_ip: Ipv4Addr::new(10, 77, 0, 11), name: "Second".into() },
            ]
        );

        // exit_self validation.
        for bad in ["0", "true", "2", ""] {
            let mut kv = base.to_kv();
            kv.push("exit_self", bad);
            assert_eq!(AgentConfig::from_kv(&kv), Err(Error::BadField("exit_self")), "{bad:?}");
        }
        let mut dup_self = base.to_kv();
        dup_self.push("exit_self", "1");
        dup_self.push("exit_self", "1");
        assert_eq!(AgentConfig::from_kv(&dup_self), Err(Error::BadField("exit_self")));

        // e2ee_exit validation: dangling without relay, not in relay.peers, duplicate, bad IP, overlong name.
        let mut dangling = base.to_kv();
        dangling.push("e2ee_exit", "10.77.0.10 Home");
        assert_eq!(AgentConfig::from_kv(&dangling), Err(Error::MissingField("relay_port")));

        let make_relay = || {
            let mut kv = base.to_kv();
            RelayConfig { port: 51821, secret: [4; 32], peers: vec![peer_a.clone()], routes: Vec::new() }
                .push_kv(&mut kv);
            kv
        };
        for bad_exit in [
            "10.77.0.99 Unknown",
            "10.77.0.5 Self",
            "10.77.0.1 Hub",
            "not-an-ip Name",
            &format!("10.77.0.10 {}", "x".repeat(65)),
        ] {
            let mut kv = make_relay();
            kv.push("e2ee_exit", bad_exit);
            assert_eq!(AgentConfig::from_kv(&kv), Err(Error::BadField("e2ee_exit")), "{bad_exit:?}");
        }
        let mut dup_exit = make_relay();
        dup_exit.push("e2ee_exit", "10.77.0.10 First");
        dup_exit.push("e2ee_exit", "10.77.0.10 Second");
        assert_eq!(AgentConfig::from_kv(&dup_exit), Err(Error::BadField("e2ee_exit")));

        // exit_dns validation: empty, reserved ranges, control IP, port suffix, duplicates, >4, repeated key.
        for bad_dns in [
            "",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "224.0.0.1",
            "240.0.0.1",
            "10.77.0.1",
            "1.1.1.1:53",
            "1.1.1.1,1.1.1.1",
            "1.1.1.1,",
            "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9",
        ] {
            let mut kv = base.to_kv();
            kv.push("exit_dns", bad_dns);
            assert_eq!(AgentConfig::from_kv(&kv), Err(Error::BadField("exit_dns")), "{bad_dns:?}");
        }
        let mut dup_dns = base.to_kv();
        dup_dns.push("exit_dns", "1.1.1.1");
        dup_dns.push("exit_dns", "9.9.9.9");
        assert_eq!(AgentConfig::from_kv(&dup_dns), Err(Error::BadField("exit_dns")));
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.12.3"), Some((0, 12, 3)));
        assert_eq!(parse_version("1.0.0"), Some((1, 0, 0)));
        assert_eq!(parse_version("v1.0"), None);
        assert_eq!(parse_version("v1.0.0-rc1"), None);
        assert_eq!(parse_version("v1.0.0.1"), None);
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("v1.0.0", "0.99.0"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));
        assert!(!is_newer("garbage", "0.1.0"));
        assert!(is_newer("0.5.0", "0.5.0-rc.1"));
        assert!(!is_newer("0.5.0-rc.1", "0.5.0"));
        assert!(is_newer("0.5.0-rc.10", "0.5.0-rc.2"));
        assert!(is_newer("0.5.0-rc.1", "0.5.0-rc"));
        assert!(is_newer("0.5.0-rc.alpha", "0.5.0-rc.1"));
        assert!(!is_newer("0.5.0+build.2", "0.5.0+build.1"));
        assert!(!valid_version("0.5.0-rc.01"));
    }

    #[test]
    fn main_versions_and_channel_transitions() {
        use UpdateChannel::{Main, Release};
        let build = "0.4.0-main.65.g0012345";
        assert_eq!(parse_main_version(build), Some(((0, 4, 0), 65, "0012345")));
        assert!(valid_version(build));
        for invalid in ["v0.4.0", "0.04.0", "0.4", "0.4.0.1", "+0.4.0"] {
            assert!(parse_main_version(&format!("{invalid}-main.65.g0012345")).is_none());
        }
        for suffix in [
            "0.g0012345",
            "01.g0012345",
            "+1.g0012345",
            "18446744073709551616.g0012345",
            "1.0012345",
            "1.g123456",
            "1.g123456A",
            "1.g123456z",
            "1.g1234567+meta",
            "1.g01234567890123456789012345678901234567890",
        ] {
            assert!(parse_main_version(&format!("0.4.0-main.{suffix}")).is_none());
        }
        for current in ["0.4.0", "0.4.0-rc.5", "0.3.9", "0.3.9-main.100.gabcdefa", "0.4.0-main.64.gabcdefa"] {
            assert!(is_update_available(Main, build, current), "{current}");
        }
        for current in [build, "0.4.0-main.65.gabcdefa", "0.4.0-main.66.gabcdefa", "0.5.0", "0.5.0-rc.1", "bad"] {
            assert!(!is_update_available(Main, build, current), "{current}");
        }
        assert!(is_update_available(Release, "0.4.0", build));
        assert!(!is_update_available(Release, "0.3.9", build));
        assert!(!is_update_available(Release, build, "0.3.9"));
        assert!(!is_update_available(Main, "0.4.0", build));
        assert!(!is_update_available(Main, "invalid", "0.3.9"));
    }

    #[test]
    fn manifest_fields_identify_the_same_build() {
        let manifest = "version=0.4.0-main.65.g0012345\ntag=main-65-g0012345\n";
        assert_eq!(parse_main_manifest(manifest).unwrap().commit, None);
        assert_eq!(
            parse_main_manifest(&format!("{manifest}commit=0012345abc")).unwrap().commit.as_deref(),
            Some("0012345abc")
        );
        for invalid in [
            manifest.replace("tag=", "other="),
            manifest.replace("version=", "other="),
            manifest.replace("tag=main-65", "tag=main-66"),
            manifest.replace("tag=main", "tag=../main"),
            manifest.replace("65.g", "065.g"),
            format!("{manifest}commit=abc1234"),
            format!("{manifest}commit=0012345A"),
            format!("{manifest}tag=main-65-g0012345"),
            format!("{manifest}bad line"),
        ] {
            assert!(parse_main_manifest(&invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn this_build_has_an_asset() {
        assert!(agent_asset().is_none_or(|a| AGENT_ASSETS.contains(&a)));
    }
}
