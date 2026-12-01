//! Applying the server's desired state to the kernel WireGuard interface.

use crate::error::{Error, Result};
use crate::relay::{Direct, MeshConfig, Proxy, Target};
use crate::state::Saved;
use crate::{lan, mesh_probe, state};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, SystemTime};
use warren_proto::{PeerConfig, codec};
use warren_wgctl::{self as wg, AllowedIp, DeviceInfo, DeviceSet, PeerSet};

/// Resolves `host:port`, preferring IPv4 (most CGNAT links lack IPv6).
pub fn resolve(endpoint: &str) -> Option<SocketAddr> {
    if endpoint.is_empty() {
        return None;
    }
    let addrs: Vec<SocketAddr> = endpoint.to_socket_addrs().ok()?.collect();
    addrs.iter().find(|a| a.is_ipv4()).or_else(|| addrs.first()).copied()
}

fn peer_key(p: &PeerConfig) -> Result<[u8; 32]> {
    codec::decode_key(&p.public_key).ok_or(Error::InvalidConfig("invalid peer key"))
}

fn parse_ip(s: &str) -> Result<AllowedIp> {
    s.parse().map_err(|_| Error::InvalidConfig("invalid address"))
}

fn allowed_ips(p: &PeerConfig) -> Result<Vec<AllowedIp>> {
    p.allowed_ips.iter().map(|s| parse_ip(s)).collect()
}

fn peer_set(p: &PeerConfig, allowed: Vec<AllowedIp>) -> Result<PeerSet> {
    Ok(PeerSet {
        public_key: peer_key(p)?,
        endpoint: resolve(&p.endpoint),
        keepalive: Some(p.keepalive),
        allowed_ips: Some(allowed),
        remove: false,
    })
}

/// The kernel index pins mutations to the link whose WireGuard key we verified.
#[derive(Clone)]
pub struct Link {
    iface: wg::Interface,
    public: wg::Key,
}

impl Link {
    pub fn attached(&self) -> bool {
        wg::link_index(self.iface.name()) == Some(self.iface.index())
    }

    pub fn device(&self) -> Result<Option<DeviceInfo>> {
        match wg::get_device_at(self.iface.name(), self.iface.index(), state::public_key) {
            Ok(info) => Ok((info.public_key == Some(self.public)).then_some(info)),
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENODEV | libc::EOPNOTSUPP)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn set(&self, set: &DeviceSet) -> Result<()> {
        Ok(wg::set_device_at(self.iface.name(), self.iface.index(), set)?)
    }

    fn remove(&self) -> Result<()> {
        if self.device()?.is_some() {
            wg::delete_link_at(self.iface.name(), self.iface.index())?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Managed {
    link: Option<Link>,
    peers: Vec<PeerSet>,
}

struct OpenDevice {
    link: Link,
    current: DeviceInfo,
}

impl Managed {
    fn open(&mut self, name: &str, key: &wg::Key) -> Result<(OpenDevice, bool)> {
        let present = wg::Interface::lookup(name);
        let replaced = self.link.as_ref().is_none_or(|old| present.as_ref().ok() != Some(&old.iface));
        if replaced && let Some(old) = &self.link {
            old.remove()?;
        }
        let iface = match present {
            Ok(iface) => iface,
            Err(error) if error.raw_os_error() == Some(libc::ENODEV) => {
                wg::create_wireguard_link(name)?;
                wg::Interface::lookup(name)?
            }
            Err(error) => return Err(error.into()),
        };
        let link = Link { iface, public: state::public_key(key) };
        let mut current = wg::get_device_at(name, link.iface.index(), state::public_key)?;
        if let Some(public) = current.public_key {
            if public != link.public {
                return Err(Error::InvalidConfig("interface belongs to another WireGuard key"));
            }
        } else {
            if !current.peers.is_empty() {
                if replaced {
                    return Err(Error::InvalidConfig("unidentified WireGuard interface already has peers"));
                }
                // A stripped private key can leave peer permissions behind.
                // Withdraw them before restoring the ability to authenticate.
                link.set(&DeviceSet { replace_peers: true, ..Default::default() })?;
                current.peers.clear();
            }
            link.set(&DeviceSet { private_key: Some(*key), ..Default::default() })?;
        }
        self.link = Some(link.clone());
        Ok((OpenDevice { link, current }, replaced))
    }

    fn remove(&self) -> Result<()> {
        self.link.as_ref().map_or(Ok(()), Link::remove)
    }

    fn configure(&mut self, device: &OpenDevice, peers: Vec<PeerSet>, retained: &BTreeSet<wg::Key>) -> Result<()> {
        let wanted: BTreeSet<_> = peers.iter().map(|p| p.public_key).chain(retained.iter().copied()).collect();
        let mut set = DeviceSet { peers, ..Default::default() };
        let kept = set.peers.len();
        set.peers.extend(device.current.peers.iter().filter(|p| !wanted.contains(&p.public_key)).map(|p| PeerSet {
            public_key: p.public_key,
            remove: true,
            ..Default::default()
        }));
        device.link.set(&set)?;
        set.peers.truncate(kept);
        self.peers = set.peers;
        Ok(())
    }

    fn device(&self) -> Option<DeviceInfo> {
        let link = self.link.as_ref()?;
        if !link.attached() {
            return None;
        }
        link.device().ok().flatten()
    }

    fn ready(&self, addresses: &[AllowedIp], mtu: u32) -> Option<(&wg::Interface, DeviceInfo)> {
        let device = self.device()?;
        let iface = &self.link.as_ref()?.iface;
        let network = iface.network_state().ok()?;
        (network.up
            && network.mtu == mtu
            && network.addresses.len() == addresses.len()
            && addresses.iter().all(|a| network.addresses.contains(a)))
        .then_some((iface, device))
    }

    fn matches(&self, device: &DeviceInfo, leased: &[PeerSet]) -> bool {
        if device.peers.len() != self.peers.len() + leased.len() {
            return false;
        }
        let actual: BTreeMap<_, _> = device.peers.iter().map(|p| (p.public_key, &p.allowed_ips)).collect();
        self.peers.iter().chain(leased).all(|p| {
            let Some(ips) = actual.get(&p.public_key) else { return false };
            let wanted = p.allowed_ips.as_deref().unwrap_or_default();
            ips.len() == wanted.len()
                && (ips.as_slice() == wanted || ips.iter().collect::<HashSet<_>>() == wanted.iter().collect())
        })
    }
}

/// Records both identities even when a later step of an apply fails.
#[derive(Default)]
pub struct Interfaces {
    hub: Managed,
    mesh: Managed,
}

impl Interfaces {
    pub fn check_ownership(&self, hub: &str) -> Result<()> {
        for (managed, name) in [(&self.hub, hub), (&self.mesh, lan::interface(hub).as_str())] {
            if wg::link_index(name).is_some() && managed.device().is_none() {
                return Err(Error::InvalidConfig("an agent interface was replaced"));
            }
        }
        Ok(())
    }

    pub fn intact(&self, saved: &Saved, proxy: &Proxy) -> bool {
        let Ok(address) = parse_ip(&saved.tunnel.address) else { return false };
        let IpAddr::V4(source) = address.addr else { return false };
        let Some((_, hub)) = self.hub.ready(&[address], saved.mtu) else { return false };
        let Some(link) = &self.mesh.link else { return false };
        let addresses = mesh_addresses(source);
        let Ok(addresses) = probe_addresses(&link.iface, &addresses) else { return false };
        let Some((iface, mesh)) = self.mesh.ready(addresses, mesh_mtu(saved)) else { return false };
        let pinned = saved.tunnel.relay.as_ref().map_or(&[][..], |r| r.peers.as_slice());
        self.hub.matches(&hub, &[])
            && proxy.with_installed(|peers| self.mesh.matches(&mesh, peers))
            && (pinned.is_empty()
                || iface.host_routes().is_ok_and(|routes| {
                    pinned.iter().all(|peer| peer.host_ip().is_some_and(|ip| routes.contains(&ip)))
                }))
    }

    pub fn remove(&self) -> Result<()> {
        let hub = self.hub.remove();
        let mut links = lan::lock();
        links.reset();
        hub.and(self.mesh.remove())
    }

    pub fn hub(&self) -> Option<&Link> {
        self.hub.link.as_ref()
    }

    /// Configures the hub and route pins before returning the new mesh policy for commit.
    pub fn apply(&mut self, saved: &Saved, key: &wg::Key, retained: &BTreeSet<wg::Key>) -> Result<Option<MeshConfig>> {
        let iface = &saved.interface;
        let (hub, _) = self.hub.open(iface, key)?;
        let mut peers = Vec::new();
        for p in &saved.tunnel.peers {
            let allowed = if let Some(relay) = &saved.tunnel.relay {
                let control = saved
                    .tunnel
                    .control
                    .parse::<SocketAddr>()
                    .map_err(|_| Error::InvalidConfig("invalid control address"))?;
                let mut ips = vec![AllowedIp { addr: control.ip(), cidr: 32 }];
                ips.extend(relay.hub_ips.iter().map(|&ip| AllowedIp { addr: ip.into(), cidr: 32 }));
                ips
            } else {
                allowed_ips(p)?
            };
            peers.push(peer_set(p, allowed)?);
        }
        let endpoint = peers.first().and_then(|p| {
            p.endpoint.or_else(|| hub.current.peers.iter().find(|old| old.public_key == p.public_key)?.endpoint)
        });
        self.hub.configure(&hub, peers, &BTreeSet::new())?;
        hub.link.iface.ensure_addresses(&[parse_ip(&saved.tunnel.address)?], saved.mtu)?;
        match self.apply_direct(&hub.link, saved, key, endpoint, retained) {
            Err(error) if saved.tunnel.relay.is_none() => {
                crate::log!(Warn, "direct paths unavailable; using the server", error = error);
                self.mesh.remove()?;
                lan::lock().reset();
                Ok(None)
            }
            result => result,
        }
    }

    fn apply_direct(
        &mut self,
        hub: &Link,
        saved: &Saved,
        key: &wg::Key,
        endpoint: Option<SocketAddr>,
        retained: &BTreeSet<wg::Key>,
    ) -> Result<Option<MeshConfig>> {
        hub.iface.allow_asymmetric()?;
        let iface = lan::interface(&saved.interface);
        let mut links = lan::lock();
        let (mesh, replaced) = self.mesh.open(&iface, key)?;
        if replaced {
            links.reset();
        }
        let empty = BTreeSet::new();
        let result = configure_direct(
            &mut self.mesh,
            &mesh,
            &mut links,
            saved,
            key,
            endpoint,
            if replaced { &empty } else { retained },
        );
        if result.is_err() && replaced {
            links.reset();
            mesh.link.remove()?;
        }
        result
    }
}

fn mesh_addresses(source: Ipv4Addr) -> [AllowedIp; 2] {
    [AllowedIp { addr: source.into(), cidr: 32 }, AllowedIp { addr: mesh_probe::address(source).into(), cidr: 96 }]
}

#[cfg(target_os = "linux")]
fn probe_addresses<'a>(iface: &wg::Interface, addresses: &'a [AllowedIp; 2]) -> Result<&'a [AllowedIp]> {
    Ok(if iface.ipv6_enabled()? { addresses } else { &addresses[..1] })
}

#[cfg(not(target_os = "linux"))]
#[expect(clippy::unnecessary_wraps, reason = "Linux reads the per-interface IPv6 setting")]
fn probe_addresses<'a>(_: &wg::Interface, addresses: &'a [AllowedIp; 2]) -> Result<&'a [AllowedIp]> {
    Ok(addresses)
}

fn mesh_mtu(saved: &Saved) -> u32 {
    if saved.tunnel.relay.is_some() { saved.mtu.min(warren_proto::relay::MTU) } else { saved.mtu }
}

fn listen_port(mut read_port: impl FnMut() -> Result<u16>) -> Result<u16> {
    // On macOS wireguard-go binds asynchronously after ifconfig raises the utun.
    for _ in 0..20 {
        let port = read_port()?;
        if port != 0 {
            return Ok(port);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(Error::InvalidConfig("mesh WireGuard listen port did not become ready"))
}

fn configure_direct(
    managed: &mut Managed,
    mesh: &OpenDevice,
    links: &mut lan::Links,
    saved: &Saved,
    key: &wg::Key,
    hub_endpoint: Option<SocketAddr>,
    retained: &BTreeSet<wg::Key>,
) -> Result<Option<MeshConfig>> {
    let iface = &mesh.link.iface;
    let IpAddr::V4(source) = parse_ip(&saved.tunnel.address)?.addr else {
        return Err(Error::InvalidConfig("mesh requires an IPv4 tunnel address"));
    };
    iface.set_link_up(mesh_mtu(saved))?;
    let addresses = mesh_addresses(source);
    let addresses = probe_addresses(iface, &addresses)?;
    iface.set_addresses(addresses)?;
    let mut lan_keys = Vec::new();
    let mut peers = Vec::new();
    for peer in &saved.tunnel.lan_peers {
        let mut allowed = allowed_ips(peer)?;
        let [AllowedIp { addr: IpAddr::V4(ip), cidr: 32 }] = *allowed.as_slice() else {
            return Err(Error::InvalidConfig("mesh peer must have exactly one IPv4 host address"));
        };
        if addresses.len() == 2 {
            allowed.push(AllowedIp { addr: mesh_probe::address(ip).into(), cidr: 128 });
            peers.push((peer_key(peer)?, ip));
        }
        lan_keys.push(peer_set(peer, allowed)?);
    }
    iface.allow_asymmetric()?;
    links.track(iface, source, peers)?;
    managed.configure(mesh, lan_keys, retained)?;
    let mut pinned = BTreeSet::new();
    let config = if let Some(config) = &saved.tunnel.relay {
        let wg_port =
            listen_port(|| Ok(wg::get_device_at(iface.name(), iface.index(), state::public_key)?.listen_port))?;
        let mut server = hub_endpoint.ok_or(Error::InvalidConfig("cannot resolve relay host"))?;
        server.set_port(config.port);
        let mut targets = Vec::new();
        for p in &config.peers {
            let ip = p.host_ip().ok_or(Error::InvalidConfig("expected an IPv4 host route"))?;
            if config.hub_ips.contains(&ip) || !pinned.insert(ip) {
                return Err(Error::InvalidConfig("overlapping peer route"));
            }
            let public = peer_key(p)?;
            let direct = if p.endpoint.is_empty() {
                None
            } else {
                let endpoint = p.endpoint.parse().map_err(|_| Error::InvalidConfig("invalid direct endpoint"))?;
                let shared = x25519_dalek::x25519(*key, public);
                (shared != [0; 32]).then_some(Direct { endpoint, shared })
            };
            targets.push(Target { ip, public, keepalive: p.keepalive, direct });
        }
        Some(MeshConfig { link: mesh.link.clone(), ip: source, wg_port, server, key: config.secret, targets })
    } else {
        None
    };
    links.pin(iface, source, &pinned)?;
    Ok(config)
}

/// Identifies an interface left by an earlier process using the saved key.
pub fn remove_owned(name: &str, public: wg::Key) -> Result<bool> {
    if let Ok(iface) = wg::Interface::lookup(name) {
        let link = Link { iface, public };
        // A non-WireGuard link cannot belong to this registration.
        if link.device()?.is_some() {
            wg::delete_link_at(name, link.iface.index())?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Verify every affected link before removing any of them with the saved registration key.
pub fn remove_registration(hubs: &[&str], public: impl FnOnce() -> Result<wg::Key>) -> Result<()> {
    let names: BTreeSet<_> = hubs.iter().flat_map(|&hub| [hub.to_owned(), lan::interface(hub)]).collect();
    let mut interfaces = names.iter().filter_map(|name| wg::Interface::lookup(name).ok()).peekable();
    if interfaces.peek().is_none() {
        return Ok(());
    }
    let public = public()?;
    let links: Vec<_> = interfaces.map(|iface| Link { iface, public }).collect();
    for link in &links {
        if link.device()?.is_none() {
            let name = link.iface.name();
            return Err(Error::io(format!("verifying ownership of {name}"))(std::io::Error::other(
                "interface does not match the registration key",
            )));
        }
    }
    for link in links {
        link.remove()?;
        let name = link.iface.name();
        if wg::link_index(name).is_some() {
            return Err(Error::InvalidConfig("an agent interface was replaced during cleanup"));
        }
        println!("Removed interface {name}.");
    }
    Ok(())
}

/// Age of the most recent handshake with any peer.
pub fn handshake_age(dev: &DeviceInfo) -> Option<Duration> {
    let latest = dev.peers.iter().filter_map(|p| p.last_handshake).max()?;
    SystemTime::now().duration_since(latest).ok()
}

/// Re-resolves peer endpoints and updates any whose address changed, for
/// servers behind dynamic DNS. Returns how many peers were updated.
pub fn refresh_endpoints(saved: &Saved, hub: &Link, dev: &DeviceInfo, proxy: &Proxy) -> Result<usize> {
    let mut set = DeviceSet::default();
    for p in &saved.tunnel.peers {
        let key = peer_key(p)?;
        let Some(fresh) = resolve(&p.endpoint) else { continue };
        if let Some(relay) = &saved.tunnel.relay {
            let mut addr = fresh;
            addr.set_port(relay.port);
            proxy.retarget(addr);
        }
        let current = dev.peers.iter().find(|c| c.public_key == key).and_then(|c| c.endpoint);
        if current != Some(fresh) {
            crate::log!(Info, "peer endpoint changed", endpoint = p.endpoint, addr = fresh);
            set.peers.push(PeerSet { public_key: key, endpoint: Some(fresh), ..PeerSet::default() });
        }
    }
    if !set.peers.is_empty() {
        hub.set(&set)?;
    }
    Ok(set.peers.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_waits_for_the_userspace_listen_port() {
        let mut ports = [0, 0, 51234].into_iter();
        assert_eq!(listen_port(|| Ok(ports.next().unwrap())).unwrap(), 51234);
        let mut attempts = 0;
        assert!(
            listen_port(|| {
                attempts += 1;
                Ok(0)
            })
            .is_err()
        );
        assert_eq!(attempts, 20);
    }

    #[test]
    fn resolve_prefers_literal_addresses() {
        assert_eq!(resolve("127.0.0.1:51820"), Some("127.0.0.1:51820".parse().unwrap()));
        assert_eq!(resolve(""), None);
        assert_eq!(resolve("no-port"), None);
    }

    #[test]
    fn handshake_age_uses_latest_peer() {
        let mut dev = DeviceInfo::default();
        assert_eq!(handshake_age(&dev), None);
        dev.peers.push(wg::PeerInfo {
            last_handshake: Some(SystemTime::now() - Duration::from_secs(30)),
            ..wg::PeerInfo::default()
        });
        assert!(handshake_age(&dev).unwrap() >= Duration::from_secs(30));
    }
}
