//! Applying the server's desired state to the single kernel WireGuard interface.

use crate::error::{Error, Result};
use crate::relay::{Direct, MeshConfig, Proxy, Target};
use crate::state::Saved;
use crate::{lan, state};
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

/// Manages the single WireGuard interface shared by the hub control peer and E2EE peers.
#[derive(Default)]
pub struct Interfaces(Managed);

impl Interfaces {
    pub fn check_ownership(&self, name: &str) -> Result<()> {
        if wg::link_index(name).is_some() && self.0.device().is_none() {
            return Err(Error::InvalidConfig("an agent interface was replaced"));
        }
        Ok(())
    }

    pub fn intact(&self, saved: &Saved, proxy: &Proxy) -> bool {
        let Ok(address) = parse_ip(&saved.tunnel.address) else { return false };
        let IpAddr::V4(source) = address.addr else { return false };
        let Ok(control) = saved.tunnel.control.parse::<SocketAddr>() else { return false };
        let Some((iface, dev)) = self.0.ready(&[address], saved.mtu.min(warren_proto::relay::MTU)) else {
            return false;
        };
        let Some(expected) = expected_routes(saved, control.ip(), source) else { return false };
        let Ok(routes) = iface.host_routes() else { return false };
        let expected_source = cfg!(target_os = "linux").then_some(source);
        routes.len() == expected.len()
            && expected.iter().all(|ip| routes.get(ip) == Some(&expected_source))
            && proxy.with_installed(|peers| self.0.matches(&dev, peers))
    }

    pub fn remove(&self) -> Result<()> {
        self.0.remove()
    }

    pub fn hub(&self) -> Option<&Link> {
        self.0.link.as_ref()
    }

    /// Configures the hub control peer, interface address and MTU, then builds any E2EE relay policy.
    pub fn apply(&mut self, saved: &Saved, key: &wg::Key, retained: &BTreeSet<wg::Key>) -> Result<Option<MeshConfig>> {
        let address = parse_ip(&saved.tunnel.address)?;
        if !address.addr.is_ipv4() {
            return Err(Error::InvalidConfig("tunnel requires an IPv4 address"));
        }
        let control =
            saved.tunnel.control.parse::<SocketAddr>().map_err(|_| Error::InvalidConfig("invalid control address"))?;
        let (mesh, replaced) = self.0.open(&saved.interface, key)?;
        let empty = BTreeSet::new();
        let result =
            configure_direct(&mut self.0, &mesh, saved, key, control.ip(), if replaced { &empty } else { retained });
        if result.is_err() && replaced {
            if let Err(err) = mesh.link.remove() {
                crate::log!(Warn, "cannot remove partially configured interface", iface = saved.interface, error = err);
            } else {
                self.0.link = None;
            }
        }
        result
    }
}

fn expected_routes(saved: &Saved, control: IpAddr, source: Ipv4Addr) -> Option<BTreeSet<Ipv4Addr>> {
    let mut routes: BTreeSet<_> =
        saved.tunnel.relay.iter().flat_map(|r| &r.peers).map(PeerConfig::host_ip).collect::<Option<_>>()?;
    if let IpAddr::V4(ip) = control
        && !ip.is_loopback()
        && ip != source
    {
        routes.insert(ip);
    }
    Some(routes)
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
    Err(Error::InvalidConfig("WireGuard listen port did not become ready"))
}

fn configure_direct(
    managed: &mut Managed,
    mesh: &OpenDevice,
    saved: &Saved,
    key: &wg::Key,
    control: IpAddr,
    retained: &BTreeSet<wg::Key>,
) -> Result<Option<MeshConfig>> {
    let iface = &mesh.link.iface;
    let address = parse_ip(&saved.tunnel.address)?;
    let IpAddr::V4(source) = address.addr else {
        return Err(Error::InvalidConfig("tunnel requires an IPv4 address"));
    };
    let control_allowed = [AllowedIp { addr: control, cidr: if control.is_ipv4() { 32 } else { 128 } }];
    let mut peers = Vec::with_capacity(saved.tunnel.peers.len());
    for p in &saved.tunnel.peers {
        let mut peer = peer_set(p, control_allowed.to_vec())?;
        peer.endpoint = peer
            .endpoint
            .or_else(|| mesh.current.peers.iter().find(|o| o.public_key == peer.public_key)?.endpoint)
            .or_else(|| managed.peers.iter().find(|o| o.public_key == peer.public_key)?.endpoint);
        peers.push(peer);
    }
    let hub_endpoint = peers.first().and_then(|p| p.endpoint);
    let relay = if let Some(config) = &saved.tunnel.relay {
        let mut server = hub_endpoint.ok_or(Error::InvalidConfig("cannot resolve relay host"))?;
        server.set_port(config.port);
        let mut pinned = BTreeSet::new();
        let mut seen_keys: BTreeSet<_> = peers.iter().map(|p| p.public_key).chain([mesh.link.public]).collect();
        let mut targets = Vec::new();
        for p in &config.peers {
            let ip = p.host_ip().ok_or(Error::InvalidConfig("expected an IPv4 host route"))?;
            if IpAddr::V4(ip) == control || !pinned.insert(ip) {
                return Err(Error::InvalidConfig("overlapping peer route"));
            }
            let public = peer_key(p)?;
            if !seen_keys.insert(public) {
                return Err(Error::InvalidConfig("overlapping peer public key"));
            }
            let direct = if p.endpoint.is_empty() {
                None
            } else {
                let endpoint = p.endpoint.parse().map_err(|_| Error::InvalidConfig("invalid direct endpoint"))?;
                let shared = x25519_dalek::x25519(*key, public);
                (shared != [0; 32]).then_some(Direct { endpoint, shared })
            };
            targets.push(Target { ip, public, keepalive: p.keepalive, direct });
        }
        Some((server, config.secret, targets))
    } else {
        None
    };

    managed.configure(mesh, peers, retained)?;
    // set_link_up(mtu) + set_addresses must precede reading listen_port() for wireguard-go on macOS.
    iface.ensure_addresses(&[address], saved.mtu.min(warren_proto::relay::MTU))?;
    let wanted = expected_routes(saved, control, source).ok_or(Error::InvalidConfig("expected an IPv4 host route"))?;
    let current = iface.host_routes()?;
    for &ip in current.keys().filter(|ip| !wanted.contains(ip)) {
        iface.host_route(ip.into(), source.into(), false)?;
    }
    for &ip in &wanted {
        iface.host_route(ip.into(), source.into(), true)?;
    }
    let Some((server, key, targets)) = relay else {
        return Ok(None);
    };
    let wg_port = listen_port(|| Ok(wg::get_device_at(iface.name(), iface.index(), state::public_key)?.listen_port))?;
    Ok(Some(MeshConfig { link: mesh.link.clone(), ip: source, wg_port, server, key, targets }))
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

/// Returns the subset of device peers matching the configured hub peers.
pub fn hub_peers<'a>(saved: &Saved, dev: &'a DeviceInfo) -> Vec<&'a wg::PeerInfo> {
    let keys: Vec<_> = saved.tunnel.peers.iter().filter_map(|p| peer_key(p).ok()).collect();
    dev.peers.iter().filter(|p| keys.contains(&p.public_key)).collect()
}

/// Age of the most recent handshake with any configured hub peer.
pub fn handshake_age(saved: &Saved, dev: &DeviceInfo) -> Option<Duration> {
    let latest = hub_peers(saved, dev).into_iter().filter_map(|p| p.last_handshake).max()?;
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
        let saved = Saved {
            server: "test".into(),
            interface: "warren0".into(),
            mtu: 1420,
            tunnel: warren_proto::AgentConfig::default(),
        };
        let mut dev = DeviceInfo::default();
        assert_eq!(handshake_age(&saved, &dev), None);
        dev.peers.push(wg::PeerInfo {
            last_handshake: Some(SystemTime::now() - Duration::from_secs(30)),
            ..wg::PeerInfo::default()
        });
        assert_eq!(handshake_age(&saved, &dev), None);
    }
}
