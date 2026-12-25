//! Applying the server's desired state to the single kernel WireGuard interface.

use crate::error::{Error, Result};
use crate::gateway::GatewayState;
use crate::relay::{Direct, MeshConfig, Proxy, Target};
use crate::routing::{EffectiveRoutes, RoutingPolicy};
use crate::state::Saved;
use crate::{lan, state};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, SystemTime};
use warren_proto::{Ipv4Cidr, PeerConfig, codec};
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

    fn configure(
        &mut self,
        device: &OpenDevice,
        peers: Vec<PeerSet>,
        retained: &BTreeSet<wg::Key>,
        fwmark: u32,
    ) -> Result<()> {
        let wanted: BTreeSet<_> = peers.iter().map(|p| p.public_key).chain(retained.iter().copied()).collect();
        let mut set = DeviceSet { fwmark: cfg!(target_os = "linux").then_some(fwmark), peers, ..Default::default() };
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

/// Manages the single WireGuard interface shared by the hub control peer and E2EE peers,
/// along with any Linux/OpenWrt gateway forwarding state.
#[derive(Default)]
pub struct Interfaces {
    managed: Managed,
    gateway: GatewayState,
}

impl Interfaces {
    pub fn check_ownership(&self, name: &str) -> Result<()> {
        if wg::link_index(name).is_some() && self.managed.device().is_none() {
            return Err(Error::InvalidConfig("an agent interface was replaced"));
        }
        Ok(())
    }

    pub fn intact(&self, saved: &Saved, effective: &EffectiveRoutes, routing: RoutingPolicy, proxy: &Proxy) -> bool {
        let Ok(address) = parse_ip(&saved.tunnel.address) else { return false };
        let IpAddr::V4(source) = address.addr else { return false };
        let Some(overlay) = Ipv4Cidr::parse_overlay_network(&saved.tunnel.address) else { return false };
        let Ok(control) = saved.tunnel.control.parse::<SocketAddr>() else { return false };
        let Some((iface, dev)) = self.managed.ready(&[address], saved.mtu.min(warren_proto::relay::MTU)) else {
            return false;
        };
        if cfg!(target_os = "linux") && dev.fwmark != routing.fwmark {
            return false;
        }
        let Ok(expected) = expected_routes(saved, effective, control.ip(), source) else { return false };
        let Ok(routes) = iface.routes() else { return false };
        let expected_source = cfg!(target_os = "linux").then_some(source);
        routes.len() == expected.len()
            && expected.iter().all(|prefix| routes.get(prefix) == Some(&expected_source))
            && proxy.with_installed(|peers| self.managed.matches(&dev, peers))
            && self.gateway.intact(&saved.interface, overlay, &effective.gateway_cidrs(), routing.manage_firewall)
    }

    pub fn apply_gateway(
        &mut self,
        iface: &str,
        overlay: Ipv4Cidr,
        active_cidrs: &[Ipv4Cidr],
        manage_firewall: bool,
    ) -> Result<()> {
        self.gateway.apply(iface, overlay, active_cidrs, manage_firewall)
    }

    pub fn clear_gateway(&mut self, iface: Option<&str>) {
        self.gateway.clear(iface);
    }

    pub fn remove(&mut self) -> Result<()> {
        let name = self.managed.link.as_ref().map(|link| link.iface.name().to_owned());
        self.gateway.clear(name.as_deref());
        self.managed.remove()
    }

    pub fn hub(&self) -> Option<&Link> {
        self.managed.link.as_ref()
    }

    /// Returns the resolved IPv4 endpoint of the primary hub peer, if known.
    pub fn hub_ipv4(&self, saved: &Saved) -> Option<Ipv4Addr> {
        let endpoint = self
            .managed
            .peers
            .first()
            .and_then(|p| p.endpoint)
            .or_else(|| saved.tunnel.peers.first().and_then(|p| resolve(&p.endpoint)));
        match endpoint?.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        }
    }

    /// Configures the hub control peer, interface address and MTU, then builds any E2EE relay policy.
    pub fn apply(
        &mut self,
        saved: &Saved,
        effective: &EffectiveRoutes,
        key: &wg::Key,
        retained: &BTreeSet<wg::Key>,
        fwmark: u32,
    ) -> Result<Option<MeshConfig>> {
        let address = parse_ip(&saved.tunnel.address)?;
        if !address.addr.is_ipv4() {
            return Err(Error::InvalidConfig("tunnel requires an IPv4 address"));
        }
        let control =
            saved.tunnel.control.parse::<SocketAddr>().map_err(|_| Error::InvalidConfig("invalid control address"))?;
        let (mesh, replaced) = self.managed.open(&saved.interface, key)?;
        let empty = BTreeSet::new();
        let result = configure_direct(
            &mut self.managed,
            &mesh,
            saved,
            effective,
            key,
            control.ip(),
            if replaced { &empty } else { retained },
            fwmark,
        );
        if result.is_err() && replaced {
            if let Err(err) = mesh.link.remove() {
                crate::log!(Warn, "cannot remove partially configured interface", iface = saved.interface, error = err);
            } else {
                self.managed.link = None;
            }
        }
        result
    }
}

fn expected_routes(
    saved: &Saved,
    effective: &EffectiveRoutes,
    control: IpAddr,
    source: Ipv4Addr,
) -> Result<BTreeSet<AllowedIp>> {
    let mut routes = BTreeSet::new();
    for peer in saved.tunnel.relay.iter().flat_map(|r| &r.peers) {
        let gw_ip = peer.overlay_ip().ok_or(Error::InvalidConfig("expected an IPv4 /32 overlay route"))?;
        routes.insert(AllowedIp { addr: IpAddr::V4(gw_ip), cidr: 32 });
    }
    for cidr in effective.active_external_cidrs() {
        routes.insert(AllowedIp { addr: IpAddr::V4(cidr.addr()), cidr: cidr.prefix() });
    }
    if let IpAddr::V4(ip) = control
        && !ip.is_loopback()
        && ip != source
    {
        routes.insert(AllowedIp { addr: IpAddr::V4(ip), cidr: 32 });
    }
    Ok(routes)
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

#[expect(clippy::too_many_arguments, reason = "internal direct tunnel configuration helper")]
fn configure_direct(
    managed: &mut Managed,
    mesh: &OpenDevice,
    saved: &Saved,
    effective: &EffectiveRoutes,
    key: &wg::Key,
    control: IpAddr,
    retained: &BTreeSet<wg::Key>,
    fwmark: u32,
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
        let targets = relay_targets(
            &config.peers,
            effective,
            key,
            mesh.link.public,
            peers.iter().map(|p| p.public_key),
            control,
        )?;
        Some((server, config.secret, targets))
    } else {
        None
    };

    managed.configure(mesh, peers, retained, fwmark)?;
    // set_link_up(mtu) + set_addresses must precede reading listen_port() for wireguard-go on macOS.
    iface.ensure_addresses(&[address], saved.mtu.min(warren_proto::relay::MTU))?;
    let wanted = expected_routes(saved, effective, control, source)?;
    let current = iface.routes()?;
    for &prefix in current.keys().filter(|prefix| !wanted.contains(prefix)) {
        iface.set_route(prefix, source.into(), false)?;
    }
    for &prefix in &wanted {
        iface.set_route(prefix, source.into(), true)?;
    }
    let Some((server, key, targets)) = relay else {
        return Ok(None);
    };
    let wg_port = listen_port(|| Ok(wg::get_device_at(iface.name(), iface.index(), state::public_key)?.listen_port))?;
    Ok(Some(MeshConfig { link: mesh.link.clone(), ip: source, wg_port, server, key, targets }))
}

fn relay_targets(
    peers: &[PeerConfig],
    effective: &EffectiveRoutes,
    key: &wg::Key,
    own_public: wg::Key,
    hub_keys: impl IntoIterator<Item = wg::Key>,
    control_ip: IpAddr,
) -> Result<Vec<Target>> {
    let mut seen_ips = BTreeSet::new();
    let mut seen_keys: BTreeSet<_> = hub_keys.into_iter().collect();
    seen_keys.insert(own_public);
    let mut targets = Vec::with_capacity(peers.len());
    for p in peers {
        let ip = p.overlay_ip().ok_or(Error::InvalidConfig("expected an IPv4 /32 overlay route"))?;
        let _ = p.subnet_routes().map_err(|_| Error::InvalidConfig("invalid peer subnet route"))?;
        if IpAddr::V4(ip) == control_ip || !seen_ips.insert(ip) {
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
        let allowed_ips = effective.allowed_ips_for(ip);
        targets.push(Target { ip, public, keepalive: p.keepalive, direct, allowed_ips });
    }
    Ok(targets)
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
    fn handshake_age_ignores_non_hub_e2ee_peers() {
        let hub_key = [1; 32];
        let e2ee_key = [2; 32];
        let saved = Saved {
            server: "test".into(),
            interface: "warren0".into(),
            mtu: 1420,
            tunnel: warren_proto::AgentConfig {
                peers: vec![PeerConfig {
                    public_key: codec::encode_key(&hub_key),
                    endpoint: String::new(),
                    allowed_ips: vec!["10.77.0.1/32".into()],
                    keepalive: 25,
                }],
                ..Default::default()
            },
        };
        let mut dev = DeviceInfo::default();
        assert_eq!(handshake_age(&saved, &dev), None);
        dev.peers.push(wg::PeerInfo {
            public_key: e2ee_key,
            last_handshake: Some(SystemTime::now()),
            ..wg::PeerInfo::default()
        });
        assert_eq!(handshake_age(&saved, &dev), None);
        dev.peers.push(wg::PeerInfo {
            public_key: hub_key,
            last_handshake: Some(SystemTime::now() - Duration::from_secs(200)),
            ..wg::PeerInfo::default()
        });
        assert!(handshake_age(&saved, &dev).unwrap() >= Duration::from_secs(200));
    }

    fn test_peer(public: wg::Key, ip: &str) -> PeerConfig {
        PeerConfig {
            public_key: codec::encode_key(&public),
            endpoint: String::new(),
            allowed_ips: vec![format!("{ip}/32")],
            keepalive: 25,
        }
    }

    #[test]
    fn relay_targets_rejects_colliding_peer_public_keys() {
        let key = [7; 32];
        let own_public = state::public_key(&key);
        let hub_public = [1; 32];
        let peer_a = [2; 32];
        let peer_b = [3; 32];
        let control_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1));

        let valid = [test_peer(peer_a, "10.77.0.2"), test_peer(peer_b, "10.77.0.3")];
        let empty = EffectiveRoutes::default();
        let targets = relay_targets(&valid, &empty, &key, own_public, [hub_public], control_ip).unwrap();
        assert_eq!(targets.len(), 2);

        let hub_collision = [test_peer(hub_public, "10.77.0.2")];
        assert!(matches!(
            relay_targets(&hub_collision, &empty, &key, own_public, [hub_public], control_ip),
            Err(Error::InvalidConfig("overlapping peer public key"))
        ));

        let self_collision = [test_peer(own_public, "10.77.0.2")];
        assert!(matches!(
            relay_targets(&self_collision, &empty, &key, own_public, [hub_public], control_ip),
            Err(Error::InvalidConfig("overlapping peer public key"))
        ));

        let duplicate_e2ee = [test_peer(peer_a, "10.77.0.2"), test_peer(peer_a, "10.77.0.3")];
        assert!(matches!(
            relay_targets(&duplicate_e2ee, &empty, &key, own_public, [hub_public], control_ip),
            Err(Error::InvalidConfig("overlapping peer public key"))
        ));
    }

    #[test]
    fn multi_gateway_targets_and_expected_routes_respect_policy_and_conflicts() {
        let key = [7; 32];
        let own_public = state::public_key(&key);
        let hub_public = [1; 32];
        let gw1_pub = [2; 32];
        let gw2_pub = [3; 32];
        let control_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1));
        let source = Ipv4Addr::new(10, 77, 0, 5);

        let peers = vec![
            PeerConfig {
                public_key: codec::encode_key(&gw1_pub),
                endpoint: String::new(),
                allowed_ips: vec!["10.77.0.10/32".into(), "192.168.10.0/24".into(), "192.168.1.0/24".into()],
                keepalive: 0,
            },
            PeerConfig {
                public_key: codec::encode_key(&gw2_pub),
                endpoint: String::new(),
                allowed_ips: vec!["10.77.0.11/32".into(), "172.16.0.0/20".into(), "203.0.113.0/24".into()],
                keepalive: 0,
            },
        ];
        let saved = Saved {
            server: "https://vpn.example.com".into(),
            interface: "warren0".into(),
            mtu: 1420,
            tunnel: warren_proto::AgentConfig {
                address: "10.77.0.5/16".into(),
                control: "10.77.0.1:7180".into(),
                relay: Some(warren_proto::RelayConfig {
                    port: 51821,
                    secret: [9; 32],
                    peers: peers.clone(),
                    routes: Vec::new(),
                }),
                ..Default::default()
            },
        };

        let local_subnets = vec!["192.168.1.0/24".parse().unwrap()];
        let server_ip = Some(Ipv4Addr::new(203, 0, 113, 5));

        let eff = crate::routing::effective_routes(
            &saved.tunnel,
            RoutingPolicy { gateway: false, accept_routes: true, manage_firewall: false, fwmark: 0 },
            &local_subnets,
            server_ip,
        )
        .unwrap();
        let targets = relay_targets(&peers, &eff, &key, own_public, [hub_public], control_ip).unwrap();
        assert_eq!(targets[0].allowed_ips, vec!["10.77.0.10/32".parse().unwrap(), "192.168.10.0/24".parse().unwrap()]);
        assert_eq!(targets[1].allowed_ips, vec!["10.77.0.11/32".parse().unwrap(), "172.16.0.0/20".parse().unwrap()]);

        let routes = expected_routes(&saved, &eff, control_ip, source).unwrap();
        assert_eq!(
            routes,
            BTreeSet::from([
                "10.77.0.1/32".parse().unwrap(),
                "10.77.0.10/32".parse().unwrap(),
                "10.77.0.11/32".parse().unwrap(),
                "192.168.10.0/24".parse().unwrap(),
                "172.16.0.0/20".parse().unwrap(),
            ])
        );

        // Local opt-out strips all external subnets from both WG targets and OS routes.
        let opted_out = crate::routing::effective_routes(
            &saved.tunnel,
            RoutingPolicy { gateway: false, accept_routes: false, manage_firewall: false, fwmark: 0 },
            &local_subnets,
            server_ip,
        )
        .unwrap();
        let targets = relay_targets(&peers, &opted_out, &key, own_public, [hub_public], control_ip).unwrap();
        assert_eq!(targets[0].allowed_ips, vec!["10.77.0.10/32".parse().unwrap()]);
        assert_eq!(targets[1].allowed_ips, vec!["10.77.0.11/32".parse().unwrap()]);
        let routes = expected_routes(&saved, &opted_out, control_ip, source).unwrap();
        assert_eq!(
            routes,
            BTreeSet::from([
                "10.77.0.1/32".parse().unwrap(),
                "10.77.0.10/32".parse().unwrap(),
                "10.77.0.11/32".parse().unwrap(),
            ])
        );
    }
}
