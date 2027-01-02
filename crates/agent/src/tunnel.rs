//! Applying the server's desired state to the single kernel WireGuard interface.

use crate::error::{Error, Result};
use crate::gateway::GatewayState;
use crate::relay::{MeshConfig, Proxy, Target};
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

/// Desired client full-tunnel exit-node routing mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExitRouteMode {
    /// Direct internet (no exit node selected, or tunnel restricted/down).
    #[default]
    Off,
    /// Route internet traffic through the WireGuard interface.
    Active,
    /// Exit node selected but unavailable/revoked — block unmarked default traffic.
    FailClosed,
}

/// Manages the single WireGuard interface shared by the hub control peer and E2EE peers,
/// along with any Linux/OpenWrt gateway forwarding state and client exit-node routing.
#[derive(Default)]
pub struct Interfaces {
    managed: Managed,
    gateway: GatewayState,
    exit_mode: ExitRouteMode,
}

impl Interfaces {
    pub fn check_ownership(&self, name: &str) -> Result<()> {
        if wg::link_index(name).is_some() && self.managed.device().is_none() {
            return Err(Error::InvalidConfig("an agent interface was replaced"));
        }
        Ok(())
    }

    pub fn intact(
        &self,
        saved: &Saved,
        effective: &EffectiveRoutes,
        routing: &RoutingPolicy,
        exit_mode: ExitRouteMode,
        hub_ip: Option<IpAddr>,
        proxy: &Proxy,
    ) -> bool {
        let Ok(address) = parse_ip(&saved.tunnel.address) else { return false };
        let IpAddr::V4(source) = address.addr else { return false };
        let Some(overlay) = Ipv4Cidr::parse_overlay_network(&saved.tunnel.address) else { return false };
        let Ok(control) = saved.tunnel.control.parse::<SocketAddr>() else { return false };
        let Some((iface, dev)) = self.managed.ready(&[address], saved.mtu.min(warren_proto::relay::MTU)) else {
            return false;
        };
        let expected_fwmark = routing.effective_fwmark();
        if cfg!(target_os = "linux") && dev.fwmark != expected_fwmark {
            return false;
        }
        let Ok(expected) = expected_routes(saved, effective, control.ip(), source) else { return false };
        let Ok(routes) = iface.routes() else { return false };
        let expected_source = cfg!(target_os = "linux").then_some(source);
        let exit_ok = self.exit_routing_intact(&saved.interface, source, exit_mode, expected_fwmark, hub_ip);
        routes.len() == expected.len()
            && expected.iter().all(|prefix| routes.get(prefix) == Some(&expected_source))
            && proxy.with_installed(|peers| self.managed.matches(&dev, peers))
            && self.gateway.intact(
                &saved.interface,
                overlay,
                &effective.gateway_cidrs(),
                effective.exit_self,
                routing.manage_firewall,
            )
            && exit_ok
    }

    fn exit_routing_intact(
        &self,
        iface: &str,
        source: Ipv4Addr,
        mode: ExitRouteMode,
        fwmark: u32,
        hub_ip: Option<IpAddr>,
    ) -> bool {
        if self.exit_mode != mode {
            return false;
        }
        match mode {
            ExitRouteMode::Off => true,
            ExitRouteMode::Active => {
                #[cfg(target_os = "linux")]
                {
                    let _ = hub_ip;
                    wg::exit_routing_intact(wg::ExitRouteTarget::Interface { iface, source }, fwmark)
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = (source, fwmark);
                    wg::exit_routing_intact_macos(iface, hub_ip)
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    let _ = (iface, source, fwmark, hub_ip);
                    true
                }
            }
            ExitRouteMode::FailClosed => {
                #[cfg(target_os = "linux")]
                {
                    let _ = (iface, source, hub_ip);
                    wg::exit_routing_intact(wg::ExitRouteTarget::FailClosed, fwmark)
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = (source, fwmark);
                    wg::exit_routing_intact_macos(iface, hub_ip)
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    let _ = (iface, source, fwmark, hub_ip);
                    true
                }
            }
        }
    }

    pub fn apply_gateway(
        &mut self,
        iface: &str,
        overlay: Ipv4Cidr,
        active_cidrs: &[Ipv4Cidr],
        exit_node: bool,
        manage_firewall: bool,
    ) -> Result<()> {
        self.gateway.reconcile(iface, overlay, active_cidrs, exit_node, manage_firewall)
    }

    pub fn clear_gateway(&mut self, iface: Option<&str>) {
        self.gateway.clear(iface);
    }

    pub fn apply_exit_routing(
        &mut self,
        saved: &Saved,
        mode: ExitRouteMode,
        fwmark: u32,
        hub_ip: Option<IpAddr>,
    ) -> Result<()> {
        let active = match mode {
            ExitRouteMode::Off => {
                self.clear_exit_routing();
                return Ok(());
            }
            ExitRouteMode::Active => true,
            ExitRouteMode::FailClosed => false,
        };
        let address = parse_ip(&saved.tunnel.address)?;
        let IpAddr::V4(source) = address.addr else {
            return Err(Error::InvalidConfig("tunnel requires an IPv4 address"));
        };
        #[cfg(target_os = "linux")]
        {
            let _ = hub_ip;
            let target = if active {
                wg::ExitRouteTarget::Interface { iface: &saved.interface, source }
            } else {
                wg::ExitRouteTarget::FailClosed
            };
            wg::apply_exit_routing(target, fwmark)?;
        }
        #[cfg(target_os = "macos")]
        {
            let _ = (active, fwmark);
            wg::apply_exit_routing_macos(&saved.interface, source, hub_ip)?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (active, source, fwmark, hub_ip);
        }
        self.exit_mode = mode;
        Ok(())
    }

    pub fn clear_exit_routing(&mut self) {
        if let Err(e) = wg::clear_exit_routing() {
            crate::log!(Warn, "cannot clear exit-node routing", error = e);
        }
        self.exit_mode = ExitRouteMode::Off;
    }

    pub fn remove(&mut self) -> Result<()> {
        let name = self.managed.link.as_ref().map(|link| link.iface.name().to_owned());
        self.clear_exit_routing();
        self.gateway.clear(name.as_deref());
        self.managed.remove()
    }

    pub fn hub(&self) -> Option<&Link> {
        self.managed.link.as_ref()
    }

    /// Returns the resolved endpoint IP (IPv4 or IPv6) of the primary hub peer, if known.
    pub fn hub_ip(&self, saved: &Saved) -> Option<IpAddr> {
        self.managed
            .peers
            .first()
            .and_then(|p| p.endpoint)
            .or_else(|| saved.tunnel.peers.first().and_then(|p| resolve(&p.endpoint)))
            .map(|addr| addr.ip())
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
        let shared = x25519_dalek::x25519(*key, public);
        let direct = if p.endpoint.is_empty() {
            None
        } else {
            let endpoint: SocketAddr =
                p.endpoint.parse().map_err(|_| Error::InvalidConfig("invalid direct endpoint"))?;
            let endpoint = SocketAddr::new(endpoint.ip().to_canonical(), endpoint.port());
            (shared != [0; 32]).then_some(endpoint)
        };
        let allowed_ips = effective.allowed_ips_for(ip);
        targets.push(Target { ip, public, shared, keepalive: p.keepalive, direct, allowed_ips });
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

    fn test_peer(public: wg::Key, ips: &[&str]) -> PeerConfig {
        PeerConfig {
            public_key: codec::encode_key(&public),
            endpoint: String::new(),
            allowed_ips: ips.iter().map(|s| (*s).into()).collect(),
            keepalive: 25,
        }
    }

    #[test]
    fn listen_port_resolve_and_handshake_age() {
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

        assert_eq!(resolve("127.0.0.1:51820"), Some("127.0.0.1:51820".parse().unwrap()));
        assert_eq!((resolve(""), resolve("no-port")), (None, None));

        let (hub_key, e2ee_key) = ([1; 32], [2; 32]);
        let saved = Saved {
            server: "test".into(),
            interface: "warren0".into(),
            mtu: 1420,
            tunnel: warren_proto::AgentConfig {
                peers: vec![test_peer(hub_key, &["10.77.0.1/32"])],
                ..Default::default()
            },
        };
        let mut dev = DeviceInfo::default();
        assert_eq!(handshake_age(&saved, &dev), None);
        dev.peers.push(wg::PeerInfo {
            public_key: e2ee_key,
            last_handshake: Some(SystemTime::now()),
            ..Default::default()
        });
        assert_eq!(handshake_age(&saved, &dev), None);
        dev.peers.push(wg::PeerInfo {
            public_key: hub_key,
            last_handshake: Some(SystemTime::now() - Duration::from_secs(200)),
            ..Default::default()
        });
        assert!(handshake_age(&saved, &dev).unwrap() >= Duration::from_secs(200));
    }

    #[test]
    fn relay_targets_collisions_and_multi_gateway_routes() {
        let (key, hub_pub, gw1_pub, gw2_pub) = ([7; 32], [1; 32], [2; 32], [3; 32]);
        let own_pub = state::public_key(&key);
        let control_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1));
        let empty = EffectiveRoutes::default();
        assert_eq!(
            relay_targets(
                &[test_peer(gw1_pub, &["10.77.0.2/32"]), test_peer(gw2_pub, &["10.77.0.3/32"])],
                &empty,
                &key,
                own_pub,
                [hub_pub],
                control_ip
            )
            .unwrap()
            .len(),
            2
        );
        for bad in [
            vec![test_peer(hub_pub, &["10.77.0.2/32"])],
            vec![test_peer(own_pub, &["10.77.0.2/32"])],
            vec![test_peer(gw1_pub, &["10.77.0.2/32"]), test_peer(gw1_pub, &["10.77.0.3/32"])],
        ] {
            assert!(matches!(
                relay_targets(&bad, &empty, &key, own_pub, [hub_pub], control_ip),
                Err(Error::InvalidConfig("overlapping peer public key"))
            ));
        }

        let peers = vec![
            test_peer(gw1_pub, &["10.77.0.10/32", "192.168.10.0/24", "192.168.1.0/24"]),
            test_peer(gw2_pub, &["10.77.0.11/32", "172.16.0.0/20", "203.0.113.0/24"]),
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
        let local = vec!["192.168.1.0/24".parse().unwrap()];
        let server_ip = Some(Ipv4Addr::new(203, 0, 113, 5));
        let source = Ipv4Addr::new(10, 77, 0, 5);
        let eff = crate::routing::effective_routes(
            &saved.tunnel,
            &RoutingPolicy {
                gateway: false,
                accept_routes: true,
                manage_firewall: false,
                fwmark: 0,
                exit_node: false,
                use_exit: None,
            },
            &local,
            server_ip,
        )
        .unwrap();
        let targets = relay_targets(&peers, &eff, &key, own_pub, [hub_pub], control_ip).unwrap();
        assert_eq!(targets[0].allowed_ips, ["10.77.0.10/32".parse().unwrap(), "192.168.10.0/24".parse().unwrap()]);
        assert_eq!(targets[1].allowed_ips, ["10.77.0.11/32".parse().unwrap(), "172.16.0.0/20".parse().unwrap()]);
        assert_eq!(
            expected_routes(&saved, &eff, control_ip, source).unwrap(),
            BTreeSet::from(
                ["10.77.0.1/32", "10.77.0.10/32", "10.77.0.11/32", "192.168.10.0/24", "172.16.0.0/20"]
                    .map(|s| s.parse().unwrap())
            )
        );

        let opted_out = crate::routing::effective_routes(
            &saved.tunnel,
            &RoutingPolicy {
                gateway: false,
                accept_routes: false,
                manage_firewall: false,
                fwmark: 0,
                exit_node: false,
                use_exit: None,
            },
            &local,
            server_ip,
        )
        .unwrap();
        let targets = relay_targets(&peers, &opted_out, &key, own_pub, [hub_pub], control_ip).unwrap();
        assert_eq!(
            (&targets[0].allowed_ips, &targets[1].allowed_ips),
            (&vec!["10.77.0.10/32".parse().unwrap()], &vec!["10.77.0.11/32".parse().unwrap()])
        );
        assert_eq!(
            expected_routes(&saved, &opted_out, control_ip, source).unwrap(),
            BTreeSet::from(["10.77.0.1/32", "10.77.0.10/32", "10.77.0.11/32"].map(|s| s.parse().unwrap()))
        );
    }

    #[test]
    fn relay_targets_always_computes_shared_and_parses_wan_endpoints() {
        let (key, hub_pub, peer1_pub, peer2_pub) = ([7; 32], [1; 32], [2; 32], [3; 32]);
        let own_pub = state::public_key(&key);
        let control_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1));
        let empty = EffectiveRoutes::default();

        let no_ep = test_peer(peer1_pub, &["10.77.0.2/32"]);
        let targets = relay_targets(&[no_ep], &empty, &key, own_pub, [hub_pub], control_ip).unwrap();
        assert_eq!(targets[0].direct, None);
        assert_eq!(targets[0].shared, x25519_dalek::x25519(key, peer1_pub));

        let wan_v4 = PeerConfig { endpoint: "203.0.113.5:51821".into(), ..test_peer(peer1_pub, &["10.77.0.2/32"]) };
        let wan_v6 = PeerConfig { endpoint: "[2001:db8::1]:51821".into(), ..test_peer(peer2_pub, &["10.77.0.3/32"]) };
        let wan_targets = relay_targets(&[wan_v4, wan_v6], &empty, &key, own_pub, [hub_pub], control_ip).unwrap();
        assert_eq!(wan_targets[0].direct, Some("203.0.113.5:51821".parse().unwrap()));
        assert_eq!(wan_targets[1].direct, Some("[2001:db8::1]:51821".parse().unwrap()));
    }

    #[test]
    fn relay_targets_adds_default_route_only_to_active_exit_peer() {
        let (key, hub_pub, gw1_pub, gw2_pub) = ([7; 32], [1; 32], [2; 32], [3; 32]);
        let own_pub = state::public_key(&key);
        let control_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1));
        let source = Ipv4Addr::new(10, 77, 0, 5);
        let peers = vec![test_peer(gw1_pub, &["10.77.0.10/32"]), test_peer(gw2_pub, &["10.77.0.11/32"])];
        let saved = Saved {
            server: "https://vpn.example.com".into(),
            interface: "warren0".into(),
            mtu: 1420,
            tunnel: warren_proto::AgentConfig {
                address: "10.77.0.5/16".into(),
                control: "10.77.0.1:7180".into(),
                exit_nodes: vec![warren_proto::ExitNode {
                    overlay_ip: Ipv4Addr::new(10, 77, 0, 10),
                    name: "home".into(),
                }],
                relay: Some(warren_proto::RelayConfig {
                    port: 51821,
                    secret: [9; 32],
                    peers: peers.clone(),
                    routes: Vec::new(),
                }),
                ..Default::default()
            },
        };
        let eff_exit = crate::routing::effective_routes(
            &saved.tunnel,
            &RoutingPolicy {
                gateway: false,
                accept_routes: false,
                manage_firewall: false,
                fwmark: 0,
                exit_node: false,
                use_exit: Some("home".into()),
            },
            &[],
            None,
        )
        .unwrap();
        let targets = relay_targets(&peers, &eff_exit, &key, own_pub, [hub_pub], control_ip).unwrap();
        assert_eq!(targets[0].allowed_ips, ["0.0.0.0/0".parse().unwrap(), "10.77.0.10/32".parse().unwrap()]);
        assert_eq!(targets[1].allowed_ips, ["10.77.0.11/32".parse().unwrap()]);
        assert!(
            !expected_routes(&saved, &eff_exit, control_ip, source).unwrap().contains(&"0.0.0.0/0".parse().unwrap())
        );
    }
}
