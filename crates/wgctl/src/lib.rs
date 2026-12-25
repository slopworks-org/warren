//! Minimal control of WireGuard interfaces: netlink on Linux, wireguard-go on
//! macOS.
//!
//! Hand-written instead of a netlink crate to keep the agent small: it covers
//! creating/deleting links, bringing them up, managing addresses, and the
//! WireGuard generic-netlink GET/SET device commands. macOS has no WireGuard
//! in the kernel, so there the same calls drive wireguard-go over its UAPI
//! socket. On other systems every call fails with
//! [`std::io::ErrorKind::Unsupported`], so the workspace still builds there.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::SystemTime;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as sys;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as sys;
#[cfg(any(target_os = "macos", test))]
mod uapi;

/// A 32-byte Curve25519 key, as WireGuard uses for both halves of a key pair.
pub type Key = [u8; 32];

/// An IP network: address plus prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AllowedIp {
    /// Network or host address.
    pub addr: IpAddr,
    /// Prefix length in bits.
    pub cidr: u8,
}

impl AllowedIp {
    /// Returns this prefix with all host bits cleared.
    #[must_use]
    pub fn network(self) -> Self {
        let addr = match self.addr {
            IpAddr::V4(v) => {
                let mask = if self.cidr == 0 {
                    0
                } else if self.cidr >= 32 {
                    u32::MAX
                } else {
                    !0u32 << (32 - self.cidr)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(v) & mask))
            }
            IpAddr::V6(v) => {
                let mask = if self.cidr == 0 {
                    0
                } else if self.cidr >= 128 {
                    u128::MAX
                } else {
                    !0u128 << (128 - self.cidr)
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(v) & mask))
            }
        };
        Self { addr, cidr: self.cidr }
    }
}

/// Why a string is not a valid [`AllowedIp`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseAllowedIpError {
    /// The address part is not an IP address.
    Address(String),
    /// The prefix is not a number or is longer than the address.
    Prefix(String),
}

impl fmt::Display for ParseAllowedIpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseAllowedIpError::Address(a) => write!(f, "invalid IP address {a:?}"),
            ParseAllowedIpError::Prefix(p) => write!(f, "invalid prefix length {p:?}"),
        }
    }
}

impl std::error::Error for ParseAllowedIpError {}

impl std::str::FromStr for AllowedIp {
    type Err = ParseAllowedIpError;

    /// Parses `addr/prefix`; a bare address means a single host.
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let (a, c) = s.split_once('/').unwrap_or((s, ""));
        let addr: IpAddr = a.parse().map_err(|_| ParseAllowedIpError::Address(a.to_string()))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let cidr = if c.is_empty() {
            max
        } else {
            c.parse().ok().filter(|&n| n <= max).ok_or_else(|| ParseAllowedIpError::Prefix(c.to_string()))?
        };
        Ok(AllowedIp { addr, cidr })
    }
}

impl fmt::Display for AllowedIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.cidr)
    }
}

/// A peer change for [`set_device`].
#[derive(Clone, Debug, Default)]
pub struct PeerSet {
    /// Identifies the peer.
    pub public_key: Key,
    /// Remove the peer instead of updating it.
    pub remove: bool,
    /// New endpoint; `None` leaves it unchanged.
    pub endpoint: Option<SocketAddr>,
    /// `Some(0)` disables keepalive; `None` leaves it unchanged.
    pub keepalive: Option<u16>,
    /// When set, the peer's allowed IPs are replaced by this list.
    pub allowed_ips: Option<Vec<AllowedIp>>,
}

/// A device change for [`set_device`].
#[derive(Clone, Debug, Default)]
pub struct DeviceSet {
    /// New private key; the kernel keeps sessions when it is unchanged.
    pub private_key: Option<Key>,
    /// New UDP listen port.
    pub listen_port: Option<u16>,
    /// Firewall mark (`SO_MARK`) applied to outer WireGuard UDP packets; `Some(0)` clears it.
    pub fwmark: Option<u32>,
    /// Remove every peer not listed in `peers`. Drops their sessions.
    pub replace_peers: bool,
    /// Peers to add, update or remove.
    pub peers: Vec<PeerSet>,
}

/// A peer as reported by [`get_device`].
#[derive(Clone, Debug, Default)]
pub struct PeerInfo {
    /// The peer's public key.
    pub public_key: Key,
    /// Last known endpoint.
    pub endpoint: Option<SocketAddr>,
    /// Time of the last completed handshake; `None` if there was none.
    pub last_handshake: Option<SystemTime>,
    /// Bytes received from the peer.
    pub rx_bytes: u64,
    /// Bytes sent to the peer.
    pub tx_bytes: u64,
    /// Persistent keepalive interval in seconds; 0 when off.
    pub keepalive: u16,
    /// Networks routed to the peer.
    pub allowed_ips: Vec<AllowedIp>,
}

/// A WireGuard interface as reported by [`get_device`].
#[derive(Clone, Debug, Default)]
pub struct DeviceInfo {
    /// The interface's public key, if a private key is set.
    pub public_key: Option<Key>,
    /// UDP listen port.
    pub listen_port: u16,
    /// Firewall mark (`SO_MARK`) on outer WireGuard UDP packets; `0` when unset.
    pub fwmark: u32,
    /// Configured peers.
    pub peers: Vec<PeerInfo>,
}

/// A failed interface operation: what was attempted, on which interface, and why.
#[derive(Debug)]
pub struct Error {
    op: &'static str,
    iface: String,
    source: io::Error,
}

impl Error {
    fn new(op: &'static str, iface: &str, source: io::Error) -> Self {
        Error { op, iface: iface.to_string(), source }
    }

    /// The kind of the underlying OS error.
    #[must_use]
    pub fn kind(&self) -> io::ErrorKind {
        self.source.kind()
    }

    /// The underlying errno, when there is one.
    #[must_use]
    pub fn raw_os_error(&self) -> Option<i32> {
        self.source.raw_os_error()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {}", self.op, self.iface, self.source)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Result of an interface operation.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn if_index(real: &str) -> Option<u32> {
    let c = std::ffi::CString::new(real).ok()?;
    // SAFETY: `c` is a valid NUL-terminated string.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (i != 0).then_some(i)
}

/// Returns the interface index of `name`, or `None` if it does not exist.
#[must_use]
pub fn link_index(name: &str) -> Option<u32> {
    sys::link_index(name)
}

#[cfg(target_os = "macos")]
fn if_name(index: u32) -> io::Result<String> {
    let mut buffer = [0; libc::IF_NAMESIZE];
    // SAFETY: if_indextoname writes at most IF_NAMESIZE bytes, including the terminator.
    if unsafe { libc::if_indextoname(index, buffer.as_mut_ptr()) }.is_null() {
        return Err(io::Error::from_raw_os_error(libc::ENODEV));
    }
    // SAFETY: the successful call NUL-terminated the name in buffer.
    Ok(unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) }.to_string_lossy().into_owned())
}

/// A link resolved once. Its original name is retained for diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Interface {
    name: String,
    index: u32,
}

impl Interface {
    /// Resolves a logical interface name to its current kernel index.
    ///
    /// # Errors
    /// When no such interface exists.
    pub fn lookup(name: &str) -> Result<Self> {
        let index = link_index(name).ok_or_else(|| {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let err = io::Error::from_raw_os_error(libc::ENODEV);
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let err = io::Error::new(io::ErrorKind::Unsupported, "unsupported interface operation");
            Error::new("identifying interface", name, err)
        })?;
        Ok(Self { name: name.into(), index })
    }

    /// The logical name at lookup time.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The kernel index used for every operation on this handle.
    #[must_use]
    pub fn index(&self) -> u32 {
        self.index
    }

    /// Reconciles addresses, MTU and administrative state on this link.
    ///
    /// # Errors
    /// When the link disappears or the operating system rejects a change.
    pub fn ensure_addresses(&self, addresses: &[AllowedIp], mtu: u32) -> Result<()> {
        // Linux drops IPv6 addresses below MTU 1280 and refuses to add them back at that MTU.
        self.set_link_up(mtu)?;
        self.set_addresses(addresses)
    }

    /// Reconciles the addresses of a link whose MTU and administrative state are already set.
    ///
    /// # Errors
    /// When the link disappears or the operating system rejects an address.
    pub fn set_addresses(&self, addresses: &[AllowedIp]) -> Result<()> {
        let current = self.network_state()?.addresses;
        for address in current.iter().filter(|a| !addresses.contains(a)) {
            self.del_address(*address)?;
        }
        for address in addresses.iter().filter(|a| !current.contains(a)) {
            self.add_address(*address)?;
        }
        Ok(())
    }
}

/// Kernel network settings for a link, excluding automatic IPv6 link-local addresses.
pub struct NetworkState {
    /// Whether the link is administratively up.
    pub up: bool,
    /// Current link MTU.
    pub mtu: u32,
    /// Addresses and their prefix lengths.
    pub addresses: Vec<AllowedIp>,
}

// Keep each platform signature, its contextual error and its fallback together.
macro_rules! interface_operations {
    ($($(#[$doc:meta])* fn $op:ident($name:ident: &str $(, $arg:ident: $ty:ty)*) -> $result:ty => $context:literal;)*
     indexed { $($(#[$idoc:meta])* fn $method:ident($($param:ident: $pt:ty),*) -> $out:ty => $what:literal;)* }) => {
        $($(#[$doc])*
        pub fn $op($name: &str, $($arg: $ty),*) -> Result<$result> {
            sys::$op($name, $($arg),*).map_err(|e| Error::new($context, $name, e))
        })*

        impl Interface {
            $($(#[$idoc])*
            pub fn $method(&self, $($param: $pt),*) -> Result<$out> {
                sys::$method(self.index, $($param),*).map_err(|e| Error::new($what, &self.name, e))
            })*
        }

        $($(#[$idoc])*
        pub fn $method(name: &str, $($param: $pt),*) -> Result<$out> {
            Interface::lookup(name)?.$method($($param),*)
        })*

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        mod sys {
            use super::*;

            pub fn link_index(_: &str) -> Option<u32> { None }

            $(pub fn $op(_: &str, $(_: $ty),*) -> io::Result<$result> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "WireGuard control needs Linux"))
            })*
            $(pub fn $method(_: u32, $(_: $pt),*) -> io::Result<$out> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported interface operation"))
            })*
        }
    };
}

interface_operations! {
    /// Creates a WireGuard interface called `name`. On macOS this starts
    /// wireguard-go, and `name` maps to the `utunN` it creates.
    ///
    /// # Errors
    /// When the interface exists, the kernel lacks WireGuard (wireguard-go is not
    /// installed on macOS), or the caller lacks `CAP_NET_ADMIN` (root on macOS).
    fn create_wireguard_link(name: &str) -> () => "creating WireGuard interface";

    /// Deletes the interface `name`.
    ///
    /// # Errors
    /// When it does not exist or the caller lacks `CAP_NET_ADMIN`.
    fn delete_link(name: &str) -> () => "deleting interface";

    /// Deletes the previously identified interface at `index`.
    ///
    /// # Errors
    /// When the interface is gone or the caller lacks permission.
    fn delete_link_at(name: &str, index: u32) -> () => "deleting interface";

    /// Reads the WireGuard state of `name`, including per-peer statistics.
    ///
    /// # Errors
    /// When `name` is not a WireGuard interface or the caller lacks `CAP_NET_ADMIN`.
    fn get_device(name: &str) -> DeviceInfo => "reading WireGuard device";

    /// Reads a specific interface, deriving its public key for userspace WireGuard.
    ///
    /// # Errors
    /// When the interface is gone or its WireGuard state cannot be read.
    fn get_device_at(name: &str, index: u32, public_key: fn(&Key) -> Key) -> DeviceInfo => "identifying WireGuard device";

    /// Applies a WireGuard configuration change to `name`.
    ///
    /// # Errors
    /// When `name` is not a WireGuard interface or the kernel rejects the change.
    fn set_device(name: &str, set: &DeviceSet) -> () => "configuring WireGuard device";

    /// Applies changes to the previously identified interface at `index`.
    ///
    /// # Errors
    /// When the interface is gone or the device rejects the change.
    fn set_device_at(name: &str, index: u32, set: &DeviceSet) -> () => "configuring WireGuard device";

    /// Enables or disables IPv4 forwarding of packets arriving on `name`.
    ///
    /// # Errors
    /// When the interface does not exist or the kernel refuses the change.
    fn set_forwarding(name: &str, on: bool) -> () => "setting forwarding on";

    indexed {
        /// Reads the administrative state, MTU and addresses of the interface.
        ///
        /// # Errors
        /// When the interface disappears or its state cannot be read.
        fn network_state() -> NetworkState => "reading network settings of";

        /// Sets the MTU of the interface and brings it up.
        ///
        /// # Errors
        /// When the interface does not exist or the kernel refuses the change.
        fn set_link_up(mtu: u32) -> () => "bringing up interface";

        /// Adds or replaces an address on the interface.
        ///
        /// # Errors
        /// When the interface does not exist or the kernel refuses the address.
        fn add_address(addr: AllowedIp) -> () => "adding address to";

        /// Removes an address from the interface.
        ///
        /// # Errors
        /// When the interface or the address does not exist.
        fn del_address(addr: AllowedIp) -> () => "removing address from";

        /// Lists static routes through the interface and their preferred IPv4 source on Linux.
        ///
        /// Excludes kernel-generated connected interface routes.
        ///
        /// # Errors
        /// When the routing table cannot be read.
        fn routes() -> BTreeMap<AllowedIp, Option<Ipv4Addr>> => "reading routes on";

        /// Installs or removes a static route for `prefix` through the interface, using `source` locally.
        /// Removing a route that is already absent succeeds.
        ///
        /// # Errors
        /// When the interface is absent or the operating system rejects the route.
        fn set_route(prefix: AllowedIp, source: IpAddr, present: bool) -> () => "updating route on";

        /// Lists static IPv4 host routes through the interface and their preferred source on Linux.
        ///
        /// # Errors
        /// When the routing table cannot be read.
        fn host_routes() -> BTreeMap<Ipv4Addr, Option<Ipv4Addr>> => "reading host routes on";

        /// Installs or removes a host route through the interface, using `source` locally.
        /// Removing a route that is already absent succeeds.
        ///
        /// # Errors
        /// When the interface is absent or the operating system rejects the route.
        fn host_route(destination: IpAddr, source: IpAddr, present: bool) -> () => "updating host route on";
    }
}

/// Whether the kernel can create WireGuard interfaces (built in or as a
/// loadable module). Probes by creating and deleting a scratch interface.
///
/// # Errors
/// When the probe fails for another reason than missing support, notably
/// missing privileges, so callers do not mistake that for no module.
pub fn wireguard_supported() -> Result<bool> {
    let probe = format!("wgprobe{}", std::process::id() % 100_000);
    match create_wireguard_link(&probe) {
        Ok(()) => {
            let _ = delete_link(&probe);
            Ok(true)
        }
        // A probe left behind by a crashed run proves support too.
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            let _ = delete_link(&probe);
            Ok(true)
        }
        Err(e)
            if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENODEV | libc::ENOENT))
                || e.kind() == io::ErrorKind::Unsupported =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Brings `name` up at `mtu` and makes sure it carries exactly `addr`.
///
/// # Errors
/// When any of the underlying address or link operations fails.
pub fn ensure_address(name: &str, addr: AllowedIp, mtu: u32) -> Result<()> {
    ensure_addresses(name, &[addr], mtu)
}

/// Brings `name` up at `mtu` and makes sure it carries exactly `addresses`.
///
/// # Errors
/// When any address or link operation fails.
pub fn ensure_addresses(name: &str, addresses: &[AllowedIp], mtu: u32) -> Result<()> {
    Interface::lookup(name)?.ensure_addresses(addresses, mtu)
}

/// Lists the addresses on `name`, except IPv6 link-local ones.
///
/// # Errors
/// When the interface disappears or its state cannot be read.
pub fn list_addresses(name: &str) -> Result<Vec<AllowedIp>> {
    Ok(network_state(name)?.addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_allowed_ip() {
        let a: AllowedIp = "10.77.0.0/16".parse().unwrap();
        assert_eq!(a.cidr, 16);
        assert_eq!(a.to_string(), "10.77.0.0/16");
        assert_eq!("10.0.0.1".parse::<AllowedIp>().unwrap().cidr, 32);
        assert_eq!("fd00::/8".parse::<AllowedIp>().unwrap().cidr, 8);
        assert_eq!("10.0.0.1/33".parse::<AllowedIp>(), Err(ParseAllowedIpError::Prefix("33".into())));
        assert!(matches!("x/1".parse::<AllowedIp>(), Err(ParseAllowedIpError::Address(_))));
        assert_eq!("10.77.0.5/16".parse::<AllowedIp>().unwrap().network().to_string(), "10.77.0.0/16");
        assert_eq!("10.77.0.5/0".parse::<AllowedIp>().unwrap().network().to_string(), "0.0.0.0/0");
        assert_eq!("10.77.0.5/32".parse::<AllowedIp>().unwrap().network().to_string(), "10.77.0.5/32");
        assert_eq!("fd00::1:2/112".parse::<AllowedIp>().unwrap().network().to_string(), "fd00::1:0/112");
        assert_eq!("fd00::1:2/0".parse::<AllowedIp>().unwrap().network().to_string(), "::/0");
    }
}
