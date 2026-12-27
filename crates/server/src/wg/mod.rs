//! The WireGuard hub.
//!
//! Two implementations behind one enum: the Linux kernel module (preferred;
//! an nftables forward-drop rule blocks all peer forwarding) and boringtun on
//! a TUN device (fallback). Both only terminate `server_ip <-> device_ip`
//! traffic for the agent control channel and never forward peer-to-peer packets.

#[cfg(target_os = "linux")]
mod kernel;
mod packet;
#[cfg(target_os = "linux")]
mod userspace;

use crate::config::WgBackendKind;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::sync::Arc;
use thiserror::Error;
use warren_proto::Ipv4Cidr;

pub use packet::{Flow, ipv4_flow};

/// A tunnel failure.
#[derive(Debug, Error)]
pub enum WgError {
    /// Netlink control of the interface failed.
    #[error(transparent)]
    Netlink(#[from] warren_wgctl::Error),
    /// A system call or helper process failed.
    #[error("{what}: {source}")]
    Io {
        /// What was being done.
        what: &'static str,
        /// The underlying error.
        source: std::io::Error,
    },
    /// `nft` rejected the generated ruleset.
    #[error("nft failed: {0}")]
    Nft(String),
    /// The requested backend cannot run here.
    #[error("{0}")]
    Unsupported(&'static str),
}

/// A device as the hub needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerSpec {
    /// Device public key.
    pub key: [u8; 32],
    /// Device tunnel address.
    pub ip: Ipv4Addr,
}

/// Live state of a peer.
#[derive(Clone, Copy, Debug, Default)]
pub struct PeerStats {
    /// Unix time of the last handshake.
    pub last_handshake: Option<i64>,
    /// Bytes received from the device.
    pub rx_bytes: u64,
    /// Bytes sent to the device.
    pub tx_bytes: u64,
    /// Where the device's packets come from.
    pub endpoint: Option<SocketAddr>,
}

/// Parameters of the hub interface.
#[derive(Clone)]
pub struct HubSpec {
    /// Interface name.
    pub iface: String,
    /// UDP listen port.
    pub port: u16,
    /// Tunnel network; the hub takes its first host address.
    pub network: Ipv4Cidr,
    /// Hub private key.
    pub private_key: [u8; 32],
    /// Interface MTU.
    pub mtu: u32,
}

/// The running hub.
pub enum Backend {
    /// No tunnel (development on non-Linux systems).
    None,
    /// Linux kernel WireGuard.
    #[cfg(target_os = "linux")]
    Kernel(kernel::Kernel),
    /// boringtun on TUN.
    #[cfg(target_os = "linux")]
    Userspace(Arc<userspace::Userspace>),
}

impl Backend {
    /// Starts the requested backend; `Auto` prefers the kernel module when
    /// it and `nft` are available.
    ///
    /// # Errors
    /// When the backend cannot be set up (missing privileges, module, TUN).
    #[cfg_attr(
        not(target_os = "linux"),
        allow(clippy::unused_async, clippy::unused_async_trait_impl, reason = "only the Linux backends await")
    )]
    pub async fn start(kind: WgBackendKind, spec: HubSpec) -> Result<Backend, WgError> {
        match kind {
            WgBackendKind::None => Ok(Backend::None),
            #[cfg(target_os = "linux")]
            WgBackendKind::Kernel => Ok(Backend::Kernel(kernel::Kernel::start(spec).await?)),
            #[cfg(target_os = "linux")]
            WgBackendKind::Userspace => Ok(Backend::Userspace(userspace::Userspace::start(spec)?)),
            #[cfg(target_os = "linux")]
            WgBackendKind::Auto => {
                if warren_wgctl::wireguard_supported()? && kernel::nft_available().await {
                    Ok(Backend::Kernel(kernel::Kernel::start(spec).await?))
                } else {
                    tracing::info!("kernel WireGuard or nft unavailable; using the userspace implementation");
                    Ok(Backend::Userspace(userspace::Userspace::start(spec)?))
                }
            }
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = spec;
                Err(WgError::Unsupported("WireGuard backends need Linux; set wireguard.backend = \"none\""))
            }
        }
    }

    /// Short name for logs and the UI.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Backend::None => "none",
            #[cfg(target_os = "linux")]
            Backend::Kernel(_) => "kernel",
            #[cfg(target_os = "linux")]
            Backend::Userspace(_) => "userspace",
        }
    }

    /// True when devices can actually be reached.
    #[must_use]
    pub fn has_tunnel(&self) -> bool {
        !matches!(self, Backend::None)
    }

    /// Makes the hub's peers match the given state.
    ///
    /// # Errors
    /// When the kernel or `nft` rejects the change.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(clippy::unused_async, clippy::unused_async_trait_impl, reason = "only the Linux kernel backend awaits")
    )]
    pub async fn apply(&self, peers: &[PeerSpec]) -> Result<(), WgError> {
        match self {
            Backend::None => {
                let _ = peers;
                Ok(())
            }
            #[cfg(target_os = "linux")]
            Backend::Kernel(k) => k.apply(peers).await,
            #[cfg(target_os = "linux")]
            Backend::Userspace(u) => {
                u.apply(peers);
                Ok(())
            }
        }
    }

    /// Per-peer statistics keyed by public key.
    ///
    /// # Errors
    /// When the kernel cannot be queried.
    pub fn stats(&self) -> Result<HashMap<[u8; 32], PeerStats>, WgError> {
        match self {
            Backend::None => Ok(HashMap::new()),
            #[cfg(target_os = "linux")]
            Backend::Kernel(k) => k.stats(),
            #[cfg(target_os = "linux")]
            Backend::Userspace(u) => Ok(u.stats()),
        }
    }

    /// Removes the interface and firewall state.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(clippy::unused_async, clippy::unused_async_trait_impl, reason = "only the Linux backends await")
    )]
    pub async fn shutdown(&self) {
        match self {
            Backend::None => {}
            #[cfg(target_os = "linux")]
            Backend::Kernel(k) => k.shutdown().await,
            #[cfg(target_os = "linux")]
            Backend::Userspace(u) => u.shutdown(),
        }
    }
}

/// Renders a static nftables script that atomically replaces the `inet warren`
/// table and drops all forwarded packets entering or leaving `iface`.
#[must_use]
pub fn nft_ruleset(iface: &str) -> String {
    // Creating first makes the delete succeed on the first run.
    format!(
        "table inet warren\ndelete table inet warren\ntable inet warren {{\n  \
         chain forward {{\n    type filter hook forward priority filter; policy accept;\n    \
         iifname \"{iface}\" drop\n    oifname \"{iface}\" drop\n  }}\n}}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nft_ruleset_drops_all_hub_forwarding() {
        let s = nft_ruleset("warren0");
        assert!(s.starts_with("table inet warren\ndelete table inet warren\n"));
        assert!(s.contains("type filter hook forward priority filter; policy accept;"));
        assert!(s.contains("iifname \"warren0\" drop"));
        assert!(s.contains("oifname \"warren0\" drop"));
        assert!(!s.contains("set "));
        assert!(!s.contains("allow_"));
        assert!(!s.contains("e2ee"));
    }
}
