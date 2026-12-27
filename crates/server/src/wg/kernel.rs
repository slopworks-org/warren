//! Hub on the Linux kernel WireGuard module, with a static nftables forward-drop barrier.

use super::{HubSpec, PeerSpec, PeerStats, WgError, nft_ruleset};
use crate::util::unix;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use warren_wgctl::{self as wg, AllowedIp, DeviceSet, PeerSet};

/// True if the `nft` tool runs.
pub async fn nft_available() -> bool {
    Command::new("nft")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

async fn nft(script: &str) -> Result<(), WgError> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| WgError::Io { what: "running nft", source })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).await.map_err(|source| WgError::Io { what: "writing to nft", source })?;
    }
    let out = child.wait_with_output().await.map_err(|source| WgError::Io { what: "waiting for nft", source })?;
    if out.status.success() {
        Ok(())
    } else {
        Err(WgError::Nft(String::from_utf8_lossy(&out.stderr).trim().to_string()))
    }
}

/// The kernel hub.
pub struct Kernel {
    iface: String,
}

impl Kernel {
    /// Recreates the interface from scratch with no peers, installs the static
    /// forward-drop barrier, and disables interface forwarding.
    pub async fn start(spec: HubSpec) -> Result<Kernel, WgError> {
        let iface = spec.iface.as_str();
        if wg::link_index(iface).is_some() {
            wg::delete_link(iface)?;
        }
        wg::create_wireguard_link(iface)?;
        wg::set_device(
            iface,
            &DeviceSet {
                private_key: Some(spec.private_key),
                listen_port: Some(spec.port),
                fwmark: None,
                replace_peers: true,
                peers: Vec::new(),
            },
        )?;
        let addr = AllowedIp { addr: IpAddr::V4(crate::config::server_ip(spec.network)), cidr: spec.network.prefix() };
        wg::ensure_address(iface, addr, spec.mtu)?;
        nft(&nft_ruleset(iface)).await?;
        wg::set_forwarding(iface, false)?;
        tracing::info!(iface, port = spec.port, "kernel WireGuard hub up");
        Ok(Kernel { iface: spec.iface })
    }

    /// Updates peers in place (sessions survive) and re-asserts hub forwarding barriers.
    pub async fn apply(&self, peers: &[PeerSpec]) -> Result<(), WgError> {
        let current = wg::get_device(&self.iface)?;
        let mut set = DeviceSet::default();
        for old in current.peers.iter().filter(|o| !peers.iter().any(|p| p.key == o.public_key)) {
            set.peers.push(PeerSet { public_key: old.public_key, remove: true, ..PeerSet::default() });
        }
        for p in peers {
            let want = vec![AllowedIp { addr: IpAddr::V4(p.ip), cidr: 32 }];
            let same = current.peers.iter().any(|o| o.public_key == p.key && o.allowed_ips == want);
            if !same {
                set.peers.push(PeerSet { public_key: p.key, allowed_ips: Some(want), ..PeerSet::default() });
            }
        }
        if !set.peers.is_empty() {
            wg::set_device(&self.iface, &set)?;
        }
        // Keep sysctl forwarding guard best-effort after peer updates so a
        // sysctl write error never blocks peer revocation.
        let path = format!("/proc/sys/net/ipv4/conf/{}/forwarding", self.iface);
        guard_forwarding_at(Path::new(&path), || wg::set_forwarding(&self.iface, false));
        nft(&nft_ruleset(&self.iface)).await
    }

    /// Reads per-peer counters from the kernel and guards forwarding against drift.
    pub fn stats(&self) -> Result<HashMap<[u8; 32], PeerStats>, WgError> {
        let path = format!("/proc/sys/net/ipv4/conf/{}/forwarding", self.iface);
        guard_forwarding_at(Path::new(&path), || wg::set_forwarding(&self.iface, false));
        Ok(wg::get_device(&self.iface)?
            .peers
            .into_iter()
            .map(|p| {
                let stats = PeerStats {
                    last_handshake: p.last_handshake.map(unix),
                    rx_bytes: p.rx_bytes,
                    tx_bytes: p.tx_bytes,
                    endpoint: p.endpoint,
                };
                (p.public_key, stats)
            })
            .collect())
    }

    /// Deletes the firewall table and the interface.
    pub async fn shutdown(&self) {
        if let Err(e) = nft("delete table inet warren").await {
            tracing::debug!(error = %e, "removing nft table");
        }
        if let Err(e) = wg::delete_link(&self.iface) {
            tracing::warn!(error = %e, "removing interface");
        }
    }
}

fn guard_forwarding_at<E: std::fmt::Display>(path: &Path, disable: impl FnOnce() -> Result<(), E>) {
    let needs_reset = match std::fs::read_to_string(path) {
        Ok(val) if val.trim() == "0" => false,
        Ok(val) => {
            tracing::warn!(
                path = %path.display(),
                value = val.trim(),
                "kernel interface forwarding drifted; disabling"
            );
            true
        }
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                %error,
                "reading kernel interface forwarding state; re-asserting disabled"
            );
            true
        }
    };
    if needs_reset && let Err(error) = disable() {
        tracing::warn!(path = %path.display(), %error, "disabling kernel interface forwarding");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn guard_forwarding_skips_disable_when_zero() {
        let path = std::env::temp_dir().join(format!("warren-fwd-ok-{}.txt", std::process::id()));
        std::fs::write(&path, "0\n").unwrap();
        let called = Cell::new(false);
        guard_forwarding_at(&path, || -> Result<(), &'static str> {
            called.set(true);
            Ok(())
        });
        let _ = std::fs::remove_file(&path);
        assert!(!called.get());
    }

    #[test]
    fn guard_forwarding_disables_on_drift_and_read_error() {
        let path = std::env::temp_dir().join(format!("warren-fwd-drift-{}.txt", std::process::id()));
        std::fs::write(&path, "1\n").unwrap();
        let called = Cell::new(0);
        guard_forwarding_at(&path, || -> Result<(), &'static str> {
            called.set(called.get() + 1);
            Ok(())
        });
        let _ = std::fs::remove_file(&path);
        assert_eq!(called.get(), 1);

        guard_forwarding_at(&path, || {
            called.set(called.get() + 1);
            Err("boom")
        });
        assert_eq!(called.get(), 2);
    }
}
