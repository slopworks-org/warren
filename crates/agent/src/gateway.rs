//! Linux and OpenWrt subnet gateway forwarding, firewall allowlist, and NAT masquerade.

#[cfg(any(target_os = "linux", test))]
use crate::error::{Error, Result};
#[cfg(any(target_os = "linux", test))]
use std::fmt::Write as _;
#[cfg(any(target_os = "linux", test))]
use warren_proto::Ipv4Cidr;

/// Validates an interface name before interpolating it into firewall rules.
#[cfg(any(target_os = "linux", test))]
pub fn validate_iface(iface: &str) -> Result<()> {
    if iface.is_empty()
        || iface.len() > 15
        || !iface.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidConfig("invalid gateway interface name"));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn canonical_cidrs(cidrs: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    let mut out = cidrs.to_vec();
    out.sort();
    out.dedup();
    out
}

#[cfg(any(target_os = "linux", test))]
fn format_cidr_set(cidrs: &[Ipv4Cidr]) -> String {
    cidrs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

#[cfg(any(target_os = "linux", test))]
const IPT_FWD_CHAIN: &str = "WARREN_GW_FWD";
#[cfg(any(target_os = "linux", test))]
const IPT_NAT_CHAIN: &str = "WARREN_GW_NAT";

/// Renders an atomic nftables script creating `table inet warren_gw` with a
/// forward allowlist + drop fallback and NAT masquerade for `cidrs` and/or exit-node forwarding.
#[cfg(any(target_os = "linux", test))]
pub fn nft_ruleset(iface: &str, overlay: Ipv4Cidr, cidrs: &[Ipv4Cidr], exit_node: bool) -> Result<String> {
    validate_iface(iface)?;
    let cidrs = canonical_cidrs(cidrs);
    if cidrs.is_empty() && !exit_node {
        return Err(Error::InvalidConfig("gateway ruleset requires at least one subnet or exit node"));
    }
    if exit_node {
        // Match `ip saddr` in postrouting because Linux kernels < 5.5 lack `indev` in NF_INET_POST_ROUTING.
        return Ok(format!(
            "table inet warren_gw\ndelete table inet warren_gw\ntable inet warren_gw {{\n  \
               chain forward {{\n    \
                 type filter hook forward priority filter - 1; policy accept;\n    \
                 iifname \"{iface}\" tcp flags syn tcp option maxseg size set rt mtu\n    \
                 oifname \"{iface}\" tcp flags syn tcp option maxseg size set rt mtu\n    \
                 iifname \"{iface}\" oifname != \"{iface}\" ip saddr {overlay} ip daddr != {overlay} ct state new,established,related accept\n    \
                 oifname \"{iface}\" ip daddr {overlay} ct state established,related accept\n    \
                 iifname \"{iface}\" drop\n  \
               }}\n  \
               chain postrouting {{\n    \
                 type nat hook postrouting priority srcnat; policy accept;\n    \
                 ip saddr {overlay} oifname != \"{iface}\" ip daddr != {overlay} masquerade\n  \
               }}\n\
             }}\n"
        ));
    }
    let set = format_cidr_set(&cidrs);
    // Match `ip saddr` in postrouting because Linux kernels < 5.5 lack `indev` in NF_INET_POST_ROUTING.
    Ok(format!(
        "table inet warren_gw\ndelete table inet warren_gw\ntable inet warren_gw {{\n  \
           chain forward {{\n    \
             type filter hook forward priority filter - 1; policy accept;\n    \
             iifname \"{iface}\" ip daddr {{ {set} }} ct state new,established,related accept\n    \
             oifname \"{iface}\" ct state established,related accept\n    \
             iifname \"{iface}\" drop\n  \
           }}\n  \
           chain postrouting {{\n    \
             type nat hook postrouting priority srcnat; policy accept;\n    \
             ip saddr {overlay} oifname != \"{iface}\" ip daddr {{ {set} }} masquerade\n  \
           }}\n\
         }}\n"
    ))
}

#[cfg(any(target_os = "linux", test))]
fn iptables_fwd_rules(iface: &str, overlay: Ipv4Cidr, cidrs: &[Ipv4Cidr], exit_node: bool) -> Vec<Vec<String>> {
    let mut rules = Vec::new();
    let owned = |slice: &[&str]| slice.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    if exit_node {
        let overlay_s = overlay.to_string();
        rules.push(owned(&[
            "-A",
            IPT_FWD_CHAIN,
            "-i",
            iface,
            "-p",
            "tcp",
            "--tcp-flags",
            "SYN,RST",
            "SYN",
            "-j",
            "TCPMSS",
            "--clamp-mss-to-pmtu",
        ]));
        rules.push(owned(&[
            "-A",
            IPT_FWD_CHAIN,
            "-o",
            iface,
            "-p",
            "tcp",
            "--tcp-flags",
            "SYN,RST",
            "SYN",
            "-j",
            "TCPMSS",
            "--clamp-mss-to-pmtu",
        ]));
        rules.push(owned(&[
            "-A",
            IPT_FWD_CHAIN,
            "-i",
            iface,
            "!",
            "-o",
            iface,
            "-s",
            &overlay_s,
            "!",
            "-d",
            &overlay_s,
            "-m",
            "conntrack",
            "--ctstate",
            "NEW,ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]));
        rules.push(owned(&[
            "-A",
            IPT_FWD_CHAIN,
            "-o",
            iface,
            "-d",
            &overlay_s,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]));
    } else {
        for cidr in cidrs {
            let dest = cidr.to_string();
            rules.push(owned(&[
                "-A",
                IPT_FWD_CHAIN,
                "-i",
                iface,
                "-d",
                &dest,
                "-m",
                "conntrack",
                "--ctstate",
                "NEW,ESTABLISHED,RELATED",
                "-j",
                "ACCEPT",
            ]));
        }
        rules.push(owned(&[
            "-A",
            IPT_FWD_CHAIN,
            "-o",
            iface,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]));
    }
    rules.push(owned(&["-A", IPT_FWD_CHAIN, "-i", iface, "-j", "DROP"]));
    rules
}

#[cfg(any(target_os = "linux", test))]
fn iptables_nat_rules(iface: &str, overlay: Ipv4Cidr, cidrs: &[Ipv4Cidr], exit_node: bool) -> Vec<Vec<String>> {
    let overlay_s = overlay.to_string();
    let owned = |slice: &[&str]| slice.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    if exit_node {
        return vec![owned(&[
            "-t",
            "nat",
            "-A",
            IPT_NAT_CHAIN,
            "-s",
            &overlay_s,
            "!",
            "-o",
            iface,
            "!",
            "-d",
            &overlay_s,
            "-j",
            "MASQUERADE",
        ])];
    }
    cidrs
        .iter()
        .map(|cidr| {
            let dest = cidr.to_string();
            owned(&[
                "-t",
                "nat",
                "-A",
                IPT_NAT_CHAIN,
                "-s",
                &overlay_s,
                "!",
                "-o",
                iface,
                "-d",
                &dest,
                "-j",
                "MASQUERADE",
            ])
        })
        .collect()
}

/// Extracts rule handles tagged with `comment "warren-gw"` from `nft -a list chain ...` output.
#[cfg(any(target_os = "linux", test))]
pub fn parse_fw4_handles(output: &str) -> Vec<u64> {
    output
        .lines()
        .filter(|l| l.contains("comment \"warren-gw\""))
        .filter_map(|l| l.rsplit_once("# handle ")?.1.split_whitespace().next()?.parse().ok())
        .collect()
}

/// Renders an nftables script deleting `old_handles` from `inet fw4 forward`.
#[cfg(any(target_os = "linux", test))]
pub fn fw4_clear_script(old_handles: &[u64]) -> String {
    old_handles.iter().fold(String::new(), |mut s, h| {
        let _ = writeln!(s, "delete rule inet fw4 forward handle {h}");
        s
    })
}

/// Renders an nftables script that deletes stale `warren-gw` rules in `inet fw4 forward`
/// and optionally inserts fresh allow rules at the top of the chain.
#[cfg(any(target_os = "linux", test))]
pub fn fw4_update_script(
    iface: &str,
    overlay: Ipv4Cidr,
    cidrs: &[Ipv4Cidr],
    exit_node: bool,
    old_handles: &[u64],
) -> Result<String> {
    let mut script = fw4_clear_script(old_handles);
    let cidrs = canonical_cidrs(cidrs);
    if exit_node {
        validate_iface(iface)?;
        let _ = writeln!(
            script,
            "insert rule inet fw4 forward iifname \"{iface}\" oifname != \"{iface}\" ip saddr {overlay} ip daddr != {overlay} ct state new,established,related accept comment \"warren-gw\"\n\
             insert rule inet fw4 forward oifname \"{iface}\" ip daddr {overlay} ct state established,related accept comment \"warren-gw\""
        );
    } else if !cidrs.is_empty() {
        validate_iface(iface)?;
        let set = format_cidr_set(&cidrs);
        let _ = writeln!(
            script,
            "insert rule inet fw4 forward iifname \"{iface}\" ip daddr {{ {set} }} ct state new,established,related accept comment \"warren-gw\"\n\
             insert rule inet fw4 forward oifname \"{iface}\" ct state established,related accept comment \"warren-gw\""
        );
    }
    Ok(script)
}

#[cfg(target_os = "linux")]
mod sys {
    use super::{
        IPT_FWD_CHAIN, IPT_NAT_CHAIN, canonical_cidrs, fw4_clear_script, fw4_update_script, iptables_fwd_rules,
        iptables_nat_rules, nft_ruleset, parse_fw4_handles, validate_iface,
    };
    use crate::error::{Error, Result};
    use crate::log;
    use std::fs;
    use std::io::{self, Write};
    use std::process::{Command, Stdio};
    use warren_proto::Ipv4Cidr;
    use warren_wgctl as wg;

    const IP_FORWARD_PATH: &str = "/proc/sys/net/ipv4/ip_forward";

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FirewallBackend {
        Nft,
        Iptables,
    }

    fn cmd_ok(prog: &str, args: &[&str]) -> bool {
        Command::new(prog)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn nft_available() -> bool {
        cmd_ok("nft", &["--version"])
    }

    fn run_nft_script(script: &str) -> Result<()> {
        if script.is_empty() {
            return Ok(());
        }
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(Error::io("running nft"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes()).map_err(Error::io("writing nft ruleset"))?;
        }
        let out = child.wait_with_output().map_err(Error::io("waiting for nft"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(Error::io("applying nft gateway rules")(io::Error::other(String::from_utf8_lossy(&out.stderr).trim())))
        }
    }

    fn list_fw4_forward() -> Option<String> {
        let out = Command::new("nft")
            .args(["-a", "list", "chain", "inet", "fw4", "forward"])
            .stdin(Stdio::null())
            .output()
            .ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn clear_nft() {
        let _ = cmd_ok("nft", &["delete", "table", "inet", "warren_gw"]);
        if let Some(handles) = list_fw4_forward().map(|o| parse_fw4_handles(&o)).filter(|h| !h.is_empty())
            && let Err(e) = run_nft_script(&fw4_clear_script(&handles))
        {
            log!(Warn, "cannot clear OpenWrt fw4 gateway rules", error = e);
        }
    }

    fn run_iptables(args: &[&str]) -> Result<()> {
        let out = Command::new("iptables")
            .arg("-w")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(Error::io("running iptables"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(Error::io(format!("iptables {}", args.join(" ")))(io::Error::other(
                String::from_utf8_lossy(&out.stderr).trim(),
            )))
        }
    }

    fn iptables_ok(args: &[&str]) -> bool {
        Command::new("iptables")
            .arg("-w")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn apply_iptables(iface: &str, overlay: Ipv4Cidr, cidrs: &[Ipv4Cidr], exit_node: bool) -> Result<()> {
        let _ = iptables_ok(&["-N", IPT_FWD_CHAIN]);
        run_iptables(&["-F", IPT_FWD_CHAIN])?;
        for rule in iptables_fwd_rules(iface, overlay, cidrs, exit_node) {
            let refs: Vec<&str> = rule.iter().map(String::as_str).collect();
            run_iptables(&refs)?;
        }
        while iptables_ok(&["-D", "FORWARD", "-j", IPT_FWD_CHAIN]) {}
        run_iptables(&["-I", "FORWARD", "1", "-j", IPT_FWD_CHAIN])?;

        let _ = iptables_ok(&["-t", "nat", "-N", IPT_NAT_CHAIN]);
        run_iptables(&["-t", "nat", "-F", IPT_NAT_CHAIN])?;
        for rule in iptables_nat_rules(iface, overlay, cidrs, exit_node) {
            let refs: Vec<&str> = rule.iter().map(String::as_str).collect();
            run_iptables(&refs)?;
        }
        while iptables_ok(&["-t", "nat", "-D", "POSTROUTING", "-j", IPT_NAT_CHAIN]) {}
        run_iptables(&["-t", "nat", "-I", "POSTROUTING", "1", "-j", IPT_NAT_CHAIN])?;
        Ok(())
    }

    fn clear_iptables() {
        for (tbl, hook, chain) in [(None, "FORWARD", IPT_FWD_CHAIN), (Some("nat"), "POSTROUTING", IPT_NAT_CHAIN)] {
            let mut prefix: Vec<&str> = tbl.map_or_else(Vec::new, |t| vec!["-t", t]);
            let base_len = prefix.len();
            prefix.extend(["-D", hook, "-j", chain]);
            while iptables_ok(&prefix) {}
            for op in ["-F", "-X"] {
                prefix.truncate(base_len);
                prefix.extend([op, chain]);
                let _ = iptables_ok(&prefix);
            }
        }
    }

    fn clear_backend(backend: Option<FirewallBackend>) {
        match backend {
            Some(FirewallBackend::Nft) => clear_nft(),
            Some(FirewallBackend::Iptables) => clear_iptables(),
            None => {}
        }
    }

    fn disable_iface_forwarding(iface: &str) {
        if let Err(e) = wg::set_forwarding(iface, false)
            && e.raw_os_error() != Some(libc::ENODEV)
        {
            log!(Warn, "cannot disable gateway interface forwarding", iface = iface, error = e);
        }
    }

    fn sysctl_is_one(path: &str) -> bool {
        fs::read_to_string(path).is_ok_and(|v| v.trim() == "1")
    }

    /// Runtime gateway forwarding and firewall state owned by the daemon.
    #[derive(Default)]
    pub struct GatewayState {
        applied_iface: Option<String>,
        applied_overlay: Option<Ipv4Cidr>,
        applied_cidrs: Vec<Ipv4Cidr>,
        applied_exit: bool,
        enabled_global_ip_forward: bool,
        backend: Option<FirewallBackend>,
    }

    impl GatewayState {
        /// Reconciles forwarding and (when `manage_firewall` is true) firewall rules for
        /// `active_cidrs` and/or `exit_node` on `iface`.
        pub fn reconcile(
            &mut self,
            iface: &str,
            overlay: Ipv4Cidr,
            active_cidrs: &[Ipv4Cidr],
            exit_node: bool,
            manage_firewall: bool,
        ) -> Result<()> {
            let cidrs = canonical_cidrs(active_cidrs);
            if cidrs.is_empty() && !exit_node {
                self.clear(Some(iface));
                return Ok(());
            }
            validate_iface(iface)?;
            if let Some(old) = self.applied_iface.as_deref()
                && old != iface
            {
                disable_iface_forwarding(old);
            }
            if let Err(e) = wg::set_forwarding(iface, true) {
                self.clear(Some(iface));
                return Err(e.into());
            }
            if !sysctl_is_one(IP_FORWARD_PATH) {
                if let Err(e) = fs::write(IP_FORWARD_PATH, b"1\n").map_err(Error::io("enabling IPv4 forwarding")) {
                    self.clear(Some(iface));
                    disable_iface_forwarding(iface);
                    return Err(e);
                }
                self.enabled_global_ip_forward = true;
            }
            if !manage_firewall {
                clear_backend(self.backend.take());
                self.applied_iface = Some(iface.to_string());
                self.applied_overlay = Some(overlay);
                self.applied_cidrs = cidrs;
                self.applied_exit = exit_node;
                return Ok(());
            }

            let attempted = if nft_available() { FirewallBackend::Nft } else { FirewallBackend::Iptables };
            if self.backend != Some(attempted) {
                clear_backend(self.backend.take());
            }
            let firewall_result = match attempted {
                FirewallBackend::Nft => nft_ruleset(iface, overlay, &cidrs, exit_node).and_then(|script| {
                    run_nft_script(&script)?;
                    if let Some(output) = list_fw4_forward() {
                        run_nft_script(&fw4_update_script(
                            iface,
                            overlay,
                            &cidrs,
                            exit_node,
                            &parse_fw4_handles(&output),
                        )?)?;
                    }
                    Ok(())
                }),
                FirewallBackend::Iptables => apply_iptables(iface, overlay, &cidrs, exit_node),
            };
            self.backend = Some(attempted);
            if let Err(e) = firewall_result {
                // Roll back attempted firewall rules and forwarding changes cleanly.
                self.clear(Some(iface));
                return Err(e);
            }
            self.applied_iface = Some(iface.to_string());
            self.applied_overlay = Some(overlay);
            self.applied_cidrs = cidrs;
            self.applied_exit = exit_node;
            Ok(())
        }

        /// Verifies forwarding and firewall rules still match `iface`, `overlay`, `active_cidrs`,
        /// `exit_node`, and `manage_firewall`.
        pub fn intact(
            &self,
            iface: &str,
            overlay: Ipv4Cidr,
            active_cidrs: &[Ipv4Cidr],
            exit_node: bool,
            manage_firewall: bool,
        ) -> bool {
            let cidrs = canonical_cidrs(active_cidrs);
            if cidrs.is_empty() && !exit_node {
                return self.applied_cidrs.is_empty()
                    && !self.applied_exit
                    && self.applied_iface.is_none()
                    && self.applied_overlay.is_none()
                    && self.backend.is_none()
                    && !self.enabled_global_ip_forward;
            }
            if self.applied_iface.as_deref() != Some(iface)
                || self.applied_overlay != Some(overlay)
                || self.applied_cidrs != cidrs
                || self.applied_exit != exit_node
                || !sysctl_is_one(IP_FORWARD_PATH)
                || !sysctl_is_one(&format!("/proc/sys/net/ipv4/conf/{iface}/forwarding"))
            {
                return false;
            }
            if !manage_firewall {
                return self.backend.is_none();
            }
            match self.backend {
                Some(FirewallBackend::Nft) => {
                    let ok = Command::new("nft")
                        .args(["list", "table", "inet", "warren_gw"])
                        .stdin(Stdio::null())
                        .output()
                        .ok()
                        .filter(|o| o.status.success())
                        .is_some_and(|o| {
                            let t = String::from_utf8_lossy(&o.stdout);
                            ["chain forward", "chain postrouting", "ip saddr", "masquerade", "drop"]
                                .into_iter()
                                .all(|s| t.contains(s))
                                && (!exit_node || t.contains("maxseg"))
                        });
                    ok && list_fw4_forward().is_none_or(|fw4| parse_fw4_handles(&fw4).len() >= 2)
                }
                Some(FirewallBackend::Iptables) => {
                    iptables_ok(&["-C", "FORWARD", "-j", IPT_FWD_CHAIN])
                        && iptables_ok(&["-t", "nat", "-C", "POSTROUTING", "-j", IPT_NAT_CHAIN])
                }
                None => false,
            }
        }

        /// Tears down gateway firewall rules and restores forwarding settings modified by Warren.
        pub fn clear(&mut self, iface: Option<&str>) {
            let prev_iface = self.applied_iface.take();
            let prev_overlay = self.applied_overlay.take();
            let prev_backend = self.backend.take();
            let had_state = prev_iface.is_some()
                || prev_overlay.is_some()
                || prev_backend.is_some()
                || !self.applied_cidrs.is_empty()
                || self.applied_exit
                || self.enabled_global_ip_forward;
            self.applied_cidrs.clear();
            self.applied_exit = false;
            if !had_state {
                return;
            }
            clear_backend(prev_backend);
            if let Some(old) = prev_iface.as_deref() {
                disable_iface_forwarding(old);
            }
            if let Some(name) = iface
                && prev_iface.as_deref() != Some(name)
            {
                disable_iface_forwarding(name);
            }
            if self.enabled_global_ip_forward {
                if let Err(e) = fs::write(IP_FORWARD_PATH, b"0\n") {
                    log!(Warn, "cannot restore global IPv4 forwarding", error = e);
                }
                self.enabled_global_ip_forward = false;
            }
        }
    }

    impl Drop for GatewayState {
        fn drop(&mut self) {
            self.clear(None);
        }
    }

    /// Best-effort cleanup of residual gateway firewall rules on `warren down`.
    pub fn cleanup_residual() {
        if nft_available() {
            clear_nft();
        }
        if iptables_ok(&["-L", IPT_FWD_CHAIN]) || iptables_ok(&["-t", "nat", "-L", IPT_NAT_CHAIN]) {
            clear_iptables();
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod sys {
    use crate::error::Result;
    use warren_proto::Ipv4Cidr;

    /// No-op gateway state on platforms without gateway support.
    #[derive(Default)]
    pub struct GatewayState;

    impl GatewayState {
        #[expect(clippy::unused_self, clippy::unnecessary_wraps, reason = "matches Linux GatewayState API")]
        pub fn reconcile(&mut self, _: &str, _: Ipv4Cidr, _: &[Ipv4Cidr], _: bool, _: bool) -> Result<()> {
            Ok(())
        }

        #[expect(clippy::unused_self, reason = "matches Linux GatewayState API")]
        pub fn intact(&self, _: &str, _: Ipv4Cidr, active_cidrs: &[Ipv4Cidr], exit_node: bool, _: bool) -> bool {
            active_cidrs.is_empty() && !exit_node
        }

        #[expect(clippy::unused_self, reason = "matches Linux GatewayState API")]
        pub fn clear(&mut self, _: Option<&str>) {}
    }

    pub fn cleanup_residual() {}
}

pub use sys::{GatewayState, cleanup_residual};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_interface_names_and_renders_firewall_rules() {
        for ok in ["warren0", "wg_gw-1.2", "a", "0123456789abcde"] {
            assert!(validate_iface(ok).is_ok(), "{ok}");
        }
        for bad in ["", "0123456789abcdef", "warren0\"", "warren 0", "warren;drop", "eth0\n"] {
            assert!(validate_iface(bad).is_err(), "{bad:?}");
        }

        let overlay = Ipv4Cidr::parse_overlay_network("10.77.0.5/16").unwrap();
        let cidrs = vec!["192.168.10.0/24".parse().unwrap(), "172.16.0.0/20".parse().unwrap()];
        let script = nft_ruleset("warren0", overlay, &cidrs, false).unwrap();
        for needle in [
            "table inet warren_gw\ndelete table inet warren_gw\n",
            "type filter hook forward priority filter - 1; policy accept;",
            "iifname \"warren0\" ip daddr { 172.16.0.0/20, 192.168.10.0/24 } ct state new,established,related accept",
            "oifname \"warren0\" ct state established,related accept",
            "iifname \"warren0\" drop",
            "type nat hook postrouting priority srcnat; policy accept;",
        ] {
            assert!(script.contains(needle), "missing {needle}");
        }
        assert!(!script.contains("maxseg"));
        let postrouting = script.split("chain postrouting").nth(1).unwrap();
        assert!(postrouting.contains(
            "ip saddr 10.77.0.0/16 oifname != \"warren0\" ip daddr { 172.16.0.0/20, 192.168.10.0/24 } masquerade"
        ));
        assert!(!postrouting.contains("iifname"));
        assert!(
            nft_ruleset("warren0", overlay, &[], false).is_err()
                && nft_ruleset("bad\"iface", overlay, &cidrs, false).is_err()
        );

        let subnet_nat = iptables_nat_rules("warren0", overlay, &["192.168.10.0/24".parse().unwrap()], false);
        assert_eq!(
            subnet_nat,
            vec![vec![
                "-t",
                "nat",
                "-A",
                "WARREN_GW_NAT",
                "-s",
                "10.77.0.0/16",
                "!",
                "-o",
                "warren0",
                "-d",
                "192.168.10.0/24",
                "-j",
                "MASQUERADE"
            ]]
        );

        let sample = "table inet fw4 {\n\tchain forward { # handle 3\n\
            \t\tiifname \"warren0\" ip daddr { 192.168.10.0/24 } ct state established,related,new accept comment \"warren-gw\" # handle 42\n\
            \t\toifname \"warren0\" ct state established,related accept comment \"warren-gw\" # handle 43\n\
            \t\tct state established,related accept # handle 14\n\
            \t\tiifname \"warren0\" jump forward_warren comment \"!fw4: Handle warren\" # handle 25\n\t}\n}\n";
        let handles = parse_fw4_handles(sample);
        assert_eq!(handles, [42, 43]);
        let update =
            fw4_update_script("warren0", overlay, &["192.168.10.0/24".parse().unwrap()], false, &handles).unwrap();
        for needle in [
            "delete rule inet fw4 forward handle 42\n",
            "delete rule inet fw4 forward handle 43\n",
            "insert rule inet fw4 forward iifname \"warren0\" ip daddr { 192.168.10.0/24 } ct state new,established,related accept comment \"warren-gw\"\n",
            "insert rule inet fw4 forward oifname \"warren0\" ct state established,related accept comment \"warren-gw\"\n",
        ] {
            assert!(update.contains(needle));
        }
        assert_eq!(
            fw4_clear_script(&handles),
            "delete rule inet fw4 forward handle 42\ndelete rule inet fw4 forward handle 43\n"
        );
    }

    #[test]
    fn renders_exit_node_nft_iptables_and_fw4_rules() {
        let overlay = Ipv4Cidr::parse_overlay_network("10.77.0.5/16").unwrap();
        let cidrs = vec!["192.168.10.0/24".parse().unwrap(), "172.16.0.0/20".parse().unwrap()];

        for exit_cidrs in [&[][..], cidrs.as_slice()] {
            let exit_script = nft_ruleset("warren0", overlay, exit_cidrs, true).unwrap();
            for needle in [
                "iifname \"warren0\" tcp flags syn tcp option maxseg size set rt mtu",
                "oifname \"warren0\" tcp flags syn tcp option maxseg size set rt mtu",
                "iifname \"warren0\" oifname != \"warren0\" ip saddr 10.77.0.0/16 ip daddr != 10.77.0.0/16 ct state new,established,related accept",
                "oifname \"warren0\" ip daddr 10.77.0.0/16 ct state established,related accept",
                "iifname \"warren0\" drop",
                "ip saddr 10.77.0.0/16 oifname != \"warren0\" ip daddr != 10.77.0.0/16 masquerade",
            ] {
                assert!(exit_script.contains(needle), "missing {needle} in:\n{exit_script}");
            }
            assert!(exit_script.find("maxseg").unwrap() < exit_script.find("ct state new").unwrap());
        }

        let ipt_fwd = iptables_fwd_rules("warren0", overlay, &[], true);
        assert_eq!(ipt_fwd.len(), 5);
        assert!(ipt_fwd[0].contains(&"--clamp-mss-to-pmtu".to_string()));
        assert!(ipt_fwd[1].contains(&"--clamp-mss-to-pmtu".to_string()));
        assert!(ipt_fwd[2].windows(2).any(|w| w == ["!", "-d"]) && ipt_fwd[2].contains(&"10.77.0.0/16".to_string()));
        assert_eq!(ipt_fwd[4], ["-A", "WARREN_GW_FWD", "-i", "warren0", "-j", "DROP"]);

        let ipt_nat = iptables_nat_rules("warren0", overlay, &cidrs, true);
        assert_eq!(
            ipt_nat,
            vec![vec![
                "-t",
                "nat",
                "-A",
                "WARREN_GW_NAT",
                "-s",
                "10.77.0.0/16",
                "!",
                "-o",
                "warren0",
                "!",
                "-d",
                "10.77.0.0/16",
                "-j",
                "MASQUERADE"
            ]]
        );

        let fw4_script = fw4_update_script("warren0", overlay, &[], true, &[42]).unwrap();
        for needle in [
            "delete rule inet fw4 forward handle 42\n",
            "insert rule inet fw4 forward iifname \"warren0\" oifname != \"warren0\" ip saddr 10.77.0.0/16 ip daddr != 10.77.0.0/16 ct state new,established,related accept comment \"warren-gw\"\n",
            "insert rule inet fw4 forward oifname \"warren0\" ip daddr 10.77.0.0/16 ct state established,related accept comment \"warren-gw\"\n",
        ] {
            assert!(fw4_script.contains(needle), "missing {needle} in:\n{fw4_script}");
        }
    }
}
