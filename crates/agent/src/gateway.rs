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
    let mut out = String::new();
    for (i, cidr) in cidrs.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{cidr}");
    }
    out
}

#[cfg(any(target_os = "linux", test))]
const IPT_NAT_CHAIN: &str = "WARREN_GW_NAT";

/// Renders an atomic nftables script creating `table inet warren_gw` with a
/// forward allowlist + drop fallback and NAT masquerade for `cidrs`.
#[cfg(any(target_os = "linux", test))]
pub fn nft_ruleset(iface: &str, overlay: Ipv4Cidr, cidrs: &[Ipv4Cidr]) -> Result<String> {
    validate_iface(iface)?;
    let cidrs = canonical_cidrs(cidrs);
    if cidrs.is_empty() {
        return Err(Error::InvalidConfig("gateway ruleset requires at least one subnet"));
    }
    let set = format_cidr_set(&cidrs);
    // Creating the table before deleting makes the atomic replacement idempotent on first run.
    // Match `ip saddr` in postrouting because Linux kernels < 5.5 lack `indev` in NF_INET_POST_ROUTING.
    Ok(format!(
        "table inet warren_gw\n\
         delete table inet warren_gw\n\
         table inet warren_gw {{\n  \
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
fn iptables_nat_args(iface: &str, overlay: Ipv4Cidr, dest: Ipv4Cidr) -> [String; 13] {
    [
        "-t".into(),
        "nat".into(),
        "-A".into(),
        IPT_NAT_CHAIN.into(),
        "-s".into(),
        overlay.to_string(),
        "!".into(),
        "-o".into(),
        iface.into(),
        "-d".into(),
        dest.to_string(),
        "-j".into(),
        "MASQUERADE".into(),
    ]
}

/// Extracts rule handles tagged with `comment "warren-gw"` from `nft -a list chain ...` output.
#[cfg(any(target_os = "linux", test))]
pub fn parse_fw4_handles(output: &str) -> Vec<u64> {
    output
        .lines()
        .filter(|line| line.contains("comment \"warren-gw\""))
        .filter_map(|line| {
            let (_, tail) = line.rsplit_once("# handle ")?;
            tail.split_whitespace().next()?.parse::<u64>().ok()
        })
        .collect()
}

/// Renders an nftables script that deletes stale `warren-gw` rules in `inet fw4 forward`
/// and optionally inserts fresh allow rules at the top of the chain.
#[cfg(any(target_os = "linux", test))]
pub fn fw4_update_script(iface: &str, cidrs: &[Ipv4Cidr], old_handles: &[u64]) -> Result<String> {
    let mut script = fw4_clear_script(old_handles);
    let cidrs = canonical_cidrs(cidrs);
    if !cidrs.is_empty() {
        validate_iface(iface)?;
        let set = format_cidr_set(&cidrs);
        let _ = writeln!(
            script,
            "insert rule inet fw4 forward iifname \"{iface}\" ip daddr {{ {set} }} ct state new,established,related accept comment \"warren-gw\""
        );
        let _ = writeln!(
            script,
            "insert rule inet fw4 forward oifname \"{iface}\" ct state established,related accept comment \"warren-gw\""
        );
    }
    Ok(script)
}

/// Renders an nftables script deleting `old_handles` from `inet fw4 forward`.
#[cfg(any(target_os = "linux", test))]
pub fn fw4_clear_script(old_handles: &[u64]) -> String {
    let mut script = String::new();
    for handle in old_handles {
        let _ = writeln!(script, "delete rule inet fw4 forward handle {handle}");
    }
    script
}

#[cfg(target_os = "linux")]
mod sys {
    use super::{
        IPT_NAT_CHAIN, canonical_cidrs, fw4_clear_script, fw4_update_script, iptables_nat_args, nft_ruleset,
        parse_fw4_handles, validate_iface,
    };
    use crate::error::{Error, Result};
    use crate::log;
    use std::fs;
    use std::io::{self, Write};
    use std::process::{Command, Stdio};
    use warren_proto::Ipv4Cidr;
    use warren_wgctl as wg;

    const IP_FORWARD_PATH: &str = "/proc/sys/net/ipv4/ip_forward";
    const IPT_FWD_CHAIN: &str = "WARREN_GW_FWD";

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FirewallBackend {
        Nft,
        Iptables,
    }

    fn nft_available() -> bool {
        Command::new("nft")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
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
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(Error::io("applying nft gateway rules")(io::Error::other(msg)))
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
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "warren_gw"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Some(output) = list_fw4_forward() {
            let handles = parse_fw4_handles(&output);
            if !handles.is_empty()
                && let Err(e) = run_nft_script(&fw4_clear_script(&handles))
            {
                log!(Warn, "cannot clear OpenWrt fw4 gateway rules", error = e);
            }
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
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(Error::io(format!("iptables {}", args.join(" ")))(io::Error::other(msg)))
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

    fn apply_iptables(iface: &str, overlay: Ipv4Cidr, cidrs: &[Ipv4Cidr]) -> Result<()> {
        let _ = iptables_ok(&["-N", IPT_FWD_CHAIN]);
        run_iptables(&["-F", IPT_FWD_CHAIN])?;
        for cidr in cidrs {
            let dest = cidr.to_string();
            run_iptables(&[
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
            ])?;
        }
        run_iptables(&[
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
        ])?;
        run_iptables(&["-A", IPT_FWD_CHAIN, "-i", iface, "-j", "DROP"])?;
        while iptables_ok(&["-D", "FORWARD", "-j", IPT_FWD_CHAIN]) {}
        run_iptables(&["-I", "FORWARD", "1", "-j", IPT_FWD_CHAIN])?;

        let _ = iptables_ok(&["-t", "nat", "-N", IPT_NAT_CHAIN]);
        run_iptables(&["-t", "nat", "-F", IPT_NAT_CHAIN])?;
        for cidr in cidrs {
            let args = iptables_nat_args(iface, overlay, *cidr);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run_iptables(&refs)?;
        }
        while iptables_ok(&["-t", "nat", "-D", "POSTROUTING", "-j", IPT_NAT_CHAIN]) {}
        run_iptables(&["-t", "nat", "-I", "POSTROUTING", "1", "-j", IPT_NAT_CHAIN])?;
        Ok(())
    }

    fn clear_iptables() {
        while iptables_ok(&["-D", "FORWARD", "-j", IPT_FWD_CHAIN]) {}
        let _ = iptables_ok(&["-F", IPT_FWD_CHAIN]);
        let _ = iptables_ok(&["-X", IPT_FWD_CHAIN]);
        while iptables_ok(&["-t", "nat", "-D", "POSTROUTING", "-j", IPT_NAT_CHAIN]) {}
        let _ = iptables_ok(&["-t", "nat", "-F", IPT_NAT_CHAIN]);
        let _ = iptables_ok(&["-t", "nat", "-X", IPT_NAT_CHAIN]);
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
        enabled_global_ip_forward: bool,
        backend: Option<FirewallBackend>,
    }

    impl GatewayState {
        /// Reconciles forwarding and (when `manage_firewall` is true) firewall rules for `active_cidrs` on `iface`.
        pub fn apply(
            &mut self,
            iface: &str,
            overlay: Ipv4Cidr,
            active_cidrs: &[Ipv4Cidr],
            manage_firewall: bool,
        ) -> Result<()> {
            let cidrs = canonical_cidrs(active_cidrs);
            if cidrs.is_empty() {
                self.clear(Some(iface));
                return Ok(());
            }
            validate_iface(iface)?;

            if let Some(old_iface) = self.applied_iface.as_deref()
                && old_iface != iface
            {
                disable_iface_forwarding(old_iface);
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
                match self.backend.take() {
                    Some(FirewallBackend::Nft) => clear_nft(),
                    Some(FirewallBackend::Iptables) => clear_iptables(),
                    None => {}
                }
                self.applied_iface = Some(iface.to_string());
                self.applied_overlay = Some(overlay);
                self.applied_cidrs = cidrs;
                return Ok(());
            }

            let use_nft = nft_available();
            let attempted_backend = if use_nft { FirewallBackend::Nft } else { FirewallBackend::Iptables };
            let firewall_result = if use_nft {
                if self.backend == Some(FirewallBackend::Iptables) {
                    clear_iptables();
                }
                nft_ruleset(iface, overlay, &cidrs).and_then(|script| {
                    run_nft_script(&script)?;
                    if let Some(output) = list_fw4_forward() {
                        let old_handles = parse_fw4_handles(&output);
                        let fw4 = fw4_update_script(iface, &cidrs, &old_handles)?;
                        run_nft_script(&fw4)?;
                    }
                    Ok(())
                })
            } else {
                if self.backend == Some(FirewallBackend::Nft) {
                    clear_nft();
                }
                apply_iptables(iface, overlay, &cidrs)
            };

            if let Err(e) = firewall_result {
                // Never leave partial firewall rules or forwarding enabled on apply failure.
                match attempted_backend {
                    FirewallBackend::Nft => clear_nft(),
                    FirewallBackend::Iptables => clear_iptables(),
                }
                if let Some(old_iface) = self.applied_iface.take()
                    && old_iface != iface
                {
                    disable_iface_forwarding(&old_iface);
                }
                disable_iface_forwarding(iface);
                if self.enabled_global_ip_forward {
                    if let Err(err) = fs::write(IP_FORWARD_PATH, b"0\n") {
                        log!(Warn, "cannot restore global IPv4 forwarding", error = err);
                    }
                    self.enabled_global_ip_forward = false;
                }
                self.applied_overlay = None;
                self.applied_cidrs.clear();
                self.backend = None;
                return Err(e);
            }

            self.backend = Some(attempted_backend);
            self.applied_iface = Some(iface.to_string());
            self.applied_overlay = Some(overlay);
            self.applied_cidrs = cidrs;
            Ok(())
        }

        /// Verifies forwarding and firewall rules still match `iface`, `overlay`, `active_cidrs`, and `manage_firewall`.
        pub fn intact(&self, iface: &str, overlay: Ipv4Cidr, active_cidrs: &[Ipv4Cidr], manage_firewall: bool) -> bool {
            let cidrs = canonical_cidrs(active_cidrs);
            if cidrs.is_empty() {
                return self.applied_cidrs.is_empty()
                    && self.applied_iface.is_none()
                    && self.applied_overlay.is_none()
                    && self.backend.is_none()
                    && !self.enabled_global_ip_forward;
            }
            if self.applied_iface.as_deref() != Some(iface)
                || self.applied_overlay != Some(overlay)
                || self.applied_cidrs != cidrs
            {
                return false;
            }
            if !sysctl_is_one(IP_FORWARD_PATH) || !sysctl_is_one(&format!("/proc/sys/net/ipv4/conf/{iface}/forwarding"))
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
                            let text = String::from_utf8_lossy(&o.stdout);
                            text.contains("chain forward")
                                && text.contains("chain postrouting")
                                && text.contains("ip saddr")
                                && text.contains("masquerade")
                                && text.contains("drop")
                        });
                    if !ok {
                        return false;
                    }
                    if let Some(fw4) = list_fw4_forward() {
                        return parse_fw4_handles(&fw4).len() >= 2;
                    }
                    true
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
                || self.enabled_global_ip_forward;
            self.applied_cidrs.clear();
            if !had_state {
                return;
            }
            match prev_backend {
                Some(FirewallBackend::Nft) => clear_nft(),
                Some(FirewallBackend::Iptables) => clear_iptables(),
                None => {}
            }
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
        pub fn apply(
            &mut self,
            _iface: &str,
            _overlay: Ipv4Cidr,
            _active_cidrs: &[Ipv4Cidr],
            _manage_firewall: bool,
        ) -> Result<()> {
            Ok(())
        }

        #[expect(clippy::unused_self, reason = "matches Linux GatewayState API")]
        pub fn intact(
            &self,
            _iface: &str,
            _overlay: Ipv4Cidr,
            active_cidrs: &[Ipv4Cidr],
            _manage_firewall: bool,
        ) -> bool {
            active_cidrs.is_empty()
        }

        #[expect(clippy::unused_self, reason = "matches Linux GatewayState API")]
        pub fn clear(&mut self, _iface: Option<&str>) {}
    }

    pub fn cleanup_residual() {}
}

pub use sys::{GatewayState, cleanup_residual};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_interface_names() {
        for ok in ["warren0", "wg_gw-1.2", "a", "0123456789abcde"] {
            assert!(validate_iface(ok).is_ok(), "{ok}");
        }
        for bad in ["", "0123456789abcdef", "warren0\"", "warren 0", "warren;drop", "eth0\n"] {
            assert!(validate_iface(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn renders_nft_ruleset_with_multiple_cidrs_drop_and_masquerade() {
        let overlay = Ipv4Cidr::parse_overlay_network("10.77.0.5/16").unwrap();
        let cidrs = vec!["192.168.10.0/24".parse().unwrap(), "172.16.0.0/20".parse().unwrap()];
        let script = nft_ruleset("warren0", overlay, &cidrs).unwrap();
        assert!(script.starts_with("table inet warren_gw\ndelete table inet warren_gw\n"));
        assert!(script.contains("type filter hook forward priority filter - 1; policy accept;"));
        assert!(script.contains(
            "iifname \"warren0\" ip daddr { 172.16.0.0/20, 192.168.10.0/24 } ct state new,established,related accept"
        ));
        assert!(script.contains("oifname \"warren0\" ct state established,related accept"));
        assert!(script.contains("iifname \"warren0\" drop"));
        assert!(script.contains("type nat hook postrouting priority srcnat; policy accept;"));
        let postrouting = script.split("chain postrouting").nth(1).unwrap();
        assert!(postrouting.contains(
            "ip saddr 10.77.0.0/16 oifname != \"warren0\" ip daddr { 172.16.0.0/20, 192.168.10.0/24 } masquerade"
        ));
        assert!(!postrouting.contains("iifname"));

        assert!(nft_ruleset("warren0", overlay, &[]).is_err());
        assert!(nft_ruleset("bad\"iface", overlay, &cidrs).is_err());
    }

    #[test]
    fn iptables_nat_args_match_overlay_source_without_input_iface() {
        let overlay = Ipv4Cidr::parse_overlay_network("10.77.0.5/16").unwrap();
        let dest: Ipv4Cidr = "192.168.10.0/24".parse().unwrap();
        let args = iptables_nat_args("warren0", overlay, dest);
        assert_eq!(
            args,
            [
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
                "MASQUERADE",
            ]
        );
        assert!(!args.iter().any(|arg| arg == "-i"));
    }

    #[test]
    fn parses_openwrt_fw4_handles_and_builds_update_script() {
        let sample = "\
table inet fw4 {
\tchain forward { # handle 3
\t\ttype filter hook forward priority filter; policy drop;
\t\tiifname \"warren0\" ip daddr { 192.168.10.0/24 } ct state established,related,new accept comment \"warren-gw\" # handle 42
\t\toifname \"warren0\" ct state established,related accept comment \"warren-gw\" # handle 43
\t\tct state established,related accept # handle 14
\t\tiifname \"warren0\" jump forward_warren comment \"!fw4: Handle warren\" # handle 25
\t}
}
";
        let handles = parse_fw4_handles(sample);
        assert_eq!(handles, vec![42, 43]);

        let cidrs = vec!["192.168.10.0/24".parse().unwrap()];
        let update = fw4_update_script("warren0", &cidrs, &handles).unwrap();
        assert!(update.contains("delete rule inet fw4 forward handle 42\n"));
        assert!(update.contains("delete rule inet fw4 forward handle 43\n"));
        assert!(update.contains(
            "insert rule inet fw4 forward iifname \"warren0\" ip daddr { 192.168.10.0/24 } ct state new,established,related accept comment \"warren-gw\"\n"
        ));
        assert!(update.contains(
            "insert rule inet fw4 forward oifname \"warren0\" ct state established,related accept comment \"warren-gw\"\n"
        ));

        let clear = fw4_clear_script(&handles);
        assert_eq!(clear, "delete rule inet fw4 forward handle 42\ndelete rule inet fw4 forward handle 43\n");
    }
}
