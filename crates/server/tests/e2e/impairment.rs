//! Network impairment and mobility e2e scenarios: home broadband, lossy WAN,
//! LTE tower handovers, constant Wi-Fi <-> LTE switching, and blackout recovery.

use super::{Client, Duration, Netns, Path, Scenario, ServerHarness, fs, http_get, must, relay, run, wait_for};
use std::thread;

fn set_netem(ns: Option<&Netns>, iface: &str, args: &[&str]) {
    let mut full = vec!["tc", "qdisc", "replace", "dev", iface, "root", "netem"];
    full.extend_from_slice(args);
    match ns {
        Some(ns) => ns.must(&full),
        None => {
            must(&full);
        }
    }
}

fn clear_netem(ns: Option<&Netns>, iface: &str) {
    let args = ["tc", "qdisc", "del", "dev", iface, "root"];
    let _ = match ns {
        Some(ns) => ns.exec(&args),
        None => run(&args),
    };
}

fn wait_http(what: &str, ns: &Netns, ip: &str, marker: &str, timeout: Duration) {
    wait_for(what, timeout, || http_get(ns, ip, marker, "5", marker));
}

/// A mobile device namespace with both a home Wi-Fi interface (behind `home`)
/// and an LTE interface (directly attached to the host).
struct Mobile {
    ns: Netns,
    wifi_dev: String,
    lte_host: String,
    lte_dev: String,
    wifi_gw: String,
    lte_subnet: String,
    lte_ip: String,
}

impl Mobile {
    fn new(tag: &str, home: &Netns, lan_subnet: &str, lte_subnet: &str) -> Self {
        let ns = Netns::behind(&format!("wm{tag}"), home, lan_subnet);
        let (wifi_dev, lte_host, lte_dev) = (format!("wm{tag}d"), format!("wlte{tag}h"), format!("wlte{tag}d"));
        let _ = run(&["ip", "link", "del", &lte_host]);
        must(&["ip", "link", "add", &lte_host, "type", "veth", "peer", "name", &lte_dev]);
        must(&["ip", "link", "set", &lte_dev, "netns", &ns.name]);
        must(&["ip", "addr", "add", &format!("{lte_subnet}.1/24"), "dev", &lte_host]);
        must(&["ip", "link", "set", &lte_host, "up"]);
        let lte_ip = format!("{lte_subnet}.2");
        ns.must(&["ip", "addr", "add", &format!("{lte_ip}/24"), "dev", &lte_dev]);
        ns.must(&["ip", "link", "set", &lte_dev, "up"]);
        Self {
            ns,
            wifi_dev,
            lte_host,
            lte_dev,
            wifi_gw: format!("{lan_subnet}.1"),
            lte_subnet: lte_subnet.into(),
            lte_ip,
        }
    }

    fn use_wifi(&self) {
        self.ns.must(&["ip", "link", "set", &self.wifi_dev, "up"]);
        self.ns.must(&["ip", "link", "set", &self.lte_dev, "down"]);
        self.ns.must(&["ip", "route", "replace", "default", "via", &self.wifi_gw, "dev", &self.wifi_dev]);
    }

    fn use_lte(&self) {
        self.ns.must(&["ip", "link", "set", &self.lte_dev, "up"]);
        self.ns.must(&["ip", "link", "set", &self.wifi_dev, "down"]);
        self.ns.must(&[
            "ip",
            "route",
            "replace",
            "default",
            "via",
            &format!("{}.1", self.lte_subnet),
            "dev",
            &self.lte_dev,
        ]);
    }

    fn handover_lte(&mut self, host_octet: u8) {
        let next_ip = format!("{}.{host_octet}", self.lte_subnet);
        self.ns.must(&["ip", "addr", "del", &format!("{}/24", self.lte_ip), "dev", &self.lte_dev]);
        self.ns.must(&["ip", "addr", "add", &format!("{next_ip}/24"), "dev", &self.lte_dev]);
        self.ns.must(&[
            "ip",
            "route",
            "replace",
            "default",
            "via",
            &format!("{}.1", self.lte_subnet),
            "dev",
            &self.lte_dev,
        ]);
        self.lte_ip = next_ip;
    }

    fn set_lte_netem(&self, args: &[&str]) {
        set_netem(None, &self.lte_host, args);
        set_netem(Some(&self.ns), &self.lte_dev, args);
    }

    fn clear_lte_netem(&self) {
        clear_netem(None, &self.lte_host);
        clear_netem(Some(&self.ns), &self.lte_dev);
    }

    fn set_lte_mtu(&self, mtu: u32) {
        let mtu = mtu.to_string();
        must(&["ip", "link", "set", "dev", &self.lte_host, "mtu", &mtu]);
        self.ns.must(&["ip", "link", "set", "dev", &self.lte_dev, "mtu", &mtu]);
    }
}

impl Drop for Mobile {
    fn drop(&mut self) {
        let _ = run(&["ip", "link", "del", &self.lte_host]);
    }
}

pub(super) fn run_suite(s: &Scenario, lte_subnet: &str) {
    let home = Netns::new(&format!("wd{}", s.tag), s.subnet);
    home.disable_ipv6();
    home.masquerade("lan", &format!("wd{}d", s.tag));
    ServerHarness::start(s, true).run(&["home.log", "mobile.log"], false, |dir, agent_bin, admin| {
        scenarios(s, dir, &home, admin, agent_bin, lte_subnet);
    });
}

fn scenarios(s: &Scenario, dir: &Path, home: &Netns, admin: &Client, agent_bin: &Path, lte_subnet: &str) {
    let mut mobile = Mobile::new(s.tag, home, s.lan_subnet, lte_subnet);
    mobile.ns.disable_ipv6();
    mobile.use_wifi();

    let (home_bin, mobile_bin) = (dir.join("warren-home"), dir.join("warren-mobile"));
    fs::copy(agent_bin, &home_bin).unwrap();
    fs::copy(agent_bin, &mobile_bin).unwrap();
    let mut home_peer = relay::enroll(s, dir, home, admin, home_bin.to_str().unwrap(), "home");
    let mut mobile_peer = relay::enroll(s, dir, &mobile.ns, admin, mobile_bin.to_str().unwrap(), "mobile");

    let (home_status, mobile_status) = (dir.join("home/run/status"), dir.join("mobile/run/status"));
    let paths = |path: &str| {
        relay::path_is(&home_status, &mobile_peer.ip, path) && relay::path_is(&mobile_status, &home_peer.ip, path)
    };

    // 1. Stable home broadband.
    set_netem(None, &home.host_if, &["delay", "10ms", "3ms", "loss", "0.5%"]);
    wait_for("direct Wi-Fi LAN path", Duration::from_secs(60), || paths("direct"));
    for i in 0..3 {
        wait_http("home Wi-Fi HTTP", &mobile.ns, &home_peer.ip, &format!("home-{i}"), Duration::from_secs(10));
        wait_http("home Wi-Fi reverse HTTP", home, &mobile_peer.ip, &format!("home-rev-{i}"), Duration::from_secs(10));
    }

    // 2. Lossy / congested WAN over LTE.
    mobile.use_lte();
    mobile.set_lte_netem(&["delay", "60ms", "25ms", "loss", "8%", "reorder", "10%", "50%"]);
    wait_for("relay path under lossy LTE", Duration::from_secs(30), || paths("relay"));
    for i in 0..4 {
        wait_http("lossy LTE HTTP", &mobile.ns, &home_peer.ip, &format!("lossy-{i}"), Duration::from_secs(15));
        wait_http("lossy LTE reverse HTTP", home, &mobile_peer.ip, &format!("lossy-rev-{i}"), Duration::from_secs(15));
    }

    // 3. Repeated LTE tower handovers.
    mobile.set_lte_netem(&["delay", "50ms", "25ms", "loss", "3%"]);
    for (idx, octet) in [12u8, 22, 32, 42].into_iter().enumerate() {
        mobile.handover_lte(octet);
        wait_http(
            &format!("HTTP after handover #{idx}"),
            &mobile.ns,
            &home_peer.ip,
            &format!("handover-{idx}"),
            Duration::from_secs(20),
        );
        wait_http(
            &format!("reverse HTTP after handover #{idx}"),
            home,
            &mobile_peer.ip,
            &format!("handover-rev-{idx}"),
            Duration::from_secs(20),
        );
    }

    // 4. Constant Wi-Fi <-> LTE switching.
    mobile.set_lte_netem(&["delay", "45ms", "20ms", "loss", "2%"]);
    for cycle in 0..3 {
        mobile.use_wifi();
        wait_for(&format!("direct Wi-Fi on cycle {cycle}"), Duration::from_secs(30), || paths("direct"));
        wait_http(
            "Wi-Fi cycle HTTP",
            &mobile.ns,
            &home_peer.ip,
            &format!("flap-wifi-{cycle}"),
            Duration::from_secs(10),
        );
        mobile.use_lte();
        wait_for(&format!("LTE relay on cycle {cycle}"), Duration::from_secs(30), || paths("relay"));
        wait_http("LTE cycle HTTP", &mobile.ns, &home_peer.ip, &format!("flap-lte-{cycle}"), Duration::from_secs(15));
    }

    // 5. Brief complete blackout followed by recovery on a new tower IP.
    mobile.set_lte_netem(&["loss", "100%"]);
    thread::sleep(Duration::from_secs(4));
    mobile.handover_lte(52);
    mobile.set_lte_netem(&["delay", "40ms", "15ms", "loss", "2%"]);
    wait_http("recovery after blackout", &mobile.ns, &home_peer.ip, "post-blackout", Duration::from_secs(25));
    wait_http("reverse recovery after blackout", home, &mobile_peer.ip, "post-blackout-rev", Duration::from_secs(25));

    // 6. Low-MTU LTE (1400-byte carrier MTU) with a 64 KiB HTTP payload.
    mobile.set_lte_mtu(1400);
    mobile.set_lte_netem(&["delay", "35ms", "10ms", "loss", "1%"]);
    wait_for("large HTTP payload over 1400-byte LTE MTU", Duration::from_secs(25), || {
        let out = mobile.ns.exec(&[
            "curl",
            "--noproxy",
            "*",
            "-fsS",
            "--max-time",
            "5",
            &format!("http://{}:8000/large", home_peer.ip),
        ]);
        out.status.success() && out.stdout.len() >= 64 * 1024
    });
    mobile.set_lte_mtu(1500);

    mobile.clear_lte_netem();
    clear_netem(None, &home.host_if);
    mobile_peer.daemon.terminate();
    home_peer.daemon.terminate();
}
