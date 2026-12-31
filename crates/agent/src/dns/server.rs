//! Non-blocking local UDP split-DNS resolver with per-upstream health tracking.

use crate::dns::wire::{
    self, CLASS_ANY, CLASS_IN, DnsQuery, INTERNAL_TTL, ParseResult, ResponseCode, TYPE_A, TYPE_ANY,
};
use crate::error::{Error, Result};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use warren_proto::{DnsConfig, DnsRule};

/// Default per-upstream UDP read timeout.
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1500);
const FAILURE_THRESHOLD: u32 = 3;
const UPSTREAM_COOLDOWN: Duration = Duration::from_secs(10);
const MAX_IN_FLIGHT: usize = 32;
const MAX_IN_FLIGHT_PER_ZONE: usize = 8;
const MAX_UDP_PACKET: usize = 4096;
const LISTENER_POLL: Duration = Duration::from_millis(200);

/// Full-tunnel DNS behavior controlled by exit-node state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ExitDnsMode {
    /// Exit node is not selected; non-matching queries return `REFUSED`.
    #[default]
    Off,
    /// Exit node is active; non-local, non-split queries forward to these IPv4 resolvers on port 53.
    Active(Vec<Ipv4Addr>),
    /// Exit node is selected but unavailable; non-local, non-split queries return `SERVFAIL`.
    FailClosed,
}

/// Internal catch-all fallback table derived from [`ExitDnsMode`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ExitFallback {
    /// Standard split-DNS mode (`REFUSED` for unmatched queries).
    #[default]
    Off,
    /// Forward unmatched queries to these upstream UDP sockets.
    Forward(Vec<SocketAddrV4>),
    /// Return `SERVFAIL` for unmatched queries.
    FailClosed,
}

/// Live DNS routing table served by [`DnsServer`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsTable {
    /// Internal device naming domain (e.g. `warren.internal`).
    pub domain: Option<String>,
    /// Single-label device names mapped to overlay IPv4 addresses.
    pub hosts: HashMap<String, Ipv4Addr>,
    /// Split DNS forwarding rules sorted longest-domain-first for suffix matching.
    pub rules: Vec<DnsRule>,
    /// Full-tunnel exit-node fallback mode for queries outside internal/split zones.
    pub exit: ExitFallback,
}

impl DnsTable {
    /// Builds a routing table from a validated server [`DnsConfig`] and [`ExitDnsMode`].
    #[must_use]
    pub fn from_config(cfg: &DnsConfig, exit_mode: &ExitDnsMode) -> Self {
        let hosts = cfg.hosts.iter().map(|h| (h.name.clone(), h.address)).collect();
        let mut rules = cfg.rules.clone();
        rules.sort_by(|a, b| {
            Reverse(a.domain.len()).cmp(&Reverse(b.domain.len())).then_with(|| a.domain.cmp(&b.domain))
        });
        let exit = match exit_mode {
            ExitDnsMode::Off => ExitFallback::Off,
            ExitDnsMode::Active(ips) => {
                ExitFallback::Forward(ips.iter().map(|&ip| SocketAddrV4::new(ip, 53)).collect())
            }
            ExitDnsMode::FailClosed => ExitFallback::FailClosed,
        };
        Self { domain: cfg.domain.clone(), hosts, rules, exit }
    }

    fn resolve(&self, query: &DnsQuery) -> Resolution {
        if let Some(domain) = &self.domain {
            if query.qname == *domain {
                return Resolution::Local(wire::encode_empty_response(query, ResponseCode::NoError, true));
            }
            if let Some(prefix) = strip_domain_suffix(&query.qname, domain) {
                if !prefix.contains('.')
                    && let Some(&ip) = self.hosts.get(prefix)
                {
                    let is_a = (query.qclass == CLASS_IN || query.qclass == CLASS_ANY)
                        && (query.qtype == TYPE_A || query.qtype == TYPE_ANY);
                    return Resolution::Local(if is_a {
                        wire::encode_a_response(query, ip, INTERNAL_TTL)
                    } else {
                        wire::encode_empty_response(query, ResponseCode::NoError, true)
                    });
                }
                return Resolution::Local(wire::encode_empty_response(query, ResponseCode::NxDomain, true));
            }
        }
        for rule in &self.rules {
            if query.qname == rule.domain || strip_domain_suffix(&query.qname, &rule.domain).is_some() {
                return Resolution::Forward { zone: rule.domain.clone(), nameservers: rule.nameservers.clone() };
            }
        }
        match &self.exit {
            ExitFallback::Off => Resolution::Local(wire::encode_empty_response(query, ResponseCode::Refused, false)),
            ExitFallback::FailClosed => {
                Resolution::Local(wire::encode_empty_response(query, ResponseCode::ServFail, false))
            }
            ExitFallback::Forward(nameservers) => {
                Resolution::Forward { zone: "__exit__".to_string(), nameservers: nameservers.clone() }
            }
        }
    }
}

enum Resolution {
    Local(Vec<u8>),
    Forward { zone: String, nameservers: Vec<SocketAddrV4> },
}

fn strip_domain_suffix<'a>(qname: &'a str, domain: &str) -> Option<&'a str> {
    let prefix_len = qname.len().checked_sub(domain.len() + 1)?;
    (qname.as_bytes().get(prefix_len) == Some(&b'.') && qname.ends_with(domain)).then(|| &qname[..prefix_len])
}

#[derive(Clone, Copy, Default)]
struct UpstreamState {
    failures: u32,
    cooldown_until: Option<Instant>,
}

struct HealthTracker {
    states: Mutex<HashMap<SocketAddrV4, UpstreamState>>,
    cooldown: Duration,
}

impl HealthTracker {
    fn new(cooldown: Duration) -> Self {
        Self { states: Mutex::new(HashMap::new()), cooldown }
    }

    fn select_candidates(&self, nameservers: &[SocketAddrV4], now: Instant) -> Vec<SocketAddrV4> {
        let states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        let mut eligible: Vec<_> = nameservers
            .iter()
            .enumerate()
            .filter_map(|(idx, &ns)| {
                let s = states.get(&ns).copied().unwrap_or_default();
                s.cooldown_until.is_none_or(|until| now >= until).then_some((s.failures, idx, ns))
            })
            .collect();
        eligible.sort_by_key(|&(failures, idx, _)| (failures, idx));
        eligible.into_iter().map(|(_, _, ns)| ns).collect()
    }

    fn record_success(&self, addr: SocketAddrV4) {
        self.states.lock().unwrap_or_else(PoisonError::into_inner).remove(&addr);
    }

    fn record_failure(&self, addr: SocketAddrV4, now: Instant) {
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = states.entry(addr).or_default();
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= FAILURE_THRESHOLD {
            entry.cooldown_until = Some(now + self.cooldown);
        }
    }

    fn prune(&self, table: &DnsTable) {
        let mut active: HashSet<SocketAddrV4> =
            table.rules.iter().flat_map(|r| r.nameservers.iter().copied()).collect();
        if let ExitFallback::Forward(upstreams) = &table.exit {
            active.extend(upstreams.iter().copied());
        }
        self.states.lock().unwrap_or_else(PoisonError::into_inner).retain(|addr, _| active.contains(addr));
    }
}

struct InFlightLimiter(Mutex<(usize, HashMap<String, usize>)>);

impl InFlightLimiter {
    fn try_acquire(self: &Arc<Self>, zone: String) -> Option<InFlightGuard> {
        let mut st = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let zone_limit = if zone == "__exit__" { MAX_IN_FLIGHT } else { MAX_IN_FLIGHT_PER_ZONE };
        if st.0 >= MAX_IN_FLIGHT || st.1.get(&zone).copied().unwrap_or(0) >= zone_limit {
            return None;
        }
        st.0 += 1;
        *st.1.entry(zone.clone()).or_insert(0) += 1;
        Some(InFlightGuard(Arc::clone(self), zone))
    }
}

struct InFlightGuard(Arc<InFlightLimiter>, String);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut st = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        st.0 = st.0.saturating_sub(1);
        if let Some(count) = st.1.get_mut(&self.1) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                st.1.remove(&self.1);
            }
        }
    }
}

struct ForwardContext {
    listen_sock: Arc<UdpSocket>,
    health: Arc<HealthTracker>,
    stop: Arc<AtomicBool>,
    in_flight: Arc<InFlightLimiter>,
    upstream_timeout: Duration,
}

fn bind_first(addrs: &[SocketAddrV4]) -> io::Result<(UdpSocket, SocketAddrV4)> {
    let mut last_err = io::Error::new(io::ErrorKind::InvalidInput, "no listen addresses provided");
    for &addr in addrs {
        match UdpSocket::bind(addr) {
            Ok(sock) => match sock.local_addr()? {
                SocketAddr::V4(v4) => return Ok((sock, v4)),
                SocketAddr::V6(_) => return Err(io::Error::other("unexpected IPv6 socket bound for IPv4 address")),
            },
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Running local UDP split-DNS resolver.
pub struct DnsServer {
    addr: SocketAddrV4,
    table: Arc<RwLock<DnsTable>>,
    health: Arc<HealthTracker>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DnsServer {
    /// Starts the local UDP DNS server on the first bindable address in `preferred_addrs`.
    pub fn start(preferred_addrs: &[SocketAddrV4], table: DnsTable) -> Result<Self> {
        Self::start_with_options(preferred_addrs, table, UPSTREAM_TIMEOUT, UPSTREAM_COOLDOWN)
    }

    fn start_with_options(
        preferred_addrs: &[SocketAddrV4],
        table: DnsTable,
        upstream_timeout: Duration,
        cooldown: Duration,
    ) -> Result<Self> {
        let (sock, addr) = bind_first(preferred_addrs).map_err(Error::io("binding local DNS resolver socket"))?;
        sock.set_read_timeout(Some(LISTENER_POLL)).map_err(Error::io("configuring local DNS socket timeout"))?;

        let shared_table = Arc::new(RwLock::new(table));
        let health = Arc::new(HealthTracker::new(cooldown));
        let stop = Arc::new(AtomicBool::new(false));
        let ctx = Arc::new(ForwardContext {
            listen_sock: Arc::new(sock),
            health: Arc::clone(&health),
            stop: Arc::clone(&stop),
            in_flight: Arc::new(InFlightLimiter(Mutex::default())),
            upstream_timeout,
        });
        let table_ref = Arc::clone(&shared_table);
        let thread = thread::Builder::new()
            .name("warren-dns".into())
            .spawn(move || serve_loop(&table_ref, &ctx))
            .map_err(Error::io("starting local DNS resolver thread"))?;
        Ok(Self { addr, table: shared_table, health, stop, thread: Some(thread) })
    }

    /// Returns the local IPv4 socket address this resolver is listening on.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddrV4 {
        self.addr
    }

    /// Updates the live DNS table in-place without rebinding the UDP socket.
    pub fn update_table(&self, table: DnsTable) {
        self.health.prune(&table);
        *self.table.write().unwrap_or_else(PoisonError::into_inner) = table;
    }
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(wake) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            let _ = wake.send_to(&[0], self.addr);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn serve_loop(table: &RwLock<DnsTable>, ctx: &Arc<ForwardContext>) {
    let mut buf = [0u8; MAX_UDP_PACKET];
    while !ctx.stop.load(Ordering::Acquire) {
        let (len, peer) = match ctx.listen_sock.recv_from(&mut buf) {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) if ctx.stop.load(Ordering::Acquire) => break,
            Err(e) => {
                crate::log!(Debug, "local DNS socket read error", error = e);
                continue;
            }
        };
        if ctx.stop.load(Ordering::Acquire) {
            break;
        }
        let packet = &buf[..len];
        match wire::parse_query(packet) {
            ParseResult::Ignore => {}
            ParseResult::FormErr { id, rd } => {
                let _ = ctx.listen_sock.send_to(&wire::encode_formerr(id, rd), peer);
            }
            ParseResult::Query(query) => match table.read().unwrap_or_else(PoisonError::into_inner).resolve(&query) {
                Resolution::Local(reply) => {
                    let _ = ctx.listen_sock.send_to(&reply, peer);
                }
                Resolution::Forward { zone, nameservers } => {
                    let servfail = wire::encode_empty_response(&query, ResponseCode::ServFail, false);
                    let candidates = ctx.health.select_candidates(&nameservers, Instant::now());
                    let Some(slot) = (!candidates.is_empty()).then(|| ctx.in_flight.try_acquire(zone)).flatten() else {
                        let _ = ctx.listen_sock.send_to(&servfail, peer);
                        continue;
                    };
                    let (fwd_ctx, raw_query, fallback) = (Arc::clone(ctx), packet.to_vec(), servfail.clone());
                    if thread::Builder::new()
                        .name("warren-dns-fwd".into())
                        .spawn(move || {
                            let _slot = slot;
                            forward_to_upstream(&fwd_ctx, peer, &raw_query, &servfail, &candidates);
                        })
                        .is_err()
                    {
                        let _ = ctx.listen_sock.send_to(&fallback, peer);
                    }
                }
            },
        }
    }
}

fn forward_to_upstream(
    ctx: &ForwardContext,
    peer: SocketAddr,
    raw_query: &[u8],
    servfail: &[u8],
    candidates: &[SocketAddrV4],
) {
    let mut reply_buf = [0u8; MAX_UDP_PACKET];
    for &ns in candidates {
        if ctx.stop.load(Ordering::Acquire) {
            return;
        }
        let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else { continue };
        let _ = sock.set_write_timeout(Some(Duration::from_millis(500)));
        if sock.connect(ns).is_err() || sock.send(raw_query).is_err() {
            ctx.health.record_failure(ns, Instant::now());
            continue;
        }
        let deadline = Instant::now() + ctx.upstream_timeout;
        loop {
            if ctx.stop.load(Ordering::Relaxed) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                ctx.health.record_failure(ns, Instant::now());
                break;
            }
            let _ = sock.set_read_timeout(Some(remaining.min(LISTENER_POLL)));
            match sock.recv(&mut reply_buf) {
                Ok(n) if wire::is_valid_upstream_reply(raw_query, &reply_buf[..n]) => {
                    ctx.health.record_success(ns);
                    let _ = ctx.listen_sock.send_to(&reply_buf[..n], peer);
                    return;
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) && Instant::now() < deadline => {}
                Err(_) => {
                    ctx.health.record_failure(ns, Instant::now());
                    break;
                }
            }
        }
    }
    let _ = ctx.listen_sock.send_to(servfail, peer);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire::{TYPE_AAAA, encode_query};
    use warren_proto::DnsHost;

    fn send_dns(server: SocketAddrV4, id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sock.send_to(&encode_query(id, name, qtype), server).unwrap();
        let mut buf = [0u8; MAX_UDP_PACKET];
        let n = sock.recv(&mut buf).unwrap();
        buf[..n].to_vec()
    }

    fn rcode(resp: &[u8]) -> u8 {
        resp[3] & 0x0F
    }

    fn ancount(resp: &[u8]) -> u16 {
        u16::from_be_bytes([resp[6], resp[7]])
    }

    fn last_a_record(resp: &[u8]) -> Option<Ipv4Addr> {
        let n = resp.len();
        (ancount(resp) > 0 && n >= 4).then(|| Ipv4Addr::new(resp[n - 4], resp[n - 3], resp[n - 2], resp[n - 1]))
    }

    fn rule(domain: &str, ns: SocketAddrV4) -> DnsRule {
        DnsRule { domain: domain.into(), nameservers: vec![ns], label: domain.into() }
    }

    struct MockDns {
        addr: SocketAddrV4,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockDns {
        fn start(records: &[(&'static str, Ipv4Addr)]) -> Self {
            let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            let SocketAddr::V4(addr) = sock.local_addr().unwrap() else { unreachable!() };
            let map: HashMap<String, Ipv4Addr> = records.iter().map(|&(k, v)| (k.to_string(), v)).collect();
            let stop = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                let mut buf = [0u8; MAX_UDP_PACKET];
                while !flag.load(Ordering::Acquire) {
                    let Ok((n, peer)) = sock.recv_from(&mut buf) else { continue };
                    if let ParseResult::Query(q) = wire::parse_query(&buf[..n]) {
                        let resp = match map.get(&q.qname) {
                            Some(&ip) if q.qtype == TYPE_A || q.qtype == TYPE_ANY => {
                                wire::encode_a_response(&q, ip, 30)
                            }
                            Some(_) => wire::encode_empty_response(&q, ResponseCode::NoError, true),
                            None => wire::encode_empty_response(&q, ResponseCode::NxDomain, true),
                        };
                        let _ = sock.send_to(&resp, peer);
                    }
                }
            });
            Self { addr, stop, handle: Some(handle) }
        }
    }

    impl Drop for MockDns {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Ok(w) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
                let _ = w.send_to(&[0], self.addr);
            }
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    #[test]
    fn internal_records_nodata_nxdomain_refused_and_live_update() {
        let cfg = DnsConfig {
            domain: Some("warren.internal".into()),
            rules: Vec::new(),
            hosts: vec![DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 2) }],
        };
        let srv = DnsServer::start(
            &[SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)],
            DnsTable::from_config(&cfg, &ExitDnsMode::Off),
        )
        .unwrap();
        let addr = srv.local_addr();

        let r = send_dns(addr, 1, "nas.warren.internal", TYPE_A);
        assert_eq!(
            (rcode(&r), ancount(&r), last_a_record(&r)),
            (ResponseCode::NoError as u8, 1, Some(Ipv4Addr::new(10, 77, 0, 2)))
        );
        for (id, name, qtype, rc, ans) in [
            (2, "nas.warren.internal", TYPE_AAAA, ResponseCode::NoError as u8, 0),
            (3, "warren.internal", TYPE_A, ResponseCode::NoError as u8, 0),
            (4, "missing.warren.internal", TYPE_A, ResponseCode::NxDomain as u8, 0),
            (5, "sub.nas.warren.internal", TYPE_A, ResponseCode::NxDomain as u8, 0),
            (6, "example.com", TYPE_A, ResponseCode::Refused as u8, 0),
        ] {
            let r = send_dns(addr, id, name, qtype);
            assert_eq!((rcode(&r), ancount(&r)), (rc, ans));
        }

        srv.update_table(DnsTable::from_config(
            &DnsConfig {
                domain: Some("warren.internal".into()),
                rules: Vec::new(),
                hosts: vec![DnsHost { name: "laptop".into(), address: Ipv4Addr::new(10, 77, 0, 9) }],
            },
            &ExitDnsMode::Off,
        ));
        assert_eq!(srv.local_addr(), addr);
        assert_eq!(
            last_a_record(&send_dns(addr, 7, "laptop.warren.internal", TYPE_A)),
            Some(Ipv4Addr::new(10, 77, 0, 9))
        );
        assert_eq!(rcode(&send_dns(addr, 8, "nas.warren.internal", TYPE_A)), ResponseCode::NxDomain as u8);
    }

    #[test]
    fn simultaneous_split_dns_zones_and_longest_suffix_match() {
        let dns1 = MockDns::start(&[
            ("app.corp1.local", Ipv4Addr::new(10, 50, 0, 10)),
            ("api.sub.corp1.local", Ipv4Addr::new(10, 50, 0, 99)),
        ]);
        let dns_sub = MockDns::start(&[("api.sub.corp1.local", Ipv4Addr::new(10, 55, 0, 55))]);
        let dns2 = MockDns::start(&[("db.corp2.local", Ipv4Addr::new(10, 60, 0, 20))]);
        let cfg = DnsConfig {
            domain: Some("warren.internal".into()),
            rules: vec![
                rule("corp1.local", dns1.addr),
                rule("sub.corp1.local", dns_sub.addr),
                rule("corp2.local", dns2.addr),
            ],
            hosts: vec![DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 2) }],
        };
        let srv = DnsServer::start(
            &[SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)],
            DnsTable::from_config(&cfg, &ExitDnsMode::Off),
        )
        .unwrap();
        let addr = srv.local_addr();
        assert_eq!(last_a_record(&send_dns(addr, 10, "app.corp1.local", TYPE_A)), Some(Ipv4Addr::new(10, 50, 0, 10)));
        assert_eq!(last_a_record(&send_dns(addr, 11, "db.corp2.local", TYPE_A)), Some(Ipv4Addr::new(10, 60, 0, 20)));
        assert_eq!(
            last_a_record(&send_dns(addr, 12, "api.sub.corp1.local", TYPE_A)),
            Some(Ipv4Addr::new(10, 55, 0, 55))
        );
    }

    #[test]
    fn dead_upstream_circuit_breaker_and_zone_isolation() {
        let blackhole = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(dead_addr) = blackhole.local_addr().unwrap() else { unreachable!() };
        let healthy = MockDns::start(&[("db.corp2.local", Ipv4Addr::new(10, 60, 0, 20))]);
        let cfg = DnsConfig {
            domain: Some("warren.internal".into()),
            rules: vec![rule("corp1.local", dead_addr), rule("corp2.local", healthy.addr)],
            hosts: vec![DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 2) }],
        };
        let srv = DnsServer::start_with_options(
            &[SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)],
            DnsTable::from_config(&cfg, &ExitDnsMode::Off),
            Duration::from_millis(250),
            Duration::from_secs(5),
        )
        .unwrap();
        let addr = srv.local_addr();

        // Dead upstream does not stall healthy & internal zones, and enters cooldown after 3 failures.
        let dead_thread = thread::spawn(move || send_dns(addr, 100, "app.corp1.local", TYPE_A));
        thread::sleep(Duration::from_millis(20));
        let start = Instant::now();
        assert_eq!(last_a_record(&send_dns(addr, 101, "db.corp2.local", TYPE_A)), Some(Ipv4Addr::new(10, 60, 0, 20)));
        assert_eq!(
            last_a_record(&send_dns(addr, 102, "nas.warren.internal", TYPE_A)),
            Some(Ipv4Addr::new(10, 77, 0, 2))
        );
        assert!(start.elapsed() < Duration::from_millis(100));
        assert_eq!(rcode(&dead_thread.join().unwrap()), ResponseCode::ServFail as u8);
        assert_eq!(rcode(&send_dns(addr, 103, "app.corp1.local", TYPE_A)), ResponseCode::ServFail as u8);
        assert_eq!(rcode(&send_dns(addr, 104, "app.corp1.local", TYPE_A)), ResponseCode::ServFail as u8);
        let fast_start = Instant::now();
        assert_eq!(rcode(&send_dns(addr, 105, "app.corp1.local", TYPE_A)), ResponseCode::ServFail as u8);
        assert!(fast_start.elapsed() < Duration::from_millis(50));

        // Burst of 40 queries on a dead zone cannot starve a healthy zone.
        let srv2 = DnsServer::start_with_options(
            &[SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)],
            DnsTable::from_config(
                &DnsConfig {
                    domain: None,
                    rules: vec![rule("dead.local", dead_addr), rule("corp2.local", healthy.addr)],
                    hosts: Vec::new(),
                },
                &ExitDnsMode::Off,
            ),
            Duration::from_millis(400),
            Duration::from_secs(5),
        )
        .unwrap();
        let addr2 = srv2.local_addr();
        let burst: Vec<_> =
            (0u16..40).map(|i| thread::spawn(move || send_dns(addr2, 1000 + i, "slow.dead.local", TYPE_A))).collect();
        thread::sleep(Duration::from_millis(40));
        for i in 0u16..8 {
            let r = send_dns(addr2, 2000 + i, "db.corp2.local", TYPE_A);
            assert_eq!(
                (rcode(&r), last_a_record(&r)),
                (ResponseCode::NoError as u8, Some(Ipv4Addr::new(10, 60, 0, 20)))
            );
        }
        for h in burst {
            assert_eq!(rcode(&h.join().unwrap()), ResponseCode::ServFail as u8);
        }
    }

    #[test]
    fn exit_dns_forwards_catch_all_and_fail_closed_returns_servfail() {
        let split = MockDns::start(&[("app.corp.local", Ipv4Addr::new(10, 50, 0, 5))]);
        let exit_up = MockDns::start(&[("example.com", Ipv4Addr::new(93, 184, 216, 34))]);
        let cfg = DnsConfig {
            domain: Some("warren.internal".into()),
            rules: vec![rule("corp.local", split.addr)],
            hosts: vec![DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 2) }],
        };
        let mut table = DnsTable::from_config(&cfg, &ExitDnsMode::Off);
        table.exit = ExitFallback::Forward(vec![exit_up.addr]);
        let srv = DnsServer::start(&[SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)], table).unwrap();
        let addr = srv.local_addr();

        assert_eq!(last_a_record(&send_dns(addr, 1, "nas.warren.internal", TYPE_A)), Some(Ipv4Addr::new(10, 77, 0, 2)));
        assert_eq!(last_a_record(&send_dns(addr, 2, "app.corp.local", TYPE_A)), Some(Ipv4Addr::new(10, 50, 0, 5)));
        assert_eq!(last_a_record(&send_dns(addr, 3, "example.com", TYPE_A)), Some(Ipv4Addr::new(93, 184, 216, 34)));

        // FailClosed keeps local/split working while returning SERVFAIL for internet queries.
        srv.update_table(DnsTable::from_config(&cfg, &ExitDnsMode::FailClosed));
        assert_eq!(last_a_record(&send_dns(addr, 4, "nas.warren.internal", TYPE_A)), Some(Ipv4Addr::new(10, 77, 0, 2)));
        assert_eq!(last_a_record(&send_dns(addr, 5, "app.corp.local", TYPE_A)), Some(Ipv4Addr::new(10, 50, 0, 5)));
        assert_eq!(rcode(&send_dns(addr, 6, "example.com", TYPE_A)), ResponseCode::ServFail as u8);

        // Active with empty split config still resolves public queries on port 53 upstreams.
        let active_table =
            DnsTable::from_config(&DnsConfig::default(), &ExitDnsMode::Active(vec![Ipv4Addr::new(1, 1, 1, 1)]));
        assert_eq!(active_table.exit, ExitFallback::Forward(vec![SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)]));
    }
}
