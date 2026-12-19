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
/// Consecutive upstream failures before entering cooldown.
const FAILURE_THRESHOLD: u32 = 3;
/// Cooldown duration after hitting [`FAILURE_THRESHOLD`].
const UPSTREAM_COOLDOWN: Duration = Duration::from_secs(10);
/// Maximum concurrent in-flight upstream forwarding threads across all zones.
const MAX_IN_FLIGHT: usize = 32;
/// Maximum concurrent in-flight upstream forwarding threads per rule zone.
const MAX_IN_FLIGHT_PER_ZONE: usize = 8;
/// Maximum UDP DNS payload size accepted (supports EDNS0).
const MAX_UDP_PACKET: usize = 4096;
/// Listener poll slice so shutdown is noticed even if a wake packet is lost.
const LISTENER_POLL: Duration = Duration::from_millis(200);

/// Live DNS routing table served by [`DnsServer`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsTable {
    /// Internal device naming domain (e.g. `warren.internal`).
    pub domain: Option<String>,
    /// Single-label device names mapped to overlay IPv4 addresses.
    pub hosts: HashMap<String, Ipv4Addr>,
    /// Split DNS forwarding rules sorted longest-domain-first for suffix matching.
    pub rules: Vec<DnsRule>,
}

impl DnsTable {
    /// Builds a routing table from a validated server [`DnsConfig`].
    #[must_use]
    pub fn from_config(cfg: &DnsConfig) -> Self {
        let hosts = cfg.hosts.iter().map(|h| (h.name.clone(), h.address)).collect();
        let mut rules = cfg.rules.clone();
        rules.sort_by(|a, b| {
            Reverse(a.domain.len()).cmp(&Reverse(b.domain.len())).then_with(|| a.domain.cmp(&b.domain))
        });
        Self { domain: cfg.domain.clone(), hosts, rules }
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
                    let is_a_query = (query.qclass == CLASS_IN || query.qclass == CLASS_ANY)
                        && (query.qtype == TYPE_A || query.qtype == TYPE_ANY);
                    let packet = if is_a_query {
                        wire::encode_a_response(query, ip, INTERNAL_TTL)
                    } else {
                        wire::encode_empty_response(query, ResponseCode::NoError, true)
                    };
                    return Resolution::Local(packet);
                }
                return Resolution::Local(wire::encode_empty_response(query, ResponseCode::NxDomain, true));
            }
        }
        for rule in &self.rules {
            if matches_zone(&query.qname, &rule.domain) {
                return Resolution::Forward { zone: rule.domain.clone(), nameservers: rule.nameservers.clone() };
            }
        }
        Resolution::Local(wire::encode_empty_response(query, ResponseCode::Refused, false))
    }
}

enum Resolution {
    Local(Vec<u8>),
    Forward { zone: String, nameservers: Vec<SocketAddrV4> },
}

fn strip_domain_suffix<'a>(qname: &'a str, domain: &str) -> Option<&'a str> {
    let prefix_len = qname.len().checked_sub(domain.len() + 1)?;
    if qname.as_bytes().get(prefix_len) == Some(&b'.') && qname.ends_with(domain) {
        Some(&qname[..prefix_len])
    } else {
        None
    }
}

fn matches_zone(qname: &str, zone: &str) -> bool {
    qname == zone || strip_domain_suffix(qname, zone).is_some()
}

#[derive(Clone, Copy, Debug, Default)]
struct UpstreamState {
    consecutive_failures: u32,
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

    /// Returns eligible nameservers (not in cooldown), ordered healthiest-first.
    fn select_candidates(&self, nameservers: &[SocketAddrV4], now: Instant) -> Vec<SocketAddrV4> {
        let states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        let mut eligible: Vec<(u32, usize, SocketAddrV4)> = nameservers
            .iter()
            .enumerate()
            .filter_map(|(idx, &ns)| {
                let state = states.get(&ns).copied().unwrap_or_default();
                if state.cooldown_until.is_some_and(|until| now < until) {
                    None
                } else {
                    Some((state.consecutive_failures, idx, ns))
                }
            })
            .collect();
        eligible.sort_by_key(|&(failures, idx, _)| (failures, idx));
        eligible.into_iter().map(|(_, _, ns)| ns).collect()
    }

    fn record_success(&self, addr: SocketAddrV4) {
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        states.remove(&addr);
    }

    fn record_failure(&self, addr: SocketAddrV4, now: Instant) {
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = states.entry(addr).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= FAILURE_THRESHOLD {
            entry.cooldown_until = Some(now + self.cooldown);
        }
    }

    fn prune(&self, rules: &[DnsRule]) {
        let active: HashSet<SocketAddrV4> = rules.iter().flat_map(|r| r.nameservers.iter().copied()).collect();
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        states.retain(|addr, _| active.contains(addr));
    }
}

#[derive(Default)]
struct InFlightState {
    total: usize,
    per_zone: HashMap<String, usize>,
}

struct InFlightLimiter {
    state: Mutex<InFlightState>,
}

impl InFlightLimiter {
    fn new() -> Self {
        Self { state: Mutex::new(InFlightState::default()) }
    }

    fn try_acquire(self: &Arc<Self>, zone: String) -> Option<InFlightGuard> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.total >= MAX_IN_FLIGHT {
            return None;
        }
        if state.per_zone.get(&zone).copied().unwrap_or(0) >= MAX_IN_FLIGHT_PER_ZONE {
            return None;
        }
        state.total += 1;
        *state.per_zone.entry(zone.clone()).or_insert(0) += 1;
        Some(InFlightGuard { limiter: Arc::clone(self), zone })
    }
}

struct InFlightGuard {
    limiter: Arc<InFlightLimiter>,
    zone: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut state = self.limiter.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.total = state.total.saturating_sub(1);
        if let Some(count) = state.per_zone.get_mut(&self.zone) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_zone.remove(&self.zone);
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
            Ok(sock) => {
                let bound = match sock.local_addr()? {
                    SocketAddr::V4(v4) => v4,
                    SocketAddr::V6(_) => {
                        return Err(io::Error::other("unexpected IPv6 socket bound for IPv4 address"));
                    }
                };
                return Ok((sock, bound));
            }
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
        let (sock, bound) = bind_first(preferred_addrs).map_err(Error::io("binding local DNS resolver socket"))?;
        sock.set_read_timeout(Some(LISTENER_POLL)).map_err(Error::io("configuring local DNS socket timeout"))?;

        let listen_sock = Arc::new(sock);
        let shared_table = Arc::new(RwLock::new(table));
        let health = Arc::new(HealthTracker::new(cooldown));
        let stop = Arc::new(AtomicBool::new(false));
        let ctx = Arc::new(ForwardContext {
            listen_sock: Arc::clone(&listen_sock),
            health: Arc::clone(&health),
            stop: Arc::clone(&stop),
            in_flight: Arc::new(InFlightLimiter::new()),
            upstream_timeout,
        });

        let table_for_thread = Arc::clone(&shared_table);
        let thread = thread::Builder::new()
            .name("warren-dns".into())
            .spawn(move || serve_loop(&table_for_thread, &ctx))
            .map_err(Error::io("starting local DNS resolver thread"))?;

        Ok(Self { addr: bound, table: shared_table, health, stop, thread: Some(thread) })
    }

    /// Returns the local IPv4 socket address this resolver is listening on.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddrV4 {
        self.addr
    }

    /// Updates the live DNS table in-place without rebinding the UDP socket.
    pub fn update_table(&self, table: DnsTable) {
        self.health.prune(&table.rules);
        let mut guard = self.table.write().unwrap_or_else(PoisonError::into_inner);
        *guard = table;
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
            ParseResult::Query(query) => {
                let resolution = {
                    let guard = table.read().unwrap_or_else(PoisonError::into_inner);
                    guard.resolve(&query)
                };
                match resolution {
                    Resolution::Local(reply) => {
                        let _ = ctx.listen_sock.send_to(&reply, peer);
                    }
                    Resolution::Forward { zone, nameservers } => {
                        dispatch_forward(ctx, peer, packet.to_vec(), &query, zone, &nameservers);
                    }
                }
            }
        }
    }
}

fn dispatch_forward(
    ctx: &Arc<ForwardContext>,
    peer: SocketAddr,
    raw_query: Vec<u8>,
    query: &DnsQuery,
    zone: String,
    nameservers: &[SocketAddrV4],
) {
    let servfail = wire::encode_empty_response(query, ResponseCode::ServFail, false);
    let candidates = ctx.health.select_candidates(nameservers, Instant::now());
    if candidates.is_empty() {
        let _ = ctx.listen_sock.send_to(&servfail, peer);
        return;
    }
    let Some(slot) = ctx.in_flight.try_acquire(zone) else {
        let _ = ctx.listen_sock.send_to(&servfail, peer);
        return;
    };
    let fwd_ctx = Arc::clone(ctx);
    let fallback = servfail.clone();
    let spawned = thread::Builder::new().name("warren-dns-fwd".into()).spawn(move || {
        let _slot = slot;
        forward_to_upstream(&fwd_ctx, peer, &raw_query, &servfail, &candidates);
    });
    if spawned.is_err() {
        let _ = ctx.listen_sock.send_to(&fallback, peer);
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
        let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
            continue;
        };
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
                    ) =>
                {
                    if Instant::now() >= deadline {
                        ctx.health.record_failure(ns, Instant::now());
                        break;
                    }
                }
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
        let req = encode_query(id, name, qtype);
        sock.send_to(&req, server).unwrap();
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
        if ancount(resp) == 0 || resp.len() < 4 {
            return None;
        }
        let n = resp.len();
        Some(Ipv4Addr::new(resp[n - 4], resp[n - 3], resp[n - 2], resp[n - 1]))
    }

    struct MockDns {
        addr: SocketAddrV4,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockDns {
        fn start(records: Vec<(&'static str, Ipv4Addr)>) -> Self {
            let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            let SocketAddr::V4(addr) = sock.local_addr().unwrap() else {
                panic!("expected IPv4");
            };
            let map: HashMap<String, Ipv4Addr> = records.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                let mut buf = [0u8; MAX_UDP_PACKET];
                while !stop_flag.load(Ordering::Acquire) {
                    let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                        continue;
                    };
                    if let ParseResult::Query(q) = wire::parse_query(&buf[..n]) {
                        let resp = if let Some(&ip) = map.get(&q.qname) {
                            if q.qtype == TYPE_A || q.qtype == TYPE_ANY {
                                wire::encode_a_response(&q, ip, 30)
                            } else {
                                wire::encode_empty_response(&q, ResponseCode::NoError, true)
                            }
                        } else {
                            wire::encode_empty_response(&q, ResponseCode::NxDomain, true)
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
        let srv = DnsServer::start(&[SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)], DnsTable::from_config(&cfg)).unwrap();
        let addr = srv.local_addr();

        // Known internal host A -> 10.77.0.2.
        let r = send_dns(addr, 1, "nas.warren.internal", TYPE_A);
        assert_eq!(rcode(&r), ResponseCode::NoError as u8);
        assert_eq!(ancount(&r), 1);
        assert_eq!(last_a_record(&r), Some(Ipv4Addr::new(10, 77, 0, 2)));

        // Known internal host AAAA -> NODATA (NOERROR, 0 answers), NOT NXDOMAIN.
        let r = send_dns(addr, 2, "nas.warren.internal", TYPE_AAAA);
        assert_eq!(rcode(&r), ResponseCode::NoError as u8);
        assert_eq!(ancount(&r), 0);

        // Apex domain -> NODATA.
        let r = send_dns(addr, 3, "warren.internal", TYPE_A);
        assert_eq!(rcode(&r), ResponseCode::NoError as u8);
        assert_eq!(ancount(&r), 0);

        // Unknown host under internal domain -> NXDOMAIN.
        let r = send_dns(addr, 4, "missing.warren.internal", TYPE_A);
        assert_eq!(rcode(&r), ResponseCode::NxDomain as u8);

        // Multi-label under internal domain -> NXDOMAIN.
        let r = send_dns(addr, 5, "sub.nas.warren.internal", TYPE_A);
        assert_eq!(rcode(&r), ResponseCode::NxDomain as u8);

        // Unmatched public domain -> REFUSED.
        let r = send_dns(addr, 6, "example.com", TYPE_A);
        assert_eq!(rcode(&r), ResponseCode::Refused as u8);

        // Live table update without restarting socket.
        let updated = DnsConfig {
            domain: Some("warren.internal".into()),
            rules: Vec::new(),
            hosts: vec![DnsHost { name: "laptop".into(), address: Ipv4Addr::new(10, 77, 0, 9) }],
        };
        srv.update_table(DnsTable::from_config(&updated));
        assert_eq!(srv.local_addr(), addr);
        let r = send_dns(addr, 7, "laptop.warren.internal", TYPE_A);
        assert_eq!(last_a_record(&r), Some(Ipv4Addr::new(10, 77, 0, 9)));
        let r = send_dns(addr, 8, "nas.warren.internal", TYPE_A);
        assert_eq!(rcode(&r), ResponseCode::NxDomain as u8);
    }

    #[test]
    fn simultaneous_split_dns_zones_and_longest_suffix_match() {
        let dns1 = MockDns::start(vec![
            ("app.corp1.local", Ipv4Addr::new(10, 50, 0, 10)),
            ("api.sub.corp1.local", Ipv4Addr::new(10, 50, 0, 99)),
        ]);
        let dns_sub = MockDns::start(vec![("api.sub.corp1.local", Ipv4Addr::new(10, 55, 0, 55))]);
        let dns2 = MockDns::start(vec![("db.corp2.local", Ipv4Addr::new(10, 60, 0, 20))]);

        let cfg = DnsConfig {
            domain: Some("warren.internal".into()),
            rules: vec![
                DnsRule { domain: "corp1.local".into(), nameservers: vec![dns1.addr], label: "Corp1".into() },
                DnsRule { domain: "sub.corp1.local".into(), nameservers: vec![dns_sub.addr], label: "Sub".into() },
                DnsRule { domain: "corp2.local".into(), nameservers: vec![dns2.addr], label: "Corp2".into() },
            ],
            hosts: vec![DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 2) }],
        };
        let srv = DnsServer::start(&[SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)], DnsTable::from_config(&cfg)).unwrap();
        let addr = srv.local_addr();

        let r1 = send_dns(addr, 10, "app.corp1.local", TYPE_A);
        assert_eq!(last_a_record(&r1), Some(Ipv4Addr::new(10, 50, 0, 10)));

        let r2 = send_dns(addr, 11, "db.corp2.local", TYPE_A);
        assert_eq!(last_a_record(&r2), Some(Ipv4Addr::new(10, 60, 0, 20)));

        // Longest-suffix match picks sub.corp1.local over corp1.local.
        let r_sub = send_dns(addr, 12, "api.sub.corp1.local", TYPE_A);
        assert_eq!(last_a_record(&r_sub), Some(Ipv4Addr::new(10, 55, 0, 55)));
    }

    #[test]
    fn dead_upstream_does_not_stall_healthy_zones_and_triggers_circuit_breaker() {
        // Silent UDP socket that never replies (simulates blackholed gateway).
        let blackhole = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(dead_addr) = blackhole.local_addr().unwrap() else {
            panic!("expected IPv4");
        };
        let dns2 = MockDns::start(vec![("db.corp2.local", Ipv4Addr::new(10, 60, 0, 20))]);

        let cfg = DnsConfig {
            domain: Some("warren.internal".into()),
            rules: vec![
                DnsRule { domain: "corp1.local".into(), nameservers: vec![dead_addr], label: "Dead".into() },
                DnsRule { domain: "corp2.local".into(), nameservers: vec![dns2.addr], label: "Healthy".into() },
            ],
            hosts: vec![DnsHost { name: "nas".into(), address: Ipv4Addr::new(10, 77, 0, 2) }],
        };
        let srv = DnsServer::start_with_options(
            &[SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)],
            DnsTable::from_config(&cfg),
            Duration::from_millis(250),
            Duration::from_secs(5),
        )
        .unwrap();
        let addr = srv.local_addr();

        // Fire an async query at the dead zone while simultaneously querying healthy & internal zones.
        let dead_thread = thread::spawn(move || send_dns(addr, 100, "app.corp1.local", TYPE_A));
        thread::sleep(Duration::from_millis(20));

        let start = Instant::now();
        let healthy = send_dns(addr, 101, "db.corp2.local", TYPE_A);
        let internal = send_dns(addr, 102, "nas.warren.internal", TYPE_A);
        assert!(start.elapsed() < Duration::from_millis(100), "healthy zones stalled: {:?}", start.elapsed());
        assert_eq!(last_a_record(&healthy), Some(Ipv4Addr::new(10, 60, 0, 20)));
        assert_eq!(last_a_record(&internal), Some(Ipv4Addr::new(10, 77, 0, 2)));

        let r1 = dead_thread.join().unwrap();
        assert_eq!(rcode(&r1), ResponseCode::ServFail as u8);

        // Two more failures reach FAILURE_THRESHOLD (3) and enter cooldown.
        assert_eq!(rcode(&send_dns(addr, 103, "app.corp1.local", TYPE_A)), ResponseCode::ServFail as u8);
        assert_eq!(rcode(&send_dns(addr, 104, "app.corp1.local", TYPE_A)), ResponseCode::ServFail as u8);

        // Fourth query must fail fast (< 50 ms) due to cooldown without waiting for the 250 ms timeout.
        let fast_start = Instant::now();
        let fast = send_dns(addr, 105, "app.corp1.local", TYPE_A);
        assert_eq!(rcode(&fast), ResponseCode::ServFail as u8);
        assert!(
            fast_start.elapsed() < Duration::from_millis(50),
            "cooldown did not fail fast: {:?}",
            fast_start.elapsed()
        );
    }

    #[test]
    fn dead_zone_burst_cannot_starve_healthy_zone() {
        let blackhole = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(dead_addr) = blackhole.local_addr().unwrap() else {
            panic!("expected IPv4");
        };
        let healthy_dns = MockDns::start(vec![("api.healthy.local", Ipv4Addr::new(10, 88, 0, 42))]);

        let cfg = DnsConfig {
            domain: None,
            rules: vec![
                DnsRule { domain: "dead.local".into(), nameservers: vec![dead_addr], label: "Dead".into() },
                DnsRule {
                    domain: "healthy.local".into(),
                    nameservers: vec![healthy_dns.addr],
                    label: "Healthy".into(),
                },
            ],
            hosts: Vec::new(),
        };
        let srv = DnsServer::start_with_options(
            &[SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)],
            DnsTable::from_config(&cfg),
            Duration::from_millis(400),
            Duration::from_secs(5),
        )
        .unwrap();
        let addr = srv.local_addr();

        // Flood the dead zone with 40 concurrent queries (above MAX_IN_FLIGHT = 32).
        let burst: Vec<_> =
            (0u16..40).map(|i| thread::spawn(move || send_dns(addr, 1000 + i, "slow.dead.local", TYPE_A))).collect();
        thread::sleep(Duration::from_millis(40));

        // Healthy zone must continue resolving cleanly without SERVFAIL while dead zone is saturated.
        for i in 0u16..8 {
            let resp = send_dns(addr, 2000 + i, "api.healthy.local", TYPE_A);
            assert_eq!(rcode(&resp), ResponseCode::NoError as u8);
            assert_eq!(last_a_record(&resp), Some(Ipv4Addr::new(10, 88, 0, 42)));
        }

        for h in burst {
            let resp = h.join().unwrap();
            assert_eq!(rcode(&resp), ResponseCode::ServFail as u8);
        }
    }
}
