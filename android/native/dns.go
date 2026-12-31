package main

import (
	"cmp"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsLocalMaxInFlight     = 64
	dnsSplitMaxInFlight     = 32
	dnsSplitZoneMaxInFlight = 8
	dnsPublicMaxInFlight    = 32
	dnsSplitTimeout         = 1500 * time.Millisecond
	dnsPublicTimeout        = 2000 * time.Millisecond
	dnsBreakerThreshold     = 3
	dnsBreakerCooldown      = 10 * time.Second
	dnsTunWriteOffset       = 16
	dnsMaxReplyPayload      = 1252 // 1280 min IPv6/tunnel MTU - 20 IPv4 - 8 UDP
	dnsEphemeralMinPort     = 49152
	dnsEphemeralSpan        = 16384 // 49152..65535
)

type dnsRule struct {
	domain      string
	nameservers []netip.AddrPort
	sem         chan struct{}
}

var defaultExitDNSServers = []netip.AddrPort{
	netip.MustParseAddrPort("1.1.1.1:53"),
	netip.MustParseAddrPort("9.9.9.9:53"),
}

type dnsConfig struct {
	enabled                 bool
	virtualIP               uint32
	domain                  string
	hosts                   map[string][4]byte
	rules                   []dnsRule
	underlay                []netip.AddrPort
	hubCIDRs, externalCIDRs []netip.Prefix
	exitMode                bool
	exitAvailable           bool
	exitServers             []netip.AddrPort
}

type upstreamHealth struct {
	failures      int
	degradedUntil time.Time
}

type dnsCircuitBreaker struct {
	mu       sync.Mutex
	cooldown time.Duration
	states   map[netip.AddrPort]upstreamHealth
}

func (b *dnsCircuitBreaker) isDegraded(ns netip.AddrPort, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.states[ns]
	return ok && now.Before(s.degradedUntil)
}

func (b *dnsCircuitBreaker) recordSuccess(ns netip.AddrPort) bool {
	b.mu.Lock()
	_, wasDegraded := b.states[ns]
	delete(b.states, ns)
	b.mu.Unlock()
	return wasDegraded
}

func (b *dnsCircuitBreaker) recordFailure(ns netip.AddrPort, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.states[ns]
	wasDegraded := !s.degradedUntil.IsZero() && now.Before(s.degradedUntil)
	tripped := false
	if !s.degradedUntil.IsZero() && !now.Before(s.degradedUntil) {
		s.failures, s.degradedUntil = dnsBreakerThreshold, now.Add(b.cooldown)
		tripped = true
	} else if s.failures++; s.failures >= dnsBreakerThreshold {
		s.degradedUntil = now.Add(b.cooldown)
		tripped = !wasDegraded
	}
	b.states[ns] = s
	return tripped
}

func (b *dnsCircuitBreaker) prune(keep map[netip.AddrPort]struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ns := range b.states {
		if _, ok := keep[ns]; !ok {
			delete(b.states, ns)
		}
	}
}

type pendingTable[T any] struct {
	mu         sync.Mutex
	next       uint16
	base, span int
	items      map[uint16]T
	count      atomic.Int32
}

func newPendingTable[T any](base, span int) pendingTable[T] {
	return pendingTable[T]{next: uint16(rand.N(span)), base: base, span: span, items: make(map[uint16]T)}
}

func (p *pendingTable[T]) alloc(v T) (uint16, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for range p.span {
		p.next = uint16((int(p.next) + 1) % p.span)
		key := uint16(p.base + int(p.next))
		if _, exists := p.items[key]; !exists {
			p.items[key] = v
			p.count.Add(1)
			return key, true
		}
	}
	return 0, false
}

func (p *pendingTable[T]) take(key uint16, match func(T) bool) (T, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.items[key]
	if ok && match(v) {
		delete(p.items, key)
		p.count.Add(-1)
		return v, true
	}
	var zero T
	return zero, false
}

func containsIPv4Prefix(prefixes []netip.Prefix, ip uint32) bool {
	if len(prefixes) == 0 {
		return false
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ip)
	addr := netip.AddrFrom4(b)
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

func domainMatches(qname, domain string) bool {
	return domain != "" && (qname == domain || strings.HasSuffix(qname, "."+domain))
}

func parseZoneIndex(zone string) (int, bool) {
	if zone == "" {
		return 0, false
	}
	if n, err := strconv.Atoi(zone); err == nil && n > 0 {
		return n, true
	}
	if ifi, err := net.InterfaceByName(zone); err == nil && ifi.Index > 0 {
		return ifi.Index, true
	}
	return 0, false
}

func sameUnderlayEndpoint(a, b netip.AddrPort) bool {
	if a == b {
		return true
	}
	if a.Port() != b.Port() {
		return false
	}
	aa, ba := a.Addr().Unmap(), b.Addr().Unmap()
	if aa.WithZone("") != ba.WithZone("") {
		return false
	}
	if aa.Zone() == ba.Zone() {
		return true
	}
	ai, ok1 := parseZoneIndex(aa.Zone())
	bi, ok2 := parseZoneIndex(ba.Zone())
	return ok1 && ok2 && ai == bi
}

func waitDNSReply(ch <-chan []byte, shutdown <-chan struct{}, timeout time.Duration, errMsg string) ([]byte, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp := <-ch:
		return resp, nil
	case <-timer.C:
		return nil, errors.New(errMsg)
	case <-shutdown:
		return nil, net.ErrClosed
	}
}

type underlayPending struct {
	expected netip.AddrPort
	ch       chan []byte
}

type underlaySocket struct {
	conn     *net.UDPConn
	pending  pendingTable[underlayPending]
	shutdown <-chan struct{}
}

func newUnderlaySocket(network string, laddr *net.UDPAddr, shutdown <-chan struct{}) *underlaySocket {
	c, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil
	}
	return &underlaySocket{conn: c, pending: newPendingTable[underlayPending](0, 65536), shutdown: shutdown}
}

func (s *underlaySocket) fd() int {
	if s == nil || s.conn == nil {
		return -1
	}
	raw, err := s.conn.SyscallConn()
	if err != nil {
		return -1
	}
	fd := -1
	_ = raw.Control(func(d uintptr) { fd = int(d) })
	return fd
}

func (s *underlaySocket) close() {
	if s != nil && s.conn != nil {
		_ = s.conn.Close()
	}
}

func (s *underlaySocket) readLoop(wg *sync.WaitGroup) {
	defer wg.Done()
	var buf [4096]byte
	for {
		n, src, err := s.conn.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			select {
			case <-s.shutdown:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < 12 || buf[2]&0x80 == 0 {
			continue
		}
		srcNorm := netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		if entry, ok := s.pending.take(binary.BigEndian.Uint16(buf[0:2]), func(e underlayPending) bool {
			return sameUnderlayEndpoint(e.expected, srcNorm)
		}); ok {
			select {
			case entry.ch <- append([]byte(nil), buf[:n]...):
			default:
			}
		}
	}
}

func (s *underlaySocket) exchange(target netip.AddrPort, origQuery []byte, timeout time.Duration) ([]byte, error) {
	if s == nil || s.conn == nil {
		return nil, errors.New("underlay DNS socket unavailable")
	}
	if len(origQuery) < 12 {
		return nil, errors.New("DNS query too short")
	}
	ch := make(chan []byte, 1)
	wireID, ok := s.pending.alloc(underlayPending{expected: netip.AddrPortFrom(target.Addr().Unmap(), target.Port()), ch: ch})
	if !ok {
		return nil, errors.New("underlay DNS transaction table full")
	}
	defer s.pending.take(wireID, func(e underlayPending) bool { return e.ch == ch })

	wireQuery := append([]byte(nil), origQuery...)
	binary.BigEndian.PutUint16(wireQuery[0:2], wireID)
	if _, err := s.conn.WriteToUDPAddrPort(wireQuery, target); err != nil {
		return nil, err
	}
	resp, err := waitDNSReply(ch, s.shutdown, timeout, "underlay DNS query timed out")
	if err != nil {
		return nil, err
	}
	if len(resp) < 12 {
		return nil, errors.New("DNS response too short")
	}
	resp[0], resp[1] = origQuery[0], origQuery[1]
	return resp, nil
}

type tunnelPendingQuery struct {
	nsIP         uint32
	nsPort, txID uint16
	ch           chan []byte
}

type dnsResolver struct {
	engine                        *engine
	cfg                           atomic.Pointer[dnsConfig]
	localSem, splitSem, publicSem chan struct{}
	wg                            sync.WaitGroup
	v4Sock, v6Sock                *underlaySocket
	breaker                       *dnsCircuitBreaker
	splitTimeout, publicTimeout   time.Duration
	now                           func() time.Time
	tunnelPending                 pendingTable[tunnelPendingQuery]
	ipID                          atomic.Uint32
}

func newDNSResolver(e *engine) *dnsResolver {
	r := &dnsResolver{
		engine:        e,
		localSem:      make(chan struct{}, dnsLocalMaxInFlight),
		splitSem:      make(chan struct{}, dnsSplitMaxInFlight),
		publicSem:     make(chan struct{}, dnsPublicMaxInFlight),
		breaker:       &dnsCircuitBreaker{cooldown: dnsBreakerCooldown, states: make(map[netip.AddrPort]upstreamHealth)},
		splitTimeout:  dnsSplitTimeout,
		publicTimeout: dnsPublicTimeout,
		now:           time.Now,
		tunnelPending: newPendingTable[tunnelPendingQuery](dnsEphemeralMinPort, dnsEphemeralSpan),
		v4Sock:        newUnderlaySocket("udp4", &net.UDPAddr{IP: net.IPv4zero}, e.shutdown),
		v6Sock:        newUnderlaySocket("udp6", &net.UDPAddr{IP: net.IPv6zero}, e.shutdown),
	}
	for _, s := range []*underlaySocket{r.v4Sock, r.v6Sock} {
		if s != nil {
			r.wg.Add(1)
			go s.readLoop(&r.wg)
		}
	}
	return r
}

func (r *dnsResolver) configure(spec string) error {
	cfg, err := parseDNSConfig(spec, r.engine.control)
	if err != nil {
		diagLogf("E", "dns", "configure failed: %v", err)
		return err
	}
	r.cfg.Store(cfg)
	if len(cfg.hubCIDRs) > 0 {
		r.engine.setHubCIDRs(cfg.hubCIDRs)
	}
	keep := make(map[netip.AddrPort]struct{}, len(cfg.underlay)+len(cfg.exitServers))
	for _, ns := range cfg.underlay {
		keep[ns] = struct{}{}
	}
	for _, ns := range cfg.exitServers {
		keep[ns] = struct{}{}
	}
	for _, rule := range cfg.rules {
		for _, ns := range rule.nameservers {
			keep[ns] = struct{}{}
		}
	}
	r.breaker.prune(keep)
	diagLogf("I", "dns", "configured enabled=%t vip=%s domain=%q hosts=%d rules=%d underlay=%v hubCIDRs=%d extCIDRs=%d exitMode=%t exitAvail=%t exitServers=%v",
		cfg.enabled, formatIPv4(cfg.virtualIP), cfg.domain, len(cfg.hosts), len(cfg.rules), cfg.underlay,
		len(cfg.hubCIDRs), len(cfg.externalCIDRs), cfg.exitMode, cfg.exitAvailable, cfg.exitServers)
	return nil
}

func parseDNSConfig(spec string, defaultVirtualIP uint32) (*dnsConfig, error) {
	cfg := &dnsConfig{virtualIP: defaultVirtualIP, hosts: make(map[string][4]byte)}
	parseV4 := func(s string) ([4]byte, error) {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() {
			return [4]byte{}, errors.New("invalid IPv4 address")
		}
		return ip.As4(), nil
	}
	parseV4Prefix := func(s string) (netip.Prefix, error) {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return netip.Prefix{}, errors.New("invalid IPv4 prefix")
		}
		return p.Masked(), nil
	}
	for rawLine := range strings.SplitSeq(spec, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("malformed DNS config line")
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch key {
		case "enabled":
			switch val {
			case "1", "true":
				cfg.enabled = true
			case "0", "false":
				cfg.enabled = false
			default:
				return nil, errors.New("invalid DNS enabled flag")
			}
		case "virtual_ip":
			b, err := parseV4(val)
			if err != nil {
				return nil, err
			}
			cfg.virtualIP = binary.BigEndian.Uint32(b[:])
		case "domain":
			if d := strings.ToLower(strings.TrimSuffix(val, ".")); d != "" {
				cfg.domain = d
			}
		case "host":
			if f := strings.Fields(val); len(f) == 2 {
				if ip, err := parseV4(f[1]); err == nil {
					cfg.hosts[strings.ToLower(f[0])] = ip
					continue
				}
			}
			return nil, errors.New("invalid DNS host entry")
		case "rule":
			domainStr, nsStr, ok := strings.Cut(val, " ")
			domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domainStr), "."))
			if !ok || domain == "" {
				return nil, errors.New("invalid DNS rule entry")
			}
			var servers []netip.AddrPort
			for part := range strings.SplitSeq(strings.TrimSpace(nsStr), ",") {
				ap, err := parseNameserverAddrPort(strings.TrimSpace(part), true)
				if err != nil {
					return nil, err
				}
				servers = append(servers, ap)
			}
			if len(servers) == 0 {
				return nil, errors.New("empty DNS rule nameservers")
			}
			cfg.rules = append(cfg.rules, dnsRule{domain: domain, nameservers: servers, sem: make(chan struct{}, dnsSplitZoneMaxInFlight)})
		case "underlay":
			for part := range strings.SplitSeq(val, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					ap, err := parseNameserverAddrPort(trimmed, false)
					if err != nil {
						return nil, err
					}
					cfg.underlay = append(cfg.underlay, ap)
				}
			}
		case "hub_cidr":
			p, err := parseV4Prefix(val)
			if err != nil {
				return nil, err
			}
			cfg.hubCIDRs = append(cfg.hubCIDRs, p)
		case "external_cidr":
			p, err := parseV4Prefix(val)
			if err != nil {
				return nil, err
			}
			cfg.externalCIDRs = append(cfg.externalCIDRs, p)
		case "exit_mode":
			switch val {
			case "1", "true":
				cfg.exitMode = true
			case "0", "false":
				cfg.exitMode = false
			default:
				return nil, errors.New("invalid DNS exit_mode flag")
			}
		case "exit_available":
			switch val {
			case "1", "true":
				cfg.exitAvailable = true
			case "0", "false":
				cfg.exitAvailable = false
			default:
				return nil, errors.New("invalid DNS exit_available flag")
			}
		case "exit_servers":
			for part := range strings.SplitSeq(val, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					ap, err := parseNameserverAddrPort(trimmed, true)
					if err != nil {
						return nil, err
					}
					cfg.exitServers = append(cfg.exitServers, ap)
				}
			}
		default:
			return nil, errors.New("unknown DNS config key")
		}
	}
	if cfg.exitMode && len(cfg.exitServers) == 0 {
		cfg.exitServers = slices.Clone(defaultExitDNSServers)
	}
	// Longest suffix first so the first matching rule wins.
	slices.SortFunc(cfg.rules, func(a, b dnsRule) int {
		return cmp.Or(cmp.Compare(len(b.domain), len(a.domain)), cmp.Compare(a.domain, b.domain))
	})
	return cfg, nil
}

func parseNameserverAddrPort(raw string, ipv4Only bool) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		addr, aerr := netip.ParseAddr(raw)
		if aerr != nil {
			return netip.AddrPort{}, errors.New("invalid DNS nameserver")
		}
		ap = netip.AddrPortFrom(addr, 53)
	}
	addr := ap.Addr().Unmap()
	if ap.Port() == 0 || (ipv4Only && !addr.Is4()) {
		return netip.AddrPort{}, errors.New("invalid DNS nameserver")
	}
	return netip.AddrPortFrom(addr, ap.Port()), nil
}

func (r *dnsResolver) spawn(fn func(), sems ...chan struct{}) {
	for i, s := range sems {
		select {
		case s <- struct{}{}:
		default:
			for j := range i {
				<-sems[j]
			}
			total := r.engine.metrics.dnsSemDrop.Add(1)
			if r.engine.metrics.rlDnsSemDrop.allow(time.Second) {
				diagLogf("W", "dns", "dropped query: in-flight semaphore full (total=%d)", total)
			}
			return
		}
	}
	r.wg.Add(1)
	go func() {
		defer func() {
			for _, s := range sems {
				<-s
			}
			r.wg.Done()
		}()
		fn()
	}()
}

// intercept checks whether an outbound IPv4 packet from TUN is a UDP/53 query
// destined for the virtual DNS IP and handles it asynchronously without
// blocking engine.dispatch().
func (r *dnsResolver) intercept(packet []byte) bool {
	cfg := r.cfg.Load()
	if cfg == nil || (!cfg.enabled && !cfg.exitMode) || cfg.virtualIP == 0 {
		return false
	}
	_, dstIP, srcPort, dstPort, payload, ok := parseIPv4UDP(packet)
	if !ok || dstIP != cfg.virtualIP || dstPort != 53 {
		return false
	}
	query := append([]byte(nil), payload...)

	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		if len(query) >= 12 {
			id := binary.BigEndian.Uint16(query[0:2])
			r.spawn(func() {
				r.writeReply(cfg.virtualIP, srcPort, buildDNSReply(id, false, false, false, dnsmessage.RCodeFormatError, nil, nil))
			}, r.localSem)
		}
		return true
	}
	if hdr.Response {
		return true
	}
	q, err := p.Question()
	if err != nil {
		r.spawn(func() {
			r.writeReply(cfg.virtualIP, srcPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, false, false, dnsmessage.RCodeFormatError, nil, nil))
		}, r.localSem)
		return true
	}
	qname := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	r.engine.metrics.dnsQueries.Add(1)

	if domainMatches(qname, cfg.domain) {
		r.engine.metrics.dnsLocal.Add(1)
		r.spawn(func() { r.handleLocal(cfg, srcPort, hdr, q, qname) }, r.localSem)
		return true
	}
	for i := range cfg.rules {
		rule := &cfg.rules[i]
		if domainMatches(qname, rule.domain) {
			r.engine.metrics.dnsSplit.Add(1)
			r.spawn(func() { r.forwardSplit(cfg, rule, srcPort, query, hdr, q) }, rule.sem, r.splitSem)
			return true
		}
	}
	r.engine.metrics.dnsPublic.Add(1)
	r.spawn(func() { r.forwardPublic(cfg, srcPort, query, hdr, q) }, r.publicSem)
	return true
}

func (r *dnsResolver) handleLocal(cfg *dnsConfig, clientPort uint16, hdr dnsmessage.Header, q dnsmessage.Question, qname string) {
	rcode, ans := dnsmessage.RCodeSuccess, (*[4]byte)(nil)
	if qname != cfg.domain {
		ip, exists := cfg.hosts[strings.TrimSuffix(qname, "."+cfg.domain)]
		if !exists {
			rcode = dnsmessage.RCodeNameError
		} else if (q.Class == dnsmessage.ClassINET || q.Class == dnsmessage.ClassANY) &&
			(q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL) {
			ans = &ip
		}
	}
	if rcode == dnsmessage.RCodeNameError {
		r.engine.metrics.dnsNxdomain.Add(1)
	} else {
		r.engine.metrics.dnsOk.Add(1)
	}
	diagLogf("D", "dns", "local q=%s type=%s rcode=%s ans=%t", strconv.QuoteToASCII(qname), q.Type, rcode, ans != nil)
	r.writeReply(cfg.virtualIP, clientPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, true, false, rcode, &q, ans))
}

func (r *dnsResolver) forwardCandidates(kind string, cfg *dnsConfig, candidates []netip.AddrPort, clientPort uint16, hdr dnsmessage.Header, q dnsmessage.Question, send func(netip.AddrPort) ([]byte, error)) {
	qname := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	start := time.Now()
	for _, ns := range candidates {
		attemptStart := time.Now()
		resp, err := send(ns)
		if err == nil && len(resp) >= 12 {
			if r.breaker.recordSuccess(ns) {
				diagLogf("I", "dns", "upstream %s recovered", ns)
			}
			truncated := len(resp) > dnsMaxReplyPayload
			if truncated {
				r.engine.metrics.dnsTruncated.Add(1)
				resp = buildDNSReply(hdr.ID, hdr.RecursionDesired, false, true, dnsmessage.RCodeSuccess, &q, nil)
			}
			rcode := dnsmessage.RCode(resp[3] & 0x0f)
			switch rcode {
			case dnsmessage.RCodeNameError:
				r.engine.metrics.dnsNxdomain.Add(1)
			case dnsmessage.RCodeServerFailure:
				r.engine.metrics.dnsServfail.Add(1)
			default:
				r.engine.metrics.dnsOk.Add(1)
			}
			diagLogf("D", "dns", "%s q=%s type=%s ns=%s rcode=%s bytes=%d tc=%t ms=%d",
				kind, strconv.QuoteToASCII(qname), q.Type, ns, rcode, len(resp), truncated, time.Since(attemptStart).Milliseconds())
			r.writeReply(cfg.virtualIP, clientPort, resp)
			return
		}
		if err != nil && strings.Contains(err.Error(), "timed out") {
			r.engine.metrics.dnsTimeout.Add(1)
		}
		if r.breaker.recordFailure(ns, r.now()) {
			r.engine.metrics.dnsBreakerOpen.Add(1)
			diagLogf("W", "dns", "circuit breaker opened for upstream %s", ns)
		}
		diagLogf("W", "dns", "%s q=%s type=%s ns=%s failed err=%v ms=%d",
			kind, strconv.QuoteToASCII(qname), q.Type, ns, err, time.Since(attemptStart).Milliseconds())
	}
	r.engine.metrics.dnsServfail.Add(1)
	diagLogf("W", "dns", "%s q=%s type=%s SERVFAIL candidates=%d ms=%d",
		kind, strconv.QuoteToASCII(qname), q.Type, len(candidates), time.Since(start).Milliseconds())
	r.writeReply(cfg.virtualIP, clientPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, false, false, dnsmessage.RCodeServerFailure, &q, nil))
}

func (r *dnsResolver) forwardSplit(cfg *dnsConfig, rule *dnsRule, clientPort uint16, query []byte, hdr dnsmessage.Header, q dnsmessage.Question) {
	now := r.now()
	var healthy []netip.AddrPort
	for _, ns := range rule.nameservers {
		if !ns.Addr().Is4() {
			continue
		}
		raw := ns.Addr().As4()
		if binary.BigEndian.Uint32(raw[:]) != cfg.virtualIP && !r.breaker.isDegraded(ns, now) {
			healthy = append(healthy, ns)
		}
	}
	r.forwardCandidates("split", cfg, healthy, clientPort, hdr, q, func(ns netip.AddrPort) ([]byte, error) {
		raw := ns.Addr().As4()
		nsIP := binary.BigEndian.Uint32(raw[:])
		if r.engine.isTunnelDest(cfg.hubCIDRs, cfg.externalCIDRs, nsIP, cfg.exitMode) {
			r.engine.metrics.dnsTunnel.Add(1)
			return r.queryTunnel(cfg.externalCIDRs, nsIP, ns.Port(), query, r.splitTimeout)
		}
		r.engine.metrics.dnsUnderlay.Add(1)
		return r.queryUnderlay(ns, query, r.splitTimeout)
	})
}

func (r *dnsResolver) forwardPublic(cfg *dnsConfig, clientPort uint16, query []byte, hdr dnsmessage.Header, q dnsmessage.Question) {
	if cfg.exitMode {
		if !cfg.exitAvailable {
			r.engine.metrics.dnsServfail.Add(1)
			qname := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
			diagLogf("W", "dns", "exit-public q=%s type=%s SERVFAIL (exit unavailable)", strconv.QuoteToASCII(qname), q.Type)
			r.writeReply(cfg.virtualIP, clientPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, false, false, dnsmessage.RCodeServerFailure, &q, nil))
			return
		}
		now := r.now()
		var healthy, degraded []netip.AddrPort
		for _, ns := range cfg.exitServers {
			if !ns.Addr().Is4() {
				continue
			}
			raw := ns.Addr().As4()
			if binary.BigEndian.Uint32(raw[:]) == cfg.virtualIP {
				continue
			}
			if r.breaker.isDegraded(ns, now) {
				degraded = append(degraded, ns)
			} else {
				healthy = append(healthy, ns)
			}
		}
		r.forwardCandidates("exit-public", cfg, append(healthy, degraded...), clientPort, hdr, q, func(ns netip.AddrPort) ([]byte, error) {
			raw := ns.Addr().As4()
			nsIP := binary.BigEndian.Uint32(raw[:])
			r.engine.metrics.dnsTunnel.Add(1)
			return r.queryTunnel(cfg.externalCIDRs, nsIP, ns.Port(), query, r.publicTimeout)
		})
		return
	}
	now := r.now()
	var healthy, degraded []netip.AddrPort
	for _, ns := range cfg.underlay {
		if r.breaker.isDegraded(ns, now) {
			degraded = append(degraded, ns)
		} else {
			healthy = append(healthy, ns)
		}
	}
	r.forwardCandidates("public", cfg, append(healthy, degraded...), clientPort, hdr, q, func(ns netip.AddrPort) ([]byte, error) {
		r.engine.metrics.dnsUnderlay.Add(1)
		return r.queryUnderlay(ns, query, r.publicTimeout)
	})
}

func (r *dnsResolver) queryUnderlay(target netip.AddrPort, query []byte, timeout time.Duration) ([]byte, error) {
	if target.Addr().Unmap().Is4() {
		return r.v4Sock.exchange(target, query, timeout)
	}
	return r.v6Sock.exchange(target, query, timeout)
}

func (r *dnsResolver) queryTunnel(externalCIDRs []netip.Prefix, nsIP uint32, nsPort uint16, query []byte, timeout time.Duration) ([]byte, error) {
	if len(query) < 12 || 20+8+len(query) > mtu {
		return nil, errors.New("tunnel DNS query invalid size")
	}
	ch := make(chan []byte, 1)
	port, ok := r.tunnelPending.alloc(tunnelPendingQuery{nsIP: nsIP, nsPort: nsPort, txID: binary.BigEndian.Uint16(query[0:2]), ch: ch})
	if !ok {
		return nil, errors.New("tunnel DNS port pool exhausted")
	}
	defer r.tunnelPending.take(port, func(e tunnelPendingQuery) bool { return e.ch == ch })

	pkt := buildIPv4UDP(uint16(r.ipID.Add(1)), r.engine.local, nsIP, port, nsPort, query)
	if !r.engine.sendTunnelDNS(externalCIDRs, nsIP, pkt) {
		return nil, errors.New("tunnel DNS path unavailable")
	}
	return waitDNSReply(ch, r.engine.shutdown, timeout, "tunnel DNS query timed out")
}

// consumeTunnelReply intercepts inbound UDP replies destined to an active
// synthetic tunnel DNS port and delivers them to the waiting query goroutine.
func (r *dnsResolver) consumeTunnelReply(packet []byte) bool {
	if r.tunnelPending.count.Load() == 0 {
		return false
	}
	srcIP, dstIP, srcPort, dstPort, payload, ok := parseIPv4UDP(packet)
	if !ok || dstIP != r.engine.local || len(payload) < 12 || payload[2]&0x80 == 0 {
		return false
	}
	txID := binary.BigEndian.Uint16(payload[0:2])
	entry, exists := r.tunnelPending.take(dstPort, func(e tunnelPendingQuery) bool {
		return e.nsIP == srcIP && e.nsPort == srcPort && e.txID == txID
	})
	if !exists {
		return false
	}
	select {
	case entry.ch <- append([]byte(nil), payload...):
	default:
	}
	return true
}

func (r *dnsResolver) writeReply(virtualIP uint32, clientPort uint16, payload []byte) {
	if len(payload) == 0 {
		return
	}
	pkt := buildIPv4UDP(uint16(r.ipID.Add(1)), virtualIP, r.engine.local, 53, clientPort, payload)
	buf := make([]byte, dnsTunWriteOffset+len(pkt))
	copy(buf[dnsTunWriteOffset:], pkt)
	_, _ = r.engine.writeTun([][]byte{buf}, dnsTunWriteOffset)
}

func buildIPv4UDP(id uint16, srcIP, dstIP uint32, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	pkt := make([]byte, 20+udpLen)
	pkt[0], pkt[8], pkt[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(pkt[2:4], uint16(20+udpLen))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // Don't Fragment
	binary.BigEndian.PutUint32(pkt[12:16], srcIP)
	binary.BigEndian.PutUint32(pkt[16:20], dstIP)
	binary.BigEndian.PutUint16(pkt[10:12], rfc1071(0, pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	csum := rfc1071((srcIP>>16)+(srcIP&0xffff)+(dstIP>>16)+(dstIP&0xffff)+17+uint32(udpLen), pkt[20:])
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[26:28], csum)
	return pkt
}

func parseIPv4UDP(packet []byte) (srcIP, dstIP uint32, srcPort, dstPort uint16, payload []byte, ok bool) {
	if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != 17 || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return 0, 0, 0, 0, nil, false
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || len(packet) < ihl+8 {
		return 0, 0, 0, 0, nil, false
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen < ihl+8 || totalLen > len(packet) {
		return 0, 0, 0, 0, nil, false
	}
	udpLen := int(binary.BigEndian.Uint16(packet[ihl+4 : ihl+6]))
	if udpLen < 8 || ihl+udpLen > totalLen {
		return 0, 0, 0, 0, nil, false
	}
	return binary.BigEndian.Uint32(packet[12:16]), binary.BigEndian.Uint32(packet[16:20]),
		binary.BigEndian.Uint16(packet[ihl : ihl+2]), binary.BigEndian.Uint16(packet[ihl+2 : ihl+4]),
		packet[ihl+8 : ihl+udpLen], true
}

func buildDNSReply(id uint16, rd, aa, tc bool, rcode dnsmessage.RCode, q *dnsmessage.Question, a *[4]byte) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID: id, Response: true, Authoritative: aa, Truncated: tc,
		RecursionDesired: rd, RecursionAvailable: true, RCode: rcode,
	})
	b.EnableCompression()
	if q != nil {
		_ = b.StartQuestions()
		_ = b.Question(*q)
		if a != nil && !tc {
			_ = b.StartAnswers()
			_ = b.AResource(
				dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.AResource{A: *a},
			)
		}
	}
	out, _ := b.Finish()
	return out
}
