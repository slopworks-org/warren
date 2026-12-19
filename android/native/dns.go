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

type dnsConfig struct {
	enabled       bool
	virtualIP     uint32
	domain        string
	hosts         map[string][4]byte
	rules         []dnsRule
	underlay      []netip.AddrPort
	hubCIDRs      []netip.Prefix
	externalCIDRs []netip.Prefix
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

func newDNSCircuitBreaker(cooldown time.Duration) *dnsCircuitBreaker {
	return &dnsCircuitBreaker{
		cooldown: cooldown,
		states:   make(map[netip.AddrPort]upstreamHealth),
	}
}

func (b *dnsCircuitBreaker) isDegraded(ns netip.AddrPort, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	state, ok := b.states[ns]
	return ok && now.Before(state.degradedUntil)
}

func (b *dnsCircuitBreaker) recordSuccess(ns netip.AddrPort) {
	b.mu.Lock()
	delete(b.states, ns)
	b.mu.Unlock()
}

func (b *dnsCircuitBreaker) recordFailure(ns netip.AddrPort, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	state := b.states[ns]
	if !state.degradedUntil.IsZero() && !now.Before(state.degradedUntil) {
		// Cooldown elapsed and probe failed again; immediately re-open circuit.
		state.failures = dnsBreakerThreshold
		state.degradedUntil = now.Add(b.cooldown)
		b.states[ns] = state
		return
	}
	state.failures++
	if state.failures >= dnsBreakerThreshold {
		state.degradedUntil = now.Add(b.cooldown)
	}
	b.states[ns] = state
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

func containsIPv4Prefix(prefixes []netip.Prefix, ip uint32) bool {
	if len(prefixes) == 0 {
		return false
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ip)
	addr := netip.AddrFrom4(b)
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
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

func sameUnderlayEndpoint(expected, actual netip.AddrPort) bool {
	if expected == actual {
		return true
	}
	if expected.Port() != actual.Port() {
		return false
	}
	ea, aa := expected.Addr().Unmap(), actual.Addr().Unmap()
	if ea.WithZone("") != aa.WithZone("") {
		return false
	}
	ez, az := ea.Zone(), aa.Zone()
	if ez == az {
		return true
	}
	if ei, ok1 := parseZoneIndex(ez); ok1 {
		if ai, ok2 := parseZoneIndex(az); ok2 {
			return ei == ai
		}
	}
	return false
}

type underlayPending struct {
	expected netip.AddrPort
	ch       chan []byte
}

type underlaySocket struct {
	conn     *net.UDPConn
	mu       sync.Mutex
	nextID   uint16
	pending  map[uint16]underlayPending
	shutdown <-chan struct{}
}

func newUnderlaySocket(network string, laddr *net.UDPAddr, shutdown <-chan struct{}) (*underlaySocket, error) {
	conn, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil, err
	}
	return &underlaySocket{
		conn:     conn,
		nextID:   uint16(rand.Uint32()),
		pending:  make(map[uint16]underlayPending),
		shutdown: shutdown,
	}, nil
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
	_ = raw.Control(func(descriptor uintptr) {
		fd = int(descriptor)
	})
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
		wireID := binary.BigEndian.Uint16(buf[0:2])
		srcNorm := netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		s.mu.Lock()
		entry, ok := s.pending[wireID]
		if ok && sameUnderlayEndpoint(entry.expected, srcNorm) {
			delete(s.pending, wireID)
		} else {
			ok = false
		}
		s.mu.Unlock()
		if ok {
			resp := append([]byte(nil), buf[:n]...)
			select {
			case entry.ch <- resp:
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
	normTarget := netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	ch := make(chan []byte, 1)

	s.mu.Lock()
	var wireID uint16
	allocated := false
	for range 65535 {
		s.nextID++
		candidate := s.nextID
		if _, exists := s.pending[candidate]; !exists {
			wireID = candidate
			s.pending[wireID] = underlayPending{expected: normTarget, ch: ch}
			allocated = true
			break
		}
	}
	s.mu.Unlock()
	if !allocated {
		return nil, errors.New("underlay DNS transaction table full")
	}
	defer func() {
		s.mu.Lock()
		if cur, ok := s.pending[wireID]; ok && cur.ch == ch {
			delete(s.pending, wireID)
		}
		s.mu.Unlock()
	}()

	wireQuery := append([]byte(nil), origQuery...)
	binary.BigEndian.PutUint16(wireQuery[0:2], wireID)
	if _, err := s.conn.WriteToUDPAddrPort(wireQuery, target); err != nil {
		return nil, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp := <-ch:
		if len(resp) < 12 {
			return nil, errors.New("DNS response too short")
		}
		// Restore original query transaction ID.
		resp[0], resp[1] = origQuery[0], origQuery[1]
		return resp, nil
	case <-timer.C:
		return nil, errors.New("underlay DNS query timed out")
	case <-s.shutdown:
		return nil, net.ErrClosed
	}
}

type tunnelPendingQuery struct {
	nsIP   uint32
	nsPort uint16
	txID   uint16
	ch     chan []byte
}

type dnsResolver struct {
	engine        *engine
	cfg           atomic.Pointer[dnsConfig]
	localSem      chan struct{}
	splitSem      chan struct{}
	publicSem     chan struct{}
	wg            sync.WaitGroup
	v4Sock        *underlaySocket
	v6Sock        *underlaySocket
	breaker       *dnsCircuitBreaker
	splitTimeout  time.Duration
	publicTimeout time.Duration
	now           func() time.Time

	pendingMu     sync.Mutex
	nextPort      uint16
	tunnelPending map[uint16]tunnelPendingQuery
	pendingCount  atomic.Int32
	ipID          atomic.Uint32
}

func newDNSResolver(e *engine) *dnsResolver {
	r := &dnsResolver{
		engine:        e,
		localSem:      make(chan struct{}, dnsLocalMaxInFlight),
		splitSem:      make(chan struct{}, dnsSplitMaxInFlight),
		publicSem:     make(chan struct{}, dnsPublicMaxInFlight),
		breaker:       newDNSCircuitBreaker(dnsBreakerCooldown),
		splitTimeout:  dnsSplitTimeout,
		publicTimeout: dnsPublicTimeout,
		now:           time.Now,
		nextPort:      uint16(rand.N(dnsEphemeralSpan)),
		tunnelPending: make(map[uint16]tunnelPendingQuery),
	}
	if s4, err := newUnderlaySocket("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0}, e.shutdown); err == nil {
		r.v4Sock = s4
		r.wg.Add(1)
		go s4.readLoop(&r.wg)
	}
	if s6, err := newUnderlaySocket("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0}, e.shutdown); err == nil {
		r.v6Sock = s6
		r.wg.Add(1)
		go s6.readLoop(&r.wg)
	}
	return r
}

func (r *dnsResolver) closeSockets() {
	r.v4Sock.close()
	r.v6Sock.close()
}

func (r *dnsResolver) wait() {
	r.wg.Wait()
}

func (r *dnsResolver) sockets() (int, int) {
	return r.v4Sock.fd(), r.v6Sock.fd()
}

func (r *dnsResolver) configure(spec string) error {
	cfg, err := parseDNSConfig(spec, r.engine.control)
	if err != nil {
		return err
	}
	r.cfg.Store(cfg)
	keep := make(map[netip.AddrPort]struct{}, len(cfg.underlay))
	for _, ns := range cfg.underlay {
		keep[ns] = struct{}{}
	}
	for _, rule := range cfg.rules {
		for _, ns := range rule.nameservers {
			keep[ns] = struct{}{}
		}
	}
	r.breaker.prune(keep)
	return nil
}

func parseDNSConfig(spec string, defaultVirtualIP uint32) (*dnsConfig, error) {
	cfg := &dnsConfig{
		virtualIP: defaultVirtualIP,
		hosts:     make(map[string][4]byte),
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
			ip, err := netip.ParseAddr(val)
			if err != nil || !ip.Is4() {
				return nil, errors.New("invalid DNS virtual_ip")
			}
			b := ip.As4()
			cfg.virtualIP = binary.BigEndian.Uint32(b[:])
		case "domain":
			d := strings.ToLower(strings.TrimSuffix(val, "."))
			if d != "" {
				cfg.domain = d
			}
		case "host":
			fields := strings.Fields(val)
			if len(fields) != 2 {
				return nil, errors.New("invalid DNS host entry")
			}
			ip, err := netip.ParseAddr(fields[1])
			if err != nil || !ip.Is4() {
				return nil, errors.New("invalid DNS host IP")
			}
			cfg.hosts[strings.ToLower(fields[0])] = ip.As4()
		case "rule":
			domainStr, nsStr, ok := strings.Cut(val, " ")
			if !ok {
				return nil, errors.New("invalid DNS rule entry")
			}
			domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domainStr), "."))
			if domain == "" {
				return nil, errors.New("empty DNS rule domain")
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
			cfg.rules = append(cfg.rules, dnsRule{
				domain:      domain,
				nameservers: servers,
				sem:         make(chan struct{}, dnsSplitZoneMaxInFlight),
			})
		case "underlay":
			if val == "" {
				continue
			}
			for part := range strings.SplitSeq(val, ",") {
				trimmed := strings.TrimSpace(part)
				if trimmed == "" {
					continue
				}
				ap, err := parseNameserverAddrPort(trimmed, false)
				if err != nil {
					return nil, err
				}
				cfg.underlay = append(cfg.underlay, ap)
			}
		case "hub_cidr":
			p, err := netip.ParsePrefix(val)
			if err != nil || !p.Addr().Is4() {
				return nil, errors.New("invalid DNS hub_cidr")
			}
			cfg.hubCIDRs = append(cfg.hubCIDRs, p.Masked())
		case "external_cidr":
			p, err := netip.ParsePrefix(val)
			if err != nil || !p.Addr().Is4() {
				return nil, errors.New("invalid DNS external_cidr")
			}
			cfg.externalCIDRs = append(cfg.externalCIDRs, p.Masked())
		default:
			return nil, errors.New("unknown DNS config key")
		}
	}
	// Longest suffix first so the first matching rule wins.
	slices.SortFunc(cfg.rules, func(a, b dnsRule) int {
		if len(a.domain) != len(b.domain) {
			return cmp.Compare(len(b.domain), len(a.domain))
		}
		return cmp.Compare(a.domain, b.domain)
	})
	return cfg, nil
}

func parseNameserverAddrPort(raw string, ipv4Only bool) (netip.AddrPort, error) {
	if addr, err := netip.ParseAddr(raw); err == nil {
		addr = addr.Unmap()
		if ipv4Only && !addr.Is4() {
			return netip.AddrPort{}, errors.New("expected IPv4 nameserver")
		}
		return netip.AddrPortFrom(addr, 53), nil
	}
	ap, err := netip.ParseAddrPort(raw)
	if err != nil || ap.Port() == 0 {
		return netip.AddrPort{}, errors.New("invalid DNS nameserver")
	}
	addr := ap.Addr().Unmap()
	if ipv4Only && !addr.Is4() {
		return netip.AddrPort{}, errors.New("expected IPv4 nameserver")
	}
	return netip.AddrPortFrom(addr, ap.Port()), nil
}

func (r *dnsResolver) spawnLocal(fn func()) {
	select {
	case r.localSem <- struct{}{}:
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer func() { <-r.localSem }()
			fn()
		}()
	default:
		// Concurrency limit reached; never block dispatch().
	}
}

// intercept checks whether an outbound IPv4 packet from TUN is a UDP/53 query
// destined for the virtual DNS IP and handles it asynchronously without
// blocking engine.dispatch().
func (r *dnsResolver) intercept(packet []byte) bool {
	cfg := r.cfg.Load()
	if cfg == nil || !cfg.enabled || cfg.virtualIP == 0 {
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
			r.spawnLocal(func() {
				r.writeReply(cfg.virtualIP, srcPort, buildDNSError(id, false, dnsmessage.RCodeFormatError))
			})
		}
		return true
	}
	if hdr.Response {
		return true
	}
	q, err := p.Question()
	if err != nil {
		r.spawnLocal(func() {
			r.writeReply(cfg.virtualIP, srcPort, buildDNSError(hdr.ID, hdr.RecursionDesired, dnsmessage.RCodeFormatError))
		})
		return true
	}
	qname := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))

	// 1. Internal device names (<label>.<dns_domain>): independent fast path
	// that never consumes forwarding semaphore slots.
	if cfg.domain != "" && (qname == cfg.domain || strings.HasSuffix(qname, "."+cfg.domain)) {
		r.spawnLocal(func() {
			r.handleLocal(cfg, srcPort, hdr, q, qname)
		})
		return true
	}

	// 2. Split DNS rules (longest-suffix match): isolated global + per-zone budget.
	for i := range cfg.rules {
		rule := &cfg.rules[i]
		if qname == rule.domain || strings.HasSuffix(qname, "."+rule.domain) {
			select {
			case rule.sem <- struct{}{}:
				select {
				case r.splitSem <- struct{}{}:
					r.wg.Add(1)
					go func() {
						defer r.wg.Done()
						defer func() { <-r.splitSem }()
						defer func() { <-rule.sem }()
						r.forwardSplit(cfg, rule, srcPort, query, hdr, q)
					}()
				default:
					<-rule.sem
				}
			default:
				// Per-zone concurrency limit reached; never block dispatch().
			}
			return true
		}
	}

	// 3. Public / default internet DNS over protected underlay sockets: separate budget.
	select {
	case r.publicSem <- struct{}{}:
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer func() { <-r.publicSem }()
			r.forwardPublic(cfg, srcPort, query, hdr, q)
		}()
	default:
		// Public concurrency limit reached; never block dispatch().
	}
	return true
}

func (r *dnsResolver) handleLocal(cfg *dnsConfig, clientPort uint16, hdr dnsmessage.Header, q dnsmessage.Question, qname string) {
	if qname == cfg.domain {
		r.writeReply(cfg.virtualIP, clientPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, true, dnsmessage.RCodeSuccess, q, nil))
		return
	}
	label := strings.TrimSuffix(qname, "."+cfg.domain)
	ip, exists := cfg.hosts[label]
	if !exists {
		r.writeReply(cfg.virtualIP, clientPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, true, dnsmessage.RCodeNameError, q, nil))
		return
	}
	if (q.Class == dnsmessage.ClassINET || q.Class == dnsmessage.ClassANY) &&
		(q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL) {
		r.writeReply(cfg.virtualIP, clientPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, true, dnsmessage.RCodeSuccess, q, &ip))
		return
	}
	// NODATA for AAAA and other record types so dual-stack resolvers use the A record immediately.
	r.writeReply(cfg.virtualIP, clientPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, true, dnsmessage.RCodeSuccess, q, nil))
}

func (r *dnsResolver) forwardSplit(cfg *dnsConfig, rule *dnsRule, clientPort uint16, query []byte, hdr dnsmessage.Header, q dnsmessage.Question) {
	now := r.now()
	var healthy []netip.AddrPort
	for _, ns := range rule.nameservers {
		if !ns.Addr().Is4() {
			continue
		}
		raw := ns.Addr().As4()
		if binary.BigEndian.Uint32(raw[:]) == cfg.virtualIP {
			continue
		}
		if !r.breaker.isDegraded(ns, now) {
			healthy = append(healthy, ns)
		}
	}
	if len(healthy) == 0 {
		r.writeReply(cfg.virtualIP, clientPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, false, dnsmessage.RCodeServerFailure, q, nil))
		return
	}
	for _, ns := range healthy {
		raw := ns.Addr().As4()
		nsIP := binary.BigEndian.Uint32(raw[:])
		var resp []byte
		var err error
		if r.engine.isTunnelDest(cfg.hubCIDRs, cfg.externalCIDRs, nsIP) {
			resp, err = r.queryTunnel(cfg.externalCIDRs, nsIP, ns.Port(), query, r.splitTimeout)
		} else {
			resp, err = r.queryUnderlay(ns, query, r.splitTimeout)
		}
		if err == nil && len(resp) >= 12 {
			r.breaker.recordSuccess(ns)
			r.writeForwardedReply(cfg.virtualIP, clientPort, resp, hdr, q)
			return
		}
		r.breaker.recordFailure(ns, r.now())
	}
	r.writeReply(cfg.virtualIP, clientPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, false, dnsmessage.RCodeServerFailure, q, nil))
}

func (r *dnsResolver) forwardPublic(cfg *dnsConfig, clientPort uint16, query []byte, hdr dnsmessage.Header, q dnsmessage.Question) {
	now := r.now()
	var healthy, degraded []netip.AddrPort
	for _, ns := range cfg.underlay {
		if r.breaker.isDegraded(ns, now) {
			degraded = append(degraded, ns)
		} else {
			healthy = append(healthy, ns)
		}
	}
	// Prefer healthy underlay resolvers; if all are in cooldown (e.g., transient
	// cellular hiccup), still probe them rather than failing closed.
	ordered := healthy
	if len(ordered) == 0 {
		ordered = degraded
	} else if len(degraded) > 0 {
		ordered = append(ordered, degraded...)
	}
	for _, ns := range ordered {
		resp, err := r.queryUnderlay(ns, query, r.publicTimeout)
		if err == nil && len(resp) >= 12 {
			r.breaker.recordSuccess(ns)
			r.writeForwardedReply(cfg.virtualIP, clientPort, resp, hdr, q)
			return
		}
		r.breaker.recordFailure(ns, r.now())
	}
	r.writeReply(cfg.virtualIP, clientPort, buildDNSReply(hdr.ID, hdr.RecursionDesired, false, dnsmessage.RCodeServerFailure, q, nil))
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
	txID := binary.BigEndian.Uint16(query[0:2])
	ch := make(chan []byte, 1)

	r.pendingMu.Lock()
	var port uint16
	allocated := false
	for range dnsEphemeralSpan {
		r.nextPort = (r.nextPort + 1) % dnsEphemeralSpan
		candidate := dnsEphemeralMinPort + r.nextPort
		if _, exists := r.tunnelPending[candidate]; !exists {
			port = candidate
			r.tunnelPending[port] = tunnelPendingQuery{nsIP: nsIP, nsPort: nsPort, txID: txID, ch: ch}
			r.pendingCount.Add(1)
			allocated = true
			break
		}
	}
	r.pendingMu.Unlock()
	if !allocated {
		return nil, errors.New("tunnel DNS port pool exhausted")
	}
	defer func() {
		r.pendingMu.Lock()
		if cur, ok := r.tunnelPending[port]; ok && cur.ch == ch {
			delete(r.tunnelPending, port)
			r.pendingCount.Add(-1)
		}
		r.pendingMu.Unlock()
	}()

	pkt := r.buildIPv4UDP(r.engine.local, nsIP, port, nsPort, query)
	if !r.engine.sendTunnelDNS(externalCIDRs, nsIP, pkt) {
		return nil, errors.New("tunnel DNS path unavailable")
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp := <-ch:
		return resp, nil
	case <-timer.C:
		return nil, errors.New("tunnel DNS query timed out")
	case <-r.engine.shutdown:
		return nil, net.ErrClosed
	}
}

// consumeTunnelReply intercepts inbound UDP replies destined to an active
// synthetic tunnel DNS port and delivers them to the waiting query goroutine.
func (r *dnsResolver) consumeTunnelReply(packet []byte) bool {
	if r.pendingCount.Load() == 0 {
		return false
	}
	srcIP, dstIP, srcPort, dstPort, payload, ok := parseIPv4UDP(packet)
	if !ok || dstIP != r.engine.local || len(payload) < 12 || payload[2]&0x80 == 0 {
		return false
	}
	txID := binary.BigEndian.Uint16(payload[0:2])
	r.pendingMu.Lock()
	entry, exists := r.tunnelPending[dstPort]
	if exists && entry.nsIP == srcIP && entry.nsPort == srcPort && entry.txID == txID {
		delete(r.tunnelPending, dstPort)
		r.pendingCount.Add(-1)
	} else {
		exists = false
	}
	r.pendingMu.Unlock()
	if !exists {
		return false
	}
	resp := append([]byte(nil), payload...)
	select {
	case entry.ch <- resp:
	default:
	}
	return true
}

func (r *dnsResolver) writeForwardedReply(virtualIP uint32, clientPort uint16, resp []byte, hdr dnsmessage.Header, q dnsmessage.Question) {
	if len(resp) > dnsMaxReplyPayload {
		r.writeReply(virtualIP, clientPort, buildDNSTruncated(hdr.ID, hdr.RecursionDesired, q))
		return
	}
	r.writeReply(virtualIP, clientPort, resp)
}

func (r *dnsResolver) writeReply(virtualIP uint32, clientPort uint16, payload []byte) {
	if len(payload) == 0 {
		return
	}
	pkt := r.buildIPv4UDP(virtualIP, r.engine.local, 53, clientPort, payload)
	buf := make([]byte, dnsTunWriteOffset+len(pkt))
	copy(buf[dnsTunWriteOffset:], pkt)
	_, _ = r.engine.tun.Write([][]byte{buf}, dnsTunWriteOffset)
}

func (r *dnsResolver) buildIPv4UDP(srcIP, dstIP uint32, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(r.ipID.Add(1)))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // Don't Fragment
	pkt[8] = 64                                  // TTL
	pkt[9] = 17                                  // UDP
	binary.BigEndian.PutUint32(pkt[12:16], srcIP)
	binary.BigEndian.PutUint32(pkt[16:20], dstIP)
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	binary.BigEndian.PutUint16(pkt[26:28], udpIPv4Checksum(srcIP, dstIP, pkt[20:]))
	return pkt
}

func parseIPv4UDP(packet []byte) (srcIP, dstIP uint32, srcPort, dstPort uint16, payload []byte, ok bool) {
	if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != 17 {
		return 0, 0, 0, 0, nil, false
	}
	if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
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
	srcIP = binary.BigEndian.Uint32(packet[12:16])
	dstIP = binary.BigEndian.Uint32(packet[16:20])
	srcPort = binary.BigEndian.Uint16(packet[ihl : ihl+2])
	dstPort = binary.BigEndian.Uint16(packet[ihl+2 : ihl+4])
	return srcIP, dstIP, srcPort, dstPort, packet[ihl+8 : ihl+udpLen], true
}

func ipv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func udpIPv4Checksum(srcIP, dstIP uint32, udp []byte) uint16 {
	var sum uint32
	sum += (srcIP >> 16) + (srcIP & 0xffff)
	sum += (dstIP >> 16) + (dstIP & 0xffff)
	sum += 17 // IPPROTO_UDP
	sum += uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	csum := ^uint16(sum)
	if csum == 0 {
		return 0xffff
	}
	return csum
}

func buildDNSReply(id uint16, rd, aa bool, rcode dnsmessage.RCode, q dnsmessage.Question, aRecord *[4]byte) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID:                 id,
		Response:           true,
		Authoritative:      aa,
		RecursionDesired:   rd,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(q)
	if aRecord != nil {
		_ = b.StartAnswers()
		_ = b.AResource(
			dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			},
			dnsmessage.AResource{A: *aRecord},
		)
	}
	out, _ := b.Finish()
	return out
}

func buildDNSTruncated(id uint16, rd bool, q dnsmessage.Question) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, 64), dnsmessage.Header{
		ID:                 id,
		Response:           true,
		Truncated:          true,
		RecursionDesired:   rd,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	out, _ := b.Finish()
	return out
}

func buildDNSError(id uint16, rd bool, rcode dnsmessage.RCode) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, 32), dnsmessage.Header{
		ID:                 id,
		Response:           true,
		RecursionDesired:   rd,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	out, _ := b.Finish()
	return out
}
