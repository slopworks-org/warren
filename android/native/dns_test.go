package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func buildDNSQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	requireOK(t, b.StartQuestions())
	requireOK(t, b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}))
	out, err := b.Finish()
	requireOK(t, err)
	return out
}

func sendDNSQuery(t *testing.T, dst chan<- []byte, port, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	pkt := buildIPv4UDP(0, testClientIP, testControlIP, port, 53, buildDNSQuery(t, id, name, qtype))
	dst <- pkt
	return pkt
}

func verifyIPv4UDPChecksums(t *testing.T, pkt []byte) {
	t.Helper()
	if c := rfc1071(0, pkt[:20]); c != 0 {
		t.Fatalf("invalid IPv4 header checksum: %04x", c)
	}
	srcIP, dstIP, udp := binary.BigEndian.Uint32(pkt[12:16]), binary.BigEndian.Uint32(pkt[16:20]), pkt[20:]
	if c := rfc1071((srcIP>>16)+(srcIP&0xffff)+(dstIP>>16)+(dstIP&0xffff)+17+uint32(len(udp)), udp); c != 0 {
		t.Fatalf("invalid UDP checksum verification: %04x", c)
	}
}

type parsedDNSReply struct {
	srcIP, dstIP     uint32
	srcPort, dstPort uint16
	hdr              dnsmessage.Header
	answers          []dnsmessage.Resource
}

func parseDNSReplyPacket(t *testing.T, pkt []byte) parsedDNSReply {
	t.Helper()
	verifyIPv4UDPChecksums(t, pkt)
	srcIP, dstIP, srcPort, dstPort, payload, ok := parseIPv4UDP(pkt)
	if !ok {
		t.Fatal("reply packet is not valid IPv4 UDP")
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(payload)
	requireOK(t, err)
	requireOK(t, p.SkipAllQuestions())
	answers, err := p.AllAnswers()
	requireOK(t, err)
	return parsedDNSReply{srcIP, dstIP, srcPort, dstPort, hdr, answers}
}

func readDNSReply(t *testing.T, ch <-chan []byte, timeout time.Duration) parsedDNSReply {
	t.Helper()
	select {
	case pkt := <-ch:
		return parseDNSReplyPacket(t, pkt)
	case <-time.After(timeout):
		t.Fatal("timed out waiting for DNS reply on TUN")
		return parsedDNSReply{}
	}
}

func answerMockDNS(payload []byte, records map[string][4]byte) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(payload)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	qname := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	if ip, ok := records[qname]; ok && q.Type == dnsmessage.TypeA {
		return buildDNSReply(hdr.ID, hdr.RecursionDesired, true, false, dnsmessage.RCodeSuccess, &q, &ip)
	}
	return buildDNSReply(hdr.ID, hdr.RecursionDesired, true, false, dnsmessage.RCodeNameError, &q, nil)
}

// startMockUDPDNS starts a loopback UDP DNS server. If records is nil, it silently drops queries.
func startMockUDPDNS(t *testing.T, records map[string][4]byte) (string, *atomic.Int32) {
	t.Helper()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	requireOK(t, err)
	var hits atomic.Int32
	done := make(chan struct{})
	t.Cleanup(func() { _ = sock.Close(); <-done })
	go func() {
		defer close(done)
		var buf [2048]byte
		for {
			n, addr, err := sock.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				if records != nil && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
			hits.Add(1)
			if records == nil {
				continue
			}
			if resp := answerMockDNS(buf[:n], records); resp != nil {
				_, _ = sock.WriteToUDPAddrPort(resp, addr)
			}
		}
	}()
	return sock.LocalAddr().String(), &hits
}

func startTunDNSResponder(t *testing.T, tun *memoryTun, replyFn func([]byte), nsIP uint32, records map[string][4]byte, drop *atomic.Bool, hits *atomic.Int32) {
	t.Helper()
	stop, done := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(stop); <-done })
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-tun.done:
				return
			case pkt := <-tun.written:
				srcIP, dstIP, srcPort, dstPort, payload, ok := parseIPv4UDP(pkt)
				if !ok || dstIP != nsIP || dstPort != 53 {
					continue
				}
				if hits != nil {
					hits.Add(1)
				}
				if drop != nil && drop.Load() {
					continue
				}
				if resp := answerMockDNS(payload, records); resp != nil {
					replyFn(buildIPv4UDP(0, nsIP, srcIP, 53, srcPort, resp))
				}
			}
		}
	}()
}

func expectAnswerA(t *testing.T, rep parsedDNSReply, want [4]byte) {
	t.Helper()
	if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 || rep.answers[0].Body.(*dnsmessage.AResource).A != want {
		t.Fatalf("unexpected A reply (want %v): %+v", want, rep)
	}
}

func TestDNSInternalNamesAndUnderlayPublicForwarding(t *testing.T) {
	clientTun := memory()
	e, err := newEngine(clientTun, testClientIP, testControlIP, 7180, func() time.Duration { return time.Second })
	requireOK(t, err)
	t.Cleanup(e.close)

	publicAddr, publicHits := startMockUDPDNS(t, map[string][4]byte{"example.com": {93, 184, 216, 34}})

	// Forwarding intentionally false to verify DNS works even while tunnel is reconnecting.
	e.setForwarding(false)
	requireOK(t, e.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\nhub_cidr=10.77.0.0/16\ndomain=warren.internal\nhost=nas 10.77.0.4\nhost=phone 10.77.0.2\nunderlay="+publicAddr))

	// 1. Internal A record (case-insensitive).
	sendDNSQuery(t, clientTun.read, 40001, 0x1001, "NAS.Warren.Internal", dnsmessage.TypeA)
	rep := readDNSReply(t, clientTun.written, 2*time.Second)
	if rep.srcIP != testControlIP || rep.dstIP != testClientIP || rep.srcPort != 53 || rep.dstPort != 40001 ||
		rep.hdr.ID != 0x1001 || !rep.hdr.Authoritative || !rep.hdr.RecursionAvailable || rep.answers[0].Header.TTL != 60 {
		t.Fatalf("unexpected reply metadata: %+v", rep)
	}
	expectAnswerA(t, rep, [4]byte{10, 77, 0, 4})

	// 2. Internal AAAA and domain apex return authoritative NOERROR (NODATA).
	for i, tc := range []struct {
		name  string
		qtype dnsmessage.Type
	}{{"nas.warren.internal", dnsmessage.TypeAAAA}, {"warren.internal", dnsmessage.TypeA}} {
		sendDNSQuery(t, clientTun.read, uint16(40002+i), uint16(0x1002+i), tc.name, tc.qtype)
		rep = readDNSReply(t, clientTun.written, 2*time.Second)
		if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 0 || !rep.hdr.Authoritative {
			t.Fatalf("expected authoritative NODATA for %s, got %+v", tc.name, rep)
		}
	}

	// 3. Unknown host and nested label return authoritative NXDOMAIN without leaking to public DNS.
	for i, qname := range []string{"unknown.warren.internal", "sub.nas.warren.internal"} {
		sendDNSQuery(t, clientTun.read, uint16(40010+i), uint16(0x1010+i), qname, dnsmessage.TypeA)
		rep = readDNSReply(t, clientTun.written, 2*time.Second)
		if rep.hdr.RCode != dnsmessage.RCodeNameError || !rep.hdr.Authoritative {
			t.Fatalf("expected authoritative NXDOMAIN for %s, got %+v", qname, rep.hdr)
		}
	}
	if publicHits.Load() != 0 {
		t.Fatalf("internal domain queries leaked to public DNS (%d hits)", publicHits.Load())
	}

	// 4. Public internet query forwards over protected underlay socket even when e.forwarding == false.
	sendDNSQuery(t, clientTun.read, 40020, 0x1020, "example.com", dnsmessage.TypeA)
	rep = readDNSReply(t, clientTun.written, 2*time.Second)
	if rep.hdr.ID != 0x1020 {
		t.Fatalf("ID mismatch: %+v", rep.hdr)
	}
	expectAnswerA(t, rep, [4]byte{93, 184, 216, 34})
	if publicHits.Load() != 1 {
		t.Fatalf("expected 1 public DNS hit, got %d", publicHits.Load())
	}
}

func TestDNSSplitMultiGatewayLongestSuffixAndDeadUpstreamResilience(t *testing.T) {
	const (
		gw1NSIP = 0x0a320035 // 10.50.0.53 (inside 10.50.0.0/24)
		gw2NSIP = 0x0a3c0035 // 10.60.0.53 (inside 10.60.0.0/24)
	)
	lab := newTwoGatewayLab(t, 64)

	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	lab.client.dns.now = func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return fakeNow }
	lab.client.dns.splitTimeout = 350 * time.Millisecond

	var gw1Drop atomic.Bool
	var gw1Hits, gw2Hits atomic.Int32
	sendTun := func(tun *memoryTun) func([]byte) {
		return func(pkt []byte) {
			select {
			case tun.read <- pkt:
			case <-tun.done:
			}
		}
	}
	startTunDNSResponder(t, lab.gw1Tun, sendTun(lab.gw1Tun), gw1NSIP, map[string][4]byte{
		"app.corp1.local": {10, 50, 0, 10}, "api.corp1.local": {10, 50, 0, 11},
	}, &gw1Drop, &gw1Hits)
	startTunDNSResponder(t, lab.gw2Tun, sendTun(lab.gw2Tun), gw2NSIP, map[string][4]byte{
		"db.corp2.local": {10, 60, 0, 20}, "svc.sub.corp1.local": {10, 60, 0, 99},
	}, nil, &gw2Hits)
	publicAddr, publicHits := startMockUDPDNS(t, map[string][4]byte{"example.com": {93, 184, 216, 34}})

	requireOK(t, lab.client.configurePeers(lab.clientUAPI([]string{"10.50.0.0/24"}, []string{"10.60.0.0/24"}), "10.77.0.3\n10.77.0.4", lab.clientSpec, lab.now()+testAuthorizationTTL))
	lab.registerAll(t)

	requireOK(t, lab.client.dns.configure(strings.Join([]string{
		"enabled=1", "virtual_ip=10.77.0.1", "hub_cidr=10.77.0.0/16", "domain=warren.internal", "host=nas 10.77.0.4",
		"rule=corp1.local 10.50.0.53", "rule=sub.corp1.local 10.60.0.53", "rule=corp2.local 10.60.0.53", "underlay=" + publicAddr,
	}, "\n")))

	// Dispatch 4 simultaneous queries across GW1, GW2, longest-suffix override, and public DNS.
	want := map[uint16][4]byte{
		41001: {10, 50, 0, 10}, 41002: {10, 60, 0, 20}, 41003: {10, 60, 0, 99}, 41004: {93, 184, 216, 34},
	}
	sendDNSQuery(t, lab.clientTun.read, 41001, 0x2001, "app.corp1.local", dnsmessage.TypeA)
	sendDNSQuery(t, lab.clientTun.read, 41002, 0x2002, "db.corp2.local", dnsmessage.TypeA)
	sendDNSQuery(t, lab.clientTun.read, 41003, 0x2003, "svc.sub.corp1.local", dnsmessage.TypeA)
	sendDNSQuery(t, lab.clientTun.read, 41004, 0x2004, "example.com", dnsmessage.TypeA)
	for range 4 {
		rep := readDNSReply(t, lab.clientTun.written, 3*time.Second)
		expectAnswerA(t, rep, want[rep.dstPort])
	}
	if publicHits.Load() != 1 {
		t.Fatalf("expected 1 public DNS hit, got %d", publicHits.Load())
	}

	// Resilience test: Gateway 1 drops all packets while healthy queries complete without stalling.
	gw1Drop.Store(true)
	start := time.Now()
	sendDNSQuery(t, lab.clientTun.read, 42001, 0x3001, "app.corp1.local", dnsmessage.TypeA)
	sendDNSQuery(t, lab.clientTun.read, 42002, 0x3002, "db.corp2.local", dnsmessage.TypeA)
	sendDNSQuery(t, lab.clientTun.read, 42003, 0x3003, "nas.warren.internal", dnsmessage.TypeA)
	sendDNSQuery(t, lab.clientTun.read, 42004, 0x3004, "example.com", dnsmessage.TypeA)
	for range 4 {
		rep := readDNSReply(t, lab.clientTun.written, 3*time.Second)
		if rep.dstPort == 42001 {
			if rep.hdr.RCode != dnsmessage.RCodeServerFailure {
				t.Fatalf("expected SERVFAIL for dead GW1, got %v", rep.hdr.RCode)
			}
		} else {
			if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 || time.Since(start) > 200*time.Millisecond {
				t.Fatalf("healthy query %d failed or stalled (%v): %+v", rep.dstPort, time.Since(start), rep)
			}
		}
	}

	// Trigger 2 more failures (total 3 consecutive) to trip GW1's circuit breaker.
	for i := range 2 {
		sendDNSQuery(t, lab.clientTun.read, uint16(42100+i), uint16(0x3100+i), "api.corp1.local", dnsmessage.TypeA)
		if rep := readDNSReply(t, lab.clientTun.written, 2*time.Second); rep.hdr.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("expected SERVFAIL, got %v", rep.hdr.RCode)
		}
	}

	// Circuit breaker open: must fail fast (<50ms) without sending a packet to GW1.
	hitsBefore, fastStart := gw1Hits.Load(), time.Now()
	sendDNSQuery(t, lab.clientTun.read, 42200, 0x3200, "app.corp1.local", dnsmessage.TypeA)
	if rep := readDNSReply(t, lab.clientTun.written, time.Second); rep.hdr.RCode != dnsmessage.RCodeServerFailure || time.Since(fastStart) > 50*time.Millisecond || gw1Hits.Load() != hitsBefore {
		t.Fatalf("circuit breaker failed: rcode=%v dur=%v hits=%d->%d", rep.hdr.RCode, time.Since(fastStart), hitsBefore, gw1Hits.Load())
	}

	// Restore GW1 and advance past the 10s cooldown; next query must succeed.
	gw1Drop.Store(false)
	clockMu.Lock()
	fakeNow = fakeNow.Add(dnsBreakerCooldown + time.Second)
	clockMu.Unlock()
	sendDNSQuery(t, lab.clientTun.read, 42300, 0x3300, "app.corp1.local", dnsmessage.TypeA)
	expectAnswerA(t, readDNSReply(t, lab.clientTun.written, 2*time.Second), [4]byte{10, 50, 0, 10})
}

func TestDNSLiveConfigUpdateDisableAndReEnable(t *testing.T) {
	lab := newNativeLab(t)
	e, clientTun := lab.peers[0].engine, lab.peers[0].tun

	requireOK(t, e.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\ndomain=warren.internal\nhost=nas 10.77.0.4\n"))
	sendDNSQuery(t, clientTun.read, 43001, 0x4001, "nas.warren.internal", dnsmessage.TypeA)
	expectAnswerA(t, readDNSReply(t, clientTun.written, 2*time.Second), [4]byte{10, 77, 0, 4})

	// Live update in place: replace host "nas" with "srv".
	requireOK(t, e.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\ndomain=warren.internal\nhost=srv 10.77.0.9\n"))
	sendDNSQuery(t, clientTun.read, 43002, 0x4002, "nas.warren.internal", dnsmessage.TypeA)
	if rep := readDNSReply(t, clientTun.written, 2*time.Second); rep.hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN for removed host, got %v", rep.hdr.RCode)
	}
	sendDNSQuery(t, clientTun.read, 43003, 0x4003, "srv.warren.internal", dnsmessage.TypeA)
	expectAnswerA(t, readDNSReply(t, clientTun.written, 2*time.Second), [4]byte{10, 77, 0, 9})

	// Disable DNS: UDP/53 passes through to hub instead of being intercepted.
	requireOK(t, e.dns.configure("enabled=0\n"))
	rawQuery := sendDNSQuery(t, clientTun.read, 43004, 0x4004, "srv.warren.internal", dnsmessage.TypeA)
	select {
	case pkt := <-lab.hubTun.written:
		if len(pkt) != len(rawQuery) {
			t.Fatalf("unexpected packet forwarded to hub when DNS disabled")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("packet did not pass through to hub when DNS disabled")
	}

	// Re-enable DNS: interception resumes cleanly.
	requireOK(t, e.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\ndomain=warren.internal\nhost=srv 10.77.0.9\n"))
	sendDNSQuery(t, clientTun.read, 43005, 0x4005, "srv.warren.internal", dnsmessage.TypeA)
	expectAnswerA(t, readDNSReply(t, clientTun.written, 2*time.Second), [4]byte{10, 77, 0, 9})

	if fd := e.dns.v4Sock.fd(); fd < 0 {
		t.Fatalf("expected valid IPv4 DNS socket fd, got %d", fd)
	}
}

func TestDNSResolverRejectsMalformedConfigAndSelfLoop(t *testing.T) {
	clientTun := memory()
	e, err := newEngine(clientTun, testClientIP, testControlIP, 7180, func() time.Duration { return time.Second })
	requireOK(t, err)
	t.Cleanup(e.close)

	for _, bad := range []string{
		"garbage", "enabled=maybe", "virtual_ip=not-an-ip", "host=onlylabel", "rule=corp.local",
		"rule=corp.local ::1", "hub_cidr=not-a-cidr", "external_cidr=not-a-cidr", "external_cidr=fd00::/64", "unknown_key=1",
	} {
		if err := e.dns.configure(bad); err == nil {
			t.Fatalf("expected error for bad DNS config %q", bad)
		}
	}

	requireOK(t, e.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\nrule=loop.local 10.77.0.1\n"))
	start := time.Now()
	sendDNSQuery(t, clientTun.read, 44001, 0x5001, "a.loop.local", dnsmessage.TypeA)
	if rep := readDNSReply(t, clientTun.written, 2*time.Second); rep.hdr.RCode != dnsmessage.RCodeServerFailure || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("self-loop query did not fail fast with SERVFAIL: %v (%v)", rep.hdr.RCode, time.Since(start))
	}
}

func TestDNSHubRoutedOverlayNameserver(t *testing.T) {
	lab := newNativeLab(t)
	client, clientTun := lab.peers[0].engine, lab.peers[0].tun
	const overlayNS = 0x0a4d0053 // 10.77.0.83 on overlay behind hub

	startTunDNSResponder(t, lab.hubTun, lab.hubPort.enqueue, overlayNS, map[string][4]byte{"app.overlay.local": {10, 77, 1, 2}}, nil, nil)
	requireOK(t, client.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\nhub_cidr=10.77.0.0/16\nrule=overlay.local 10.77.0.83"))

	sendDNSQuery(t, clientTun.read, 45001, 0x6001, "app.overlay.local", dnsmessage.TypeA)
	expectAnswerA(t, readDNSReply(t, clientTun.written, 2*time.Second), [4]byte{10, 77, 1, 2})

	// When forwarding is disabled, hub-routed overlay nameserver fails fast.
	client.setForwarding(false)
	start := time.Now()
	sendDNSQuery(t, clientTun.read, 45002, 0x6002, "app.overlay.local", dnsmessage.TypeA)
	if rep := readDNSReply(t, clientTun.written, 2*time.Second); rep.hdr.RCode != dnsmessage.RCodeServerFailure || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("expected fast SERVFAIL when forwarding disabled, got %v (%v)", rep.hdr.RCode, time.Since(start))
	}
}

func TestDNSExternalCIDRFailsClosedWithoutUnderlayOrHubLeak(t *testing.T) {
	lab := newNativeLab(t)
	client, clientTun := lab.peers[0].engine, lab.peers[0].tun

	underlayNS, underlayHits := startMockUDPDNS(t, map[string][4]byte{"secret.corp.local": {10, 50, 0, 10}})
	publicAddr, publicHits := startMockUDPDNS(t, map[string][4]byte{"example.com": {93, 184, 216, 34}})

	requireOK(t, client.dns.configure(strings.Join([]string{
		"enabled=1", "virtual_ip=10.77.0.1", "hub_cidr=10.77.0.0/16",
		"external_cidr=127.0.0.0/8", "external_cidr=10.50.0.0/24",
		"rule=corp.local " + underlayNS, "rule=office.local 10.50.0.53", "underlay=" + publicAddr,
	}, "\n")))

	for i, name := range []string{"secret.corp.local", "app.office.local"} {
		start := time.Now()
		sendDNSQuery(t, clientTun.read, uint16(46001+i), uint16(0x7001+i), name, dnsmessage.TypeA)
		if rep := readDNSReply(t, clientTun.written, 2*time.Second); rep.hdr.RCode != dnsmessage.RCodeServerFailure || time.Since(start) > 200*time.Millisecond {
			t.Fatalf("expected fast SERVFAIL for %s, got %v (%v)", name, rep.hdr.RCode, time.Since(start))
		}
	}
	expectNoPacket(t, lab.hubTun.written, 100*time.Millisecond, "external_cidr split-DNS query leaked to hub")
	if underlayHits.Load() != 0 || publicHits.Load() != 0 {
		t.Fatalf("external_cidr split-DNS query leaked: underlay=%d public=%d", underlayHits.Load(), publicHits.Load())
	}
}

func TestDNSZonedIPv6UnderlayParsingAndMatching(t *testing.T) {
	cfg, err := parseDNSConfig("enabled=1\nvirtual_ip=10.77.0.1\nunderlay=fe80::1%wlan0,[fe80::2%wlan0]:5353,1.1.1.1", testControlIP)
	requireOK(t, err)
	if len(cfg.underlay) != 3 ||
		cfg.underlay[0].Addr().Zone() != "wlan0" || cfg.underlay[0].Port() != 53 ||
		cfg.underlay[1].Addr().Zone() != "wlan0" || cfg.underlay[1].Port() != 5353 ||
		cfg.underlay[2].String() != "1.1.1.1:53" {
		t.Fatalf("unexpected parsed underlay: %v", cfg.underlay)
	}

	zWlan, zEth, zNone := netip.MustParseAddrPort("[fe80::1%wlan0]:53"), netip.MustParseAddrPort("[fe80::1%eth0]:53"), netip.MustParseAddrPort("[fe80::1]:53")
	if !sameUnderlayEndpoint(zWlan, zWlan) || sameUnderlayEndpoint(zWlan, zEth) || sameUnderlayEndpoint(zWlan, zNone) {
		t.Fatal("zoned endpoint matching semantics broken")
	}

	ifaces, err := net.Interfaces()
	requireOK(t, err)
	for _, ifi := range ifaces {
		if ifi.Index > 0 && ifi.Name != "" {
			byName := netip.MustParseAddrPort(fmt.Sprintf("[fe80::1%%%s]:53", ifi.Name))
			byIdx := netip.MustParseAddrPort(fmt.Sprintf("[fe80::1%%%s]:53", strconv.Itoa(ifi.Index)))
			if !sameUnderlayEndpoint(byName, byIdx) || !sameUnderlayEndpoint(byIdx, byName) {
				t.Fatalf("expected zone name %q and index %d to match", ifi.Name, ifi.Index)
			}
			break
		}
	}
}

func TestDNSConcurrencyIsolationDeadZoneDoesNotStarveLocalOrPublic(t *testing.T) {
	clientTun := memoryBuf(128)
	e, err := newEngine(clientTun, testClientIP, testControlIP, 7180, func() time.Duration { return time.Second })
	requireOK(t, err)
	t.Cleanup(e.close)

	deadAddr, _ := startMockUDPDNS(t, nil)
	healthySplitAddr, _ := startMockUDPDNS(t, map[string][4]byte{"ok.healthy.local": {10, 60, 0, 5}})
	publicAddr, _ := startMockUDPDNS(t, map[string][4]byte{"example.com": {93, 184, 216, 34}})

	e.dns.splitTimeout, e.dns.publicTimeout = 800*time.Millisecond, 800*time.Millisecond
	requireOK(t, e.dns.configure(strings.Join([]string{
		"enabled=1", "virtual_ip=10.77.0.1", "hub_cidr=10.77.0.0/16", "domain=warren.internal", "host=nas 10.77.0.4",
		"rule=dead.local " + deadAddr, "rule=healthy.local " + healthySplitAddr, "underlay=" + publicAddr,
	}, "\n")))

	for i := range 48 {
		sendDNSQuery(t, clientTun.read, uint16(47000+i), uint16(0x8000+i), fmt.Sprintf("h%d.dead.local", i), dnsmessage.TypeA)
	}
	start := time.Now()
	want := map[uint16][4]byte{48001: {10, 77, 0, 4}, 48002: {93, 184, 216, 34}, 48003: {10, 60, 0, 5}}
	sendDNSQuery(t, clientTun.read, 48001, 0x8101, "nas.warren.internal", dnsmessage.TypeA)
	sendDNSQuery(t, clientTun.read, 48002, 0x8102, "example.com", dnsmessage.TypeA)
	sendDNSQuery(t, clientTun.read, 48003, 0x8103, "ok.healthy.local", dnsmessage.TypeA)

	got := make(map[uint16]time.Duration)
	deadline := time.After(400 * time.Millisecond)
	for len(got) < len(want) {
		select {
		case pkt := <-clientTun.written:
			rep := parseDNSReplyPacket(t, pkt)
			if expectedIP, tracked := want[rep.dstPort]; tracked {
				expectAnswerA(t, rep, expectedIP)
				got[rep.dstPort] = time.Since(start)
			}
		case <-deadline:
			t.Fatalf("dead-zone flood starved healthy queries; completed=%v", got)
		}
	}
	for port, dur := range got {
		if dur > 250*time.Millisecond {
			t.Fatalf("healthy query on port %d stalled for %v during dead-zone burst", port, dur)
		}
	}
}

func TestDNSUnderlayHealthDemotionAndAllDegradedRecovery(t *testing.T) {
	clientTun := memoryBuf(32)
	e, err := newEngine(clientTun, testClientIP, testControlIP, 7180, func() time.Duration { return time.Second })
	requireOK(t, err)
	t.Cleanup(e.close)

	deadPrimary, deadHits := startMockUDPDNS(t, nil)
	healthySecondary, secondaryHits := startMockUDPDNS(t, map[string][4]byte{"example.com": {93, 184, 216, 34}})

	fakeNow := time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC)
	e.dns.now = func() time.Time { return fakeNow }
	e.dns.publicTimeout = 200 * time.Millisecond

	requireOK(t, e.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\nunderlay="+deadPrimary+","+healthySecondary))

	for i := range dnsBreakerThreshold {
		sendDNSQuery(t, clientTun.read, uint16(49000+i), uint16(0x9000+i), "example.com", dnsmessage.TypeA)
		expectAnswerA(t, readDNSReply(t, clientTun.written, 2*time.Second), [4]byte{93, 184, 216, 34})
	}
	if deadHits.Load() != dnsBreakerThreshold || secondaryHits.Load() != dnsBreakerThreshold {
		t.Fatalf("unexpected hit counts before demotion: dead=%d secondary=%d", deadHits.Load(), secondaryHits.Load())
	}

	// Next query prefers healthySecondary directly with no timeout stall and no hit to deadPrimary.
	hitsBefore, fastStart := deadHits.Load(), time.Now()
	sendDNSQuery(t, clientTun.read, 49010, 0x9010, "example.com", dnsmessage.TypeA)
	expectAnswerA(t, readDNSReply(t, clientTun.written, time.Second), [4]byte{93, 184, 216, 34})
	if time.Since(fastStart) > 100*time.Millisecond || deadHits.Load() != hitsBefore {
		t.Fatalf("demoted primary hit or stalled: dur=%v hits=%d->%d", time.Since(fastStart), hitsBefore, deadHits.Load())
	}

	// All-degraded recovery: sole underlay server in cooldown is still probed and recovers.
	secondaryAP := netip.MustParseAddrPort(healthySecondary)
	for range dnsBreakerThreshold {
		e.dns.breaker.recordFailure(secondaryAP, fakeNow)
	}
	requireOK(t, e.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\nunderlay="+healthySecondary))
	if !e.dns.breaker.isDegraded(secondaryAP, fakeNow) {
		t.Fatal("expected secondary to still be marked degraded before probe")
	}
	sendDNSQuery(t, clientTun.read, 49011, 0x9011, "example.com", dnsmessage.TypeA)
	expectAnswerA(t, readDNSReply(t, clientTun.written, time.Second), [4]byte{93, 184, 216, 34})
	if e.dns.breaker.isDegraded(secondaryAP, fakeNow) {
		t.Fatal("expected breaker state to clear after successful recovery probe")
	}
}

func TestDNSIgnoresNonResponseQRAndPrunesBreakerOnConfigure(t *testing.T) {
	const nsIP = 0x0a320035
	clientTun := memory()
	e, err := newEngine(clientTun, testClientIP, testControlIP, 7180, func() time.Duration { return time.Second })
	requireOK(t, err)
	t.Cleanup(e.close)

	ch := make(chan []byte, 1)
	e.dns.tunnelPending.mu.Lock()
	e.dns.tunnelPending.items[50000] = tunnelPendingQuery{nsIP: nsIP, nsPort: 53, txID: 0xabcd, ch: ch}
	e.dns.tunnelPending.count.Add(1)
	e.dns.tunnelPending.mu.Unlock()

	if e.dns.consumeTunnelReply(buildIPv4UDP(0, nsIP, testClientIP, 53, 50000, buildDNSQuery(t, 0xabcd, "app.corp.local", dnsmessage.TypeA))) {
		t.Fatal("consumeTunnelReply must ignore DNS packets with QR=0")
	}
	if !e.dns.consumeTunnelReply(buildIPv4UDP(0, nsIP, testClientIP, 53, 50000, buildDNSReply(0xabcd, true, false, false, dnsmessage.RCodeSuccess, nil, nil))) {
		t.Fatal("consumeTunnelReply should accept DNS packets with QR=1")
	}

	staleNS, keptNS := netip.MustParseAddrPort("10.99.0.53:53"), netip.MustParseAddrPort("10.50.0.53:53")
	now := time.Now()
	for range dnsBreakerThreshold {
		e.dns.breaker.recordFailure(staleNS, now)
		e.dns.breaker.recordFailure(keptNS, now)
	}
	requireOK(t, e.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\nrule=corp.local 10.50.0.53\n"))

	e.dns.breaker.mu.Lock()
	_, hasStale := e.dns.breaker.states[staleNS]
	_, hasKept := e.dns.breaker.states[keptNS]
	e.dns.breaker.mu.Unlock()
	if hasStale || !hasKept {
		t.Fatalf("unexpected breaker pruning result: hasStale=%v hasKept=%v", hasStale, hasKept)
	}
}

func TestDNSExitModeTunnelsPublicQueriesAndFailsClosedWithoutUnderlayLeak(t *testing.T) {
	const exitDNSIP = 0x01010101 // 1.1.1.1
	lab := newTwoGatewayLab(t, 64)

	underlayAddr, underlayHits := startMockUDPDNS(t, map[string][4]byte{
		"example.com": {93, 184, 216, 34},
		"leak.test":   {198, 51, 100, 1},
	})
	var exitDNSHits atomic.Int32
	startTunDNSResponder(t, lab.gw1Tun, func(pkt []byte) {
		select {
		case lab.gw1Tun.read <- pkt:
		case <-lab.gw1Tun.done:
		}
	}, exitDNSIP, map[string][4]byte{
		"example.com": {93, 184, 216, 34},
	}, nil, &exitDNSHits)

	lab.client.setExit(testGW1IP, true)
	requireOK(t, lab.client.configurePeers(
		lab.clientUAPI([]string{"0.0.0.0/0"}, nil),
		"10.77.0.3\n10.77.0.4",
		lab.clientSpec,
		lab.now()+testAuthorizationTTL,
	))
	lab.registerAll(t)

	// 1. Exit mode active even with enabled=0 (simulating acceptDns=false) and default exit servers (1.1.1.1, 9.9.9.9).
	requireOK(t, lab.client.dns.configure(strings.Join([]string{
		"enabled=0",
		"virtual_ip=10.77.0.1",
		"hub_cidr=10.77.0.0/16",
		"exit_mode=1",
		"exit_available=1",
		"underlay=" + underlayAddr,
	}, "\n")))

	sendDNSQuery(t, lab.clientTun.read, 51001, 0xa001, "example.com", dnsmessage.TypeA)
	expectAnswerA(t, readDNSReply(t, lab.clientTun.written, 3*time.Second), [4]byte{93, 184, 216, 34})
	if exitDNSHits.Load() != 1 || underlayHits.Load() != 0 {
		t.Fatalf("expected exit DNS via tunnel with zero underlay hits, got exit=%d underlay=%d",
			exitDNSHits.Load(), underlayHits.Load())
	}

	// 2. Exit mode + internal domain still answers local names and tunnels public queries.
	requireOK(t, lab.client.dns.configure(strings.Join([]string{
		"enabled=1",
		"virtual_ip=10.77.0.1",
		"hub_cidr=10.77.0.0/16",
		"domain=warren.internal",
		"host=nas 10.77.0.4",
		"exit_mode=1",
		"exit_available=1",
		"exit_servers=1.1.1.1",
		"underlay=" + underlayAddr,
	}, "\n")))
	sendDNSQuery(t, lab.clientTun.read, 51002, 0xa002, "nas.warren.internal", dnsmessage.TypeA)
	expectAnswerA(t, readDNSReply(t, lab.clientTun.written, 2*time.Second), [4]byte{10, 77, 0, 4})

	// 3. Exit unavailable -> immediate SERVFAIL with zero underlay and zero tunnel hits.
	lab.client.setExit(0, true)
	requireOK(t, lab.client.dns.configure(strings.Join([]string{
		"enabled=1",
		"virtual_ip=10.77.0.1",
		"hub_cidr=10.77.0.0/16",
		"domain=warren.internal",
		"host=nas 10.77.0.4",
		"rule=ext.test " + underlayAddr,
		"exit_mode=1",
		"exit_available=0",
		"exit_servers=1.1.1.1",
		"underlay=" + underlayAddr,
	}, "\n")))

	start := time.Now()
	sendDNSQuery(t, lab.clientTun.read, 51003, 0xa003, "example.com", dnsmessage.TypeA)
	if rep := readDNSReply(t, lab.clientTun.written, 2*time.Second); rep.hdr.RCode != dnsmessage.RCodeServerFailure || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("expected fast SERVFAIL when exit unavailable, got %v (%v)", rep.hdr.RCode, time.Since(start))
	}

	// Split rule pointing at a public/loopback server also fails closed without touching underlay.
	sendDNSQuery(t, lab.clientTun.read, 51004, 0xa004, "a.ext.test", dnsmessage.TypeA)
	if rep := readDNSReply(t, lab.clientTun.written, 2*time.Second); rep.hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL for split rule while exit unavailable, got %v", rep.hdr.RCode)
	}
	if underlayHits.Load() != 0 {
		t.Fatalf("underlay DNS leaked during exit mode (%d hits)", underlayHits.Load())
	}

	// Local internal names still resolve while exit node is unavailable!
	sendDNSQuery(t, lab.clientTun.read, 51005, 0xa005, "nas.warren.internal", dnsmessage.TypeA)
	expectAnswerA(t, readDNSReply(t, lab.clientTun.written, 2*time.Second), [4]byte{10, 77, 0, 4})
}
