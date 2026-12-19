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
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

func buildDNSQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:               id,
		RecursionDesired: true,
	})
	requireOK(t, b.StartQuestions())
	requireOK(t, b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}))
	out, err := b.Finish()
	requireOK(t, err)
	return out
}

func makeTestIPv4UDP(srcIP, dstIP uint32, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	pkt[8] = 64
	pkt[9] = 17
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

func verifyIPv4UDPChecksums(t *testing.T, pkt []byte) {
	t.Helper()
	if ipv4HeaderChecksum(pkt[:20]) != 0 {
		t.Fatalf("invalid IPv4 header checksum: %04x", ipv4HeaderChecksum(pkt[:20]))
	}
	srcIP := binary.BigEndian.Uint32(pkt[12:16])
	dstIP := binary.BigEndian.Uint32(pkt[16:20])
	udp := pkt[20:]
	var sum uint32
	sum += (srcIP >> 16) + (srcIP & 0xffff)
	sum += (dstIP >> 16) + (dstIP & 0xffff)
	sum += 17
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
	if uint16(sum) != 0xffff {
		t.Fatalf("invalid UDP checksum verification sum: %04x", uint16(sum))
	}
}

type parsedDNSReply struct {
	srcIP   uint32
	dstIP   uint32
	srcPort uint16
	dstPort uint16
	hdr     dnsmessage.Header
	answers []dnsmessage.Resource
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
	return parsedDNSReply{
		srcIP:   srcIP,
		dstIP:   dstIP,
		srcPort: srcPort,
		dstPort: dstPort,
		hdr:     hdr,
		answers: answers,
	}
}

func startMockUDPDNS(t *testing.T, records map[string][4]byte) (string, *atomic.Int32) {
	t.Helper()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	requireOK(t, err)
	var hits atomic.Int32
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = sock.Close()
		<-done
	})
	go func() {
		defer close(done)
		var buf [2048]byte
		for {
			n, addr, err := sock.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
			hits.Add(1)
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			qname := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
			var resp []byte
			if ip, ok := records[qname]; ok && q.Type == dnsmessage.TypeA {
				resp = buildDNSReply(hdr.ID, hdr.RecursionDesired, true, dnsmessage.RCodeSuccess, q, &ip)
			} else {
				resp = buildDNSReply(hdr.ID, hdr.RecursionDesired, true, dnsmessage.RCodeNameError, q, nil)
			}
			_, _ = sock.WriteToUDPAddrPort(resp, addr)
		}
	}()
	return sock.LocalAddr().String(), &hits
}

func startGatewayDNSResponder(t *testing.T, gtun *memoryTun, nsIP uint32, records map[string][4]byte, drop *atomic.Bool, hits *atomic.Int32) {
	t.Helper()
	stop := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		<-done
	})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-gtun.done:
				return
			case pkt := <-gtun.written:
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
				var p dnsmessage.Parser
				hdr, err := p.Start(payload)
				if err != nil {
					continue
				}
				q, err := p.Question()
				if err != nil {
					continue
				}
				qname := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
				var resp []byte
				if ip, ok := records[qname]; ok && q.Type == dnsmessage.TypeA {
					resp = buildDNSReply(hdr.ID, hdr.RecursionDesired, true, dnsmessage.RCodeSuccess, q, &ip)
				} else {
					resp = buildDNSReply(hdr.ID, hdr.RecursionDesired, true, dnsmessage.RCodeNameError, q, nil)
				}
				replyPkt := makeTestIPv4UDP(nsIP, srcIP, 53, srcPort, resp)
				select {
				case gtun.read <- replyPkt:
				case <-stop:
					return
				case <-gtun.done:
					return
				}
			}
		}
	}()
}

func readReplyByPort(t *testing.T, ch <-chan []byte, timeout time.Duration) parsedDNSReply {
	t.Helper()
	select {
	case pkt := <-ch:
		return parseDNSReplyPacket(t, pkt)
	case <-time.After(timeout):
		t.Fatal("timed out waiting for DNS reply on TUN")
		return parsedDNSReply{}
	}
}

func TestDNSInternalNamesAndUnderlayPublicForwarding(t *testing.T) {
	const (
		clientIP  = 0x0a4d0002 // 10.77.0.2
		controlIP = 0x0a4d0001 // 10.77.0.1
	)
	clientTun := memory()
	e, err := newEngine(clientTun, clientIP, controlIP, 7180, func() time.Duration { return time.Second })
	requireOK(t, err)
	t.Cleanup(e.close)

	publicAddr, publicHits := startMockUDPDNS(t, map[string][4]byte{
		"example.com": {93, 184, 216, 34},
	})

	// Forwarding intentionally false to verify DNS works even while tunnel is reconnecting!
	e.setForwarding(false)
	requireOK(t, e.setDNS(strings.Join([]string{
		"enabled=1",
		"virtual_ip=10.77.0.1",
		"hub_cidr=10.77.0.0/16",
		"domain=warren.internal",
		"host=nas 10.77.0.4",
		"host=phone 10.77.0.2",
		"underlay=" + publicAddr,
	}, "\n")))

	// 1. Internal A record (case-insensitive).
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 40001, 53, buildDNSQuery(t, 0x1001, "NAS.Warren.Internal", dnsmessage.TypeA))
	rep := readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.srcIP != controlIP || rep.dstIP != clientIP || rep.srcPort != 53 || rep.dstPort != 40001 {
		t.Fatalf("unexpected reply tuple: %+v", rep)
	}
	if rep.hdr.ID != 0x1001 || rep.hdr.RCode != dnsmessage.RCodeSuccess || !rep.hdr.Authoritative || !rep.hdr.RecursionAvailable {
		t.Fatalf("unexpected header: %+v", rep.hdr)
	}
	if len(rep.answers) != 1 || rep.answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 77, 0, 4} || rep.answers[0].Header.TTL != 60 {
		t.Fatalf("unexpected A answer: %+v", rep.answers)
	}

	// 2. Internal AAAA returns NOERROR (NODATA), not NXDOMAIN.
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 40002, 53, buildDNSQuery(t, 0x1002, "nas.warren.internal", dnsmessage.TypeAAAA))
	rep = readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 0 || !rep.hdr.Authoritative {
		t.Fatalf("expected authoritative NODATA for AAAA, got rcode=%v answers=%d", rep.hdr.RCode, len(rep.answers))
	}

	// 3. Domain apex returns NOERROR (NODATA).
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 40003, 53, buildDNSQuery(t, 0x1003, "warren.internal", dnsmessage.TypeA))
	rep = readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 0 || !rep.hdr.Authoritative {
		t.Fatalf("expected authoritative NODATA for domain apex, got %+v", rep.hdr)
	}

	// 4. Unknown host and nested label under internal domain return NXDOMAIN without leaking to public DNS.
	for i, qname := range []string{"unknown.warren.internal", "sub.nas.warren.internal"} {
		clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, uint16(40010+i), 53, buildDNSQuery(t, uint16(0x1010+i), qname, dnsmessage.TypeA))
		rep = readReplyByPort(t, clientTun.written, 2*time.Second)
		if rep.hdr.RCode != dnsmessage.RCodeNameError || !rep.hdr.Authoritative {
			t.Fatalf("expected authoritative NXDOMAIN for %s, got %+v", qname, rep.hdr)
		}
	}
	if publicHits.Load() != 0 {
		t.Fatalf("internal domain queries leaked to public DNS (%d hits)", publicHits.Load())
	}

	// 5. Public internet query forwards over protected underlay socket even when e.forwarding == false.
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 40020, 53, buildDNSQuery(t, 0x1020, "example.com", dnsmessage.TypeA))
	rep = readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.ID != 0x1020 || rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 ||
		rep.answers[0].Body.(*dnsmessage.AResource).A != [4]byte{93, 184, 216, 34} {
		t.Fatalf("unexpected public DNS reply: %+v", rep)
	}
	if publicHits.Load() != 1 {
		t.Fatalf("expected 1 public DNS hit, got %d", publicHits.Load())
	}
}

func TestDNSSplitMultiGatewayLongestSuffixAndDeadUpstreamResilience(t *testing.T) {
	var elapsed atomic.Int64
	elapsed.Store(int64(time.Second))
	now := func() time.Duration { return time.Duration(elapsed.Load()) }

	const (
		clientIP  = 0x0a4d0002 // 10.77.0.2
		gw1IP     = 0x0a4d0003 // 10.77.0.3
		gw2IP     = 0x0a4d0004 // 10.77.0.4
		controlIP = 0x0a4d0001 // 10.77.0.1
		gw1NSIP   = 0x0a320035 // 10.50.0.53 (inside 10.50.0.0/24)
		gw2NSIP   = 0x0a3c0035 // 10.60.0.53 (inside 10.60.0.0/24)
	)

	hubTun := memory()
	hubPort := newPort(hubTun)
	hubPort.fromPeer = func([]byte) bool { return true }
	hub := device.NewDevice(hubPort, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(hub.Close)
	requireOK(t, hub.Up())
	hubSecret, hubPublic := keys(t)

	clientTun := &memoryTun{read: make(chan []byte, 64), written: make(chan []byte, 64), done: make(chan struct{})}
	client, err := newEngine(clientTun, clientIP, controlIP, 7180, now)
	requireOK(t, err)
	client.setForwarding(true)
	t.Cleanup(client.close)

	// Controlled clock for circuit breaker cooldown testing.
	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	client.dns.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}
	client.dns.splitTimeout = 350 * time.Millisecond

	clientSecret, clientPublic := keys(t)
	requireOK(t, client.hub.IpcSet(uapi(clientSecret, hubPublic, listen(t, hub), "10.77.0.0/16")))
	requireOK(t, hub.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=10.77.0.2/32\n",
		hubSecret, clientPublic, listen(t, client.hub))))

	gw1Secret, gw1Public := keys(t)
	gw2Secret, gw2Public := keys(t)
	relayKeys := map[uint32][]byte{
		clientIP: make([]byte, 32),
		gw1IP:    make([]byte, 32),
		gw2IP:    make([]byte, 32),
	}
	for i := range 32 {
		relayKeys[clientIP][i] = 11
		relayKeys[gw1IP][i] = 22
		relayKeys[gw2IP][i] = 33
	}
	relayAddr, bound, _ := testBlindRelay(t, relayKeys)

	makeGateway := func(gwIP uint32, gwSecret string) (*memoryTun, *relayBind) {
		gtun := &memoryTun{read: make(chan []byte, 64), written: make(chan []byte, 64), done: make(chan struct{})}
		var dummy engine
		dummy.forwarding = true
		dummy.lease = time.Hour
		dummy.elapsed = now
		rb := &relayBind{Bind: conn.NewStdNetBind(), mu: &dummy.mu, ip: gwIP, elapsed: now, authorized: dummy.authorized}
		dev := device.NewDevice(gtun, rb, device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)
		requireOK(t, dev.Up())
		gwUAPI := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=e2ee/10.77.0.2\nallowed_ip=10.77.0.2/32\n",
			gwSecret, clientPublic)
		gwSpec := fmt.Sprintf("%s %x\n10.77.0.2 - %s", relayAddr, relayKeys[gwIP], clientPublic)
		_, err := rb.configure(gwSpec, gwUAPI)
		requireOK(t, err)
		requireOK(t, dev.IpcSet(gwUAPI))
		return gtun, rb
	}

	gw1Tun, gw1Bind := makeGateway(gw1IP, gw1Secret)
	gw2Tun, gw2Bind := makeGateway(gw2IP, gw2Secret)

	var gw1Drop atomic.Bool
	var gw1Hits, gw2Hits atomic.Int32
	startGatewayDNSResponder(t, gw1Tun, gw1NSIP, map[string][4]byte{
		"app.corp1.local": {10, 50, 0, 10},
		"api.corp1.local": {10, 50, 0, 11},
	}, &gw1Drop, &gw1Hits)
	startGatewayDNSResponder(t, gw2Tun, gw2NSIP, map[string][4]byte{
		"db.corp2.local":     {10, 60, 0, 20},
		"svc.sub.corp1.local": {10, 60, 0, 99},
	}, nil, &gw2Hits)

	publicAddr, publicHits := startMockUDPDNS(t, map[string][4]byte{
		"example.com": {93, 184, 216, 34},
	})

	clientUAPI := strings.Join([]string{
		"private_key=" + clientSecret,
		"replace_peers=true",
		"public_key=" + gw1Public,
		"endpoint=e2ee/10.77.0.3",
		"allowed_ip=10.77.0.3/32",
		"allowed_ip=10.50.0.0/24",
		"public_key=" + gw2Public,
		"endpoint=e2ee/10.77.0.4",
		"allowed_ip=10.77.0.4/32",
		"allowed_ip=10.60.0.0/24",
	}, "\n") + "\n"
	clientSpec := fmt.Sprintf("%s %x\n10.77.0.3 - %s\n10.77.0.4 - %s", relayAddr, relayKeys[clientIP], gw1Public, gw2Public)
	requireOK(t, client.configurePeers(clientUAPI, "10.77.0.3\n10.77.0.4", clientSpec, now()+testAuthorizationTTL))

	await(t, 5*time.Second, func() bool {
		client.sendProbes()
		gw1Bind.mu.Lock()
		gw1Bind.tick(now())
		gw1Bind.mu.Unlock()
		gw2Bind.mu.Lock()
		gw2Bind.tick(now())
		gw2Bind.mu.Unlock()
		return bound.Load() == 3
	})

	// Configure split DNS with overlapping suffix (sub.corp1.local -> GW2, corp1.local -> GW1, corp2.local -> GW2).
	requireOK(t, client.setDNS(strings.Join([]string{
		"enabled=1",
		"virtual_ip=10.77.0.1",
		"hub_cidr=10.77.0.0/16",
		"domain=warren.internal",
		"host=nas 10.77.0.4",
		"rule=corp1.local 10.50.0.53",
		"rule=sub.corp1.local 10.60.0.53",
		"rule=corp2.local 10.60.0.53",
		"underlay=" + publicAddr,
	}, "\n")))

	// Dispatch 4 simultaneous queries across GW1, GW2, longest-suffix override, and public DNS.
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 41001, 53, buildDNSQuery(t, 0x2001, "app.corp1.local", dnsmessage.TypeA))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 41002, 53, buildDNSQuery(t, 0x2002, "db.corp2.local", dnsmessage.TypeA))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 41003, 53, buildDNSQuery(t, 0x2003, "svc.sub.corp1.local", dnsmessage.TypeA))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 41004, 53, buildDNSQuery(t, 0x2004, "example.com", dnsmessage.TypeA))

	got := make(map[uint16][4]byte)
	for range 4 {
		rep := readReplyByPort(t, clientTun.written, 3*time.Second)
		if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 {
			t.Fatalf("unexpected reply for port %d: %+v", rep.dstPort, rep)
		}
		got[rep.dstPort] = rep.answers[0].Body.(*dnsmessage.AResource).A
	}
	if got[41001] != [4]byte{10, 50, 0, 10} {
		t.Fatalf("corp1.local mismatch: %v", got[41001])
	}
	if got[41002] != [4]byte{10, 60, 0, 20} {
		t.Fatalf("corp2.local mismatch: %v", got[41002])
	}
	if got[41003] != [4]byte{10, 60, 0, 99} {
		t.Fatalf("longest-suffix sub.corp1.local did not route to GW2: %v", got[41003])
	}
	if got[41004] != [4]byte{93, 184, 216, 34} {
		t.Fatalf("public DNS mismatch: %v", got[41004])
	}
	if publicHits.Load() != 1 {
		t.Fatalf("expected exactly 1 public DNS hit (no private zone leakage), got %d", publicHits.Load())
	}

	// Resilience test: Gateway 1 drops all packets.
	gw1Drop.Store(true)

	// Fire a failing GW1 query alongside healthy GW2, internal host, and public DNS queries concurrently.
	start := time.Now()
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 42001, 53, buildDNSQuery(t, 0x3001, "app.corp1.local", dnsmessage.TypeA))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 42002, 53, buildDNSQuery(t, 0x3002, "db.corp2.local", dnsmessage.TypeA))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 42003, 53, buildDNSQuery(t, 0x3003, "nas.warren.internal", dnsmessage.TypeA))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 42004, 53, buildDNSQuery(t, 0x3004, "example.com", dnsmessage.TypeA))

	healthyDone := make(map[uint16]time.Duration)
	var failedReply parsedDNSReply
	for range 4 {
		rep := readReplyByPort(t, clientTun.written, 3*time.Second)
		if rep.dstPort == 42001 {
			failedReply = rep
		} else {
			if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 {
				t.Fatalf("healthy query %d failed while GW1 was dead: %+v", rep.dstPort, rep)
			}
			healthyDone[rep.dstPort] = time.Since(start)
		}
	}
	if failedReply.hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL for dead GW1, got %v", failedReply.hdr.RCode)
	}
	for port, dur := range healthyDone {
		if dur > 200*time.Millisecond {
			t.Fatalf("healthy query port %d stalled (%v) due to dead GW1", port, dur)
		}
	}

	// Trigger 2 more failures (total 3 consecutive) to trip GW1's circuit breaker.
	for i := range 2 {
		clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, uint16(42100+i), 53, buildDNSQuery(t, uint16(0x3100+i), "api.corp1.local", dnsmessage.TypeA))
		rep := readReplyByPort(t, clientTun.written, 2*time.Second)
		if rep.hdr.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("expected SERVFAIL, got %v", rep.hdr.RCode)
		}
	}

	// Now circuit breaker is open: next query to GW1 must fail fast (<50ms) without even sending a packet to GW1!
	hitsBefore := gw1Hits.Load()
	fastStart := time.Now()
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 42200, 53, buildDNSQuery(t, 0x3200, "app.corp1.local", dnsmessage.TypeA))
	rep := readReplyByPort(t, clientTun.written, 1*time.Second)
	fastDur := time.Since(fastStart)
	if rep.hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected fast SERVFAIL from circuit breaker, got %v", rep.hdr.RCode)
	}
	if fastDur > 50*time.Millisecond {
		t.Fatalf("circuit-broken query took too long: %v", fastDur)
	}
	if gw1Hits.Load() != hitsBefore {
		t.Fatalf("circuit-broken query unexpectedly hit GW1")
	}

	// Restore GW1 and advance past the 10s cooldown; next query must succeed!
	gw1Drop.Store(false)
	clockMu.Lock()
	fakeNow = fakeNow.Add(dnsBreakerCooldown + time.Second)
	clockMu.Unlock()

	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 42300, 53, buildDNSQuery(t, 0x3300, "app.corp1.local", dnsmessage.TypeA))
	rep = readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 ||
		rep.answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 50, 0, 10} {
		t.Fatalf("GW1 did not recover after cooldown: %+v", rep)
	}
}

func TestDNSLiveConfigUpdateDisableAndReEnable(t *testing.T) {
	const (
		clientIP  = 0x0a4d0002
		controlIP = 0x0a4d0001
	)
	lab := newNativeLab(t)
	e := lab.peers[0].engine
	clientTun := lab.peers[0].tun

	// Initial config: host "nas".
	requireOK(t, e.setDNS("enabled=1\nvirtual_ip=10.77.0.1\ndomain=warren.internal\nhost=nas 10.77.0.4\n"))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 43001, 53, buildDNSQuery(t, 0x4001, "nas.warren.internal", dnsmessage.TypeA))
	rep := readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeSuccess || rep.answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 77, 0, 4} {
		t.Fatalf("unexpected initial reply: %+v", rep)
	}

	// Live update in place: replace host "nas" with "srv".
	requireOK(t, e.setDNS("enabled=1\nvirtual_ip=10.77.0.1\ndomain=warren.internal\nhost=srv 10.77.0.9\n"))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 43002, 53, buildDNSQuery(t, 0x4002, "nas.warren.internal", dnsmessage.TypeA))
	rep = readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN for removed host, got %v", rep.hdr.RCode)
	}
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 43003, 53, buildDNSQuery(t, 0x4003, "srv.warren.internal", dnsmessage.TypeA))
	rep = readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeSuccess || rep.answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 77, 0, 9} {
		t.Fatalf("expected new host reply, got %+v", rep)
	}

	// Disable DNS: UDP/53 to controlIP is no longer intercepted, passes through to hub instead.
	requireOK(t, e.setDNS("enabled=0\n"))
	rawQuery := makeTestIPv4UDP(clientIP, controlIP, 43004, 53, buildDNSQuery(t, 0x4004, "srv.warren.internal", dnsmessage.TypeA))
	clientTun.read <- rawQuery
	select {
	case pkt := <-lab.hubTun.written:
		if len(pkt) != len(rawQuery) {
			t.Fatalf("unexpected packet forwarded to hub when DNS disabled")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("packet did not pass through to hub when DNS disabled")
	}

	// Re-enable DNS: interception resumes cleanly.
	requireOK(t, e.setDNS("enabled=1\nvirtual_ip=10.77.0.1\ndomain=warren.internal\nhost=srv 10.77.0.9\n"))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 43005, 53, buildDNSQuery(t, 0x4005, "srv.warren.internal", dnsmessage.TypeA))
	rep = readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeSuccess || rep.answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 77, 0, 9} {
		t.Fatalf("re-enabled DNS did not resolve host: %+v", rep)
	}

	// Verify dnsSockets returns a valid IPv4 socket fd.
	v4, _ := e.dnsSockets()
	if v4 < 0 {
		t.Fatalf("expected valid IPv4 DNS socket fd, got %d", v4)
	}
}

func TestDNSResolverRejectsMalformedConfigAndSelfLoop(t *testing.T) {
	const (
		clientIP  = 0x0a4d0002
		controlIP = 0x0a4d0001
	)
	clientTun := memory()
	e, err := newEngine(clientTun, clientIP, controlIP, 7180, func() time.Duration { return time.Second })
	requireOK(t, err)
	t.Cleanup(e.close)

	for _, bad := range []string{
		"garbage",
		"enabled=maybe",
		"virtual_ip=not-an-ip",
		"host=onlylabel",
		"rule=corp.local",
		"rule=corp.local ::1",
		"hub_cidr=not-a-cidr",
		"external_cidr=not-a-cidr",
		"external_cidr=fd00::/64",
		"unknown_key=1",
	} {
		if err := e.setDNS(bad); err == nil {
			t.Fatalf("expected error for bad DNS config %q", bad)
		}
	}

	// Rule pointing at virtual_ip itself must be skipped (never self-loop) and reply SERVFAIL immediately.
	requireOK(t, e.setDNS("enabled=1\nvirtual_ip=10.77.0.1\nrule=loop.local 10.77.0.1\n"))
	start := time.Now()
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 44001, 53, buildDNSQuery(t, 0x5001, "a.loop.local", dnsmessage.TypeA))
	rep := readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL for self-loop nameserver, got %v", rep.hdr.RCode)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("self-loop query should fail fast, took %v", time.Since(start))
	}
}

func TestDNSHubRoutedOverlayNameserver(t *testing.T) {
	lab := newNativeLab(t)
	client := lab.peers[0].engine
	clientTun := lab.peers[0].tun
	const (
		clientIP  = 0x0a4d0002
		controlIP = 0x0a4d0001
		overlayNS = 0x0a4d0053 // 10.77.0.83 on overlay behind hub
	)

	// Respond to DNS queries arriving on the hub TUN for 10.77.0.83:53.
	stop := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		<-done
	})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-lab.hubTun.done:
				return
			case pkt := <-lab.hubTun.written:
				srcIP, dstIP, srcPort, dstPort, payload, ok := parseIPv4UDP(pkt)
				if !ok || dstIP != overlayNS || dstPort != 53 {
					continue
				}
				var p dnsmessage.Parser
				hdr, err := p.Start(payload)
				if err != nil {
					continue
				}
				q, err := p.Question()
				if err != nil {
					continue
				}
				ip := [4]byte{10, 77, 1, 2}
				resp := buildDNSReply(hdr.ID, hdr.RecursionDesired, true, dnsmessage.RCodeSuccess, q, &ip)
				lab.hubPort.enqueue(makeTestIPv4UDP(overlayNS, srcIP, 53, srcPort, resp))
			}
		}
	}()

	requireOK(t, client.setDNS(strings.Join([]string{
		"enabled=1",
		"virtual_ip=10.77.0.1",
		"hub_cidr=10.77.0.0/16",
		"rule=overlay.local 10.77.0.83",
	}, "\n")))

	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 45001, 53, buildDNSQuery(t, 0x6001, "app.overlay.local", dnsmessage.TypeA))
	rep := readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 ||
		rep.answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 77, 1, 2} {
		t.Fatalf("unexpected hub-routed overlay DNS reply: %+v", rep)
	}

	// Verify verify-check: when forwarding is disabled, hub-routed overlay nameserver fails fast.
	client.setForwarding(false)
	start := time.Now()
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 45002, 53, buildDNSQuery(t, 0x6002, "app.overlay.local", dnsmessage.TypeA))
	rep = readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL when forwarding disabled, got %v", rep.hdr.RCode)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("expected fast fail when forwarding disabled, took %v", time.Since(start))
	}
}

func startSilentUDPDNS(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	requireOK(t, err)
	var hits atomic.Int32
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = sock.Close()
		<-done
	})
	go func() {
		defer close(done)
		var buf [2048]byte
		for {
			_, _, err := sock.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			hits.Add(1)
		}
	}()
	return sock.LocalAddr().String(), &hits
}

func TestDNSExternalCIDRFailsClosedWithoutUnderlayOrHubLeak(t *testing.T) {
	lab := newNativeLab(t)
	client := lab.peers[0].engine
	clientTun := lab.peers[0].tun
	const (
		clientIP  = 0x0a4d0002
		controlIP = 0x0a4d0001
	)

	// Bind a live mock UDP DNS server on 127.0.0.1 and mark 127.0.0.0/8 as an
	// external_cidr without installing any gateway subnet route for it.
	// If the resolver ever fell back to underlay, this server would record hits.
	underlayNS, underlayHits := startMockUDPDNS(t, map[string][4]byte{
		"secret.corp.local": {10, 50, 0, 10},
	})
	publicAddr, publicHits := startMockUDPDNS(t, map[string][4]byte{
		"example.com": {93, 184, 216, 34},
	})

	requireOK(t, client.setDNS(strings.Join([]string{
		"enabled=1",
		"virtual_ip=10.77.0.1",
		"hub_cidr=10.77.0.0/16",
		"external_cidr=127.0.0.0/8",
		"external_cidr=10.50.0.0/24",
		"rule=corp.local " + underlayNS,
		"rule=office.local 10.50.0.53",
		"underlay=" + publicAddr,
	}, "\n")))

	// Query 1: external_cidr nameserver reachable on underlay must fail closed fast with SERVFAIL
	// and send ZERO packets to underlay or hub.
	start := time.Now()
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 46001, 53, buildDNSQuery(t, 0x7001, "secret.corp.local", dnsmessage.TypeA))
	rep := readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL for uninstalled external_cidr nameserver, got %v", rep.hdr.RCode)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("expected fast fail-closed SERVFAIL, took %v", time.Since(start))
	}
	if underlayHits.Load() != 0 {
		t.Fatalf("external_cidr split-DNS query leaked %d packet(s) to underlay", underlayHits.Load())
	}

	// Query 2: private gateway subnet nameserver (10.50.0.53) whose subnet is opted out
	// must also fail closed fast without leaking to hubPort or public DNS.
	start = time.Now()
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 46002, 53, buildDNSQuery(t, 0x7002, "app.office.local", dnsmessage.TypeA))
	rep = readReplyByPort(t, clientTun.written, 2*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL for opted-out gateway subnet nameserver, got %v", rep.hdr.RCode)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("expected fast fail-closed SERVFAIL for gateway subnet, took %v", time.Since(start))
	}

	select {
	case pkt := <-lab.hubTun.written:
		t.Fatalf("external_cidr split-DNS query unexpectedly leaked %d-byte packet to hub", len(pkt))
	case <-time.After(100 * time.Millisecond):
	}
	if publicHits.Load() != 0 {
		t.Fatalf("external_cidr split-DNS query leaked %d packet(s) to public DNS", publicHits.Load())
	}
}

func TestDNSZonedIPv6UnderlayParsingAndMatching(t *testing.T) {
	cfg, err := parseDNSConfig(strings.Join([]string{
		"enabled=1",
		"virtual_ip=10.77.0.1",
		"underlay=fe80::1%wlan0,[fe80::2%wlan0]:5353,1.1.1.1",
	}, "\n"), 0x0a4d0001)
	requireOK(t, err)
	if len(cfg.underlay) != 3 {
		t.Fatalf("expected 3 underlay resolvers, got %d", len(cfg.underlay))
	}
	if cfg.underlay[0].Addr().Zone() != "wlan0" || cfg.underlay[0].Port() != 53 {
		t.Fatalf("expected zoned IPv6 fe80::1%%wlan0:53, got %v", cfg.underlay[0])
	}
	if cfg.underlay[1].Addr().Zone() != "wlan0" || cfg.underlay[1].Port() != 5353 {
		t.Fatalf("expected zoned IPv6 [fe80::2%%wlan0]:5353, got %v", cfg.underlay[1])
	}
	if cfg.underlay[2].String() != "1.1.1.1:53" {
		t.Fatalf("unexpected third underlay resolver: %v", cfg.underlay[2])
	}

	// Verify zoned endpoint matching semantics.
	zWlan := netip.MustParseAddrPort("[fe80::1%wlan0]:53")
	zEth := netip.MustParseAddrPort("[fe80::1%eth0]:53")
	zNone := netip.MustParseAddrPort("[fe80::1]:53")
	if !sameUnderlayEndpoint(zWlan, zWlan) {
		t.Fatal("identical zoned endpoints should match")
	}
	if sameUnderlayEndpoint(zWlan, zEth) {
		t.Fatal("different zones should not match")
	}
	if sameUnderlayEndpoint(zWlan, zNone) {
		t.Fatal("zoned and unzoned endpoints should not match")
	}

	// Verify interface name vs numeric scope ID matching using a real host interface.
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
	const (
		clientIP  = 0x0a4d0002
		controlIP = 0x0a4d0001
	)
	clientTun := &memoryTun{read: make(chan []byte, 128), written: make(chan []byte, 128), done: make(chan struct{})}
	e, err := newEngine(clientTun, clientIP, controlIP, 7180, func() time.Duration { return time.Second })
	requireOK(t, err)
	t.Cleanup(e.close)

	deadAddr, _ := startSilentUDPDNS(t)
	healthySplitAddr, _ := startMockUDPDNS(t, map[string][4]byte{
		"ok.healthy.local": {10, 60, 0, 5},
	})
	publicAddr, _ := startMockUDPDNS(t, map[string][4]byte{
		"example.com": {93, 184, 216, 34},
	})

	e.dns.splitTimeout = 800 * time.Millisecond
	e.dns.publicTimeout = 800 * time.Millisecond
	requireOK(t, e.setDNS(strings.Join([]string{
		"enabled=1",
		"virtual_ip=10.77.0.1",
		"hub_cidr=10.77.0.0/16",
		"domain=warren.internal",
		"host=nas 10.77.0.4",
		"rule=dead.local " + deadAddr,
		"rule=healthy.local " + healthySplitAddr,
		"underlay=" + publicAddr,
	}, "\n")))

	// Flood dead.local with far more queries than the old shared semaphore / per-zone cap.
	for i := range 48 {
		clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, uint16(47000+i), 53, buildDNSQuery(t, uint16(0x8000+i), fmt.Sprintf("h%d.dead.local", i), dnsmessage.TypeA))
	}

	// Immediately follow with local internal-domain, public internet, and healthy private-zone queries.
	start := time.Now()
	const (
		localPort   uint16 = 48001
		publicPort  uint16 = 48002
		healthyPort uint16 = 48003
	)
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, localPort, 53, buildDNSQuery(t, 0x8101, "nas.warren.internal", dnsmessage.TypeA))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, publicPort, 53, buildDNSQuery(t, 0x8102, "example.com", dnsmessage.TypeA))
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, healthyPort, 53, buildDNSQuery(t, 0x8103, "ok.healthy.local", dnsmessage.TypeA))

	want := map[uint16][4]byte{
		localPort:   {10, 77, 0, 4},
		publicPort:  {93, 184, 216, 34},
		healthyPort: {10, 60, 0, 5},
	}
	got := make(map[uint16]time.Duration)
	deadline := time.After(400 * time.Millisecond)
	for len(got) < len(want) {
		select {
		case pkt := <-clientTun.written:
			rep := parseDNSReplyPacket(t, pkt)
			expectedIP, tracked := want[rep.dstPort]
			if !tracked {
				continue
			}
			if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 ||
				rep.answers[0].Body.(*dnsmessage.AResource).A != expectedIP {
				t.Fatalf("unexpected reply for port %d: %+v", rep.dstPort, rep)
			}
			got[rep.dstPort] = time.Since(start)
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
	const (
		clientIP  = 0x0a4d0002
		controlIP = 0x0a4d0001
	)
	clientTun := &memoryTun{read: make(chan []byte, 32), written: make(chan []byte, 32), done: make(chan struct{})}
	e, err := newEngine(clientTun, clientIP, controlIP, 7180, func() time.Duration { return time.Second })
	requireOK(t, err)
	t.Cleanup(e.close)

	deadPrimary, deadHits := startSilentUDPDNS(t)
	healthySecondary, secondaryHits := startMockUDPDNS(t, map[string][4]byte{
		"example.com": {93, 184, 216, 34},
	})

	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC)
	e.dns.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}
	e.dns.publicTimeout = 200 * time.Millisecond

	requireOK(t, e.setDNS(strings.Join([]string{
		"enabled=1",
		"virtual_ip=10.77.0.1",
		"underlay=" + deadPrimary + "," + healthySecondary,
	}, "\n")))

	// First 3 queries time out on deadPrimary and fail over to healthySecondary,
	// tripping deadPrimary's health circuit breaker.
	for i := range dnsBreakerThreshold {
		clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, uint16(49000+i), 53, buildDNSQuery(t, uint16(0x9000+i), "example.com", dnsmessage.TypeA))
		rep := readReplyByPort(t, clientTun.written, 2*time.Second)
		if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 ||
			rep.answers[0].Body.(*dnsmessage.AResource).A != [4]byte{93, 184, 216, 34} {
			t.Fatalf("failover query %d failed: %+v", i, rep)
		}
	}
	if deadHits.Load() != dnsBreakerThreshold || secondaryHits.Load() != dnsBreakerThreshold {
		t.Fatalf("unexpected hit counts before demotion: dead=%d secondary=%d", deadHits.Load(), secondaryHits.Load())
	}

	// Next query must prefer healthySecondary directly with NO timeout stall and NO hit to deadPrimary.
	hitsBefore := deadHits.Load()
	fastStart := time.Now()
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 49010, 53, buildDNSQuery(t, 0x9010, "example.com", dnsmessage.TypeA))
	rep := readReplyByPort(t, clientTun.written, 1*time.Second)
	fastDur := time.Since(fastStart)
	if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 ||
		rep.answers[0].Body.(*dnsmessage.AResource).A != [4]byte{93, 184, 216, 34} {
		t.Fatalf("demoted-primary query failed: %+v", rep)
	}
	if fastDur > 100*time.Millisecond {
		t.Fatalf("expected fast lookup via healthy secondary, took %v", fastDur)
	}
	if deadHits.Load() != hitsBefore {
		t.Fatalf("demoted primary underlay DNS was queried again during cooldown")
	}

	// Verify all-degraded recovery: if the only configured underlay server is in cooldown
	// (e.g. transient cellular hiccup), we still probe it rather than failing closed.
	secondaryAP := netip.MustParseAddrPort(healthySecondary)
	for range dnsBreakerThreshold {
		e.dns.breaker.recordFailure(secondaryAP, fakeNow)
	}
	requireOK(t, e.setDNS(strings.Join([]string{
		"enabled=1",
		"virtual_ip=10.77.0.1",
		"underlay=" + healthySecondary,
	}, "\n")))
	if !e.dns.breaker.isDegraded(secondaryAP, fakeNow) {
		t.Fatal("expected secondary to still be marked degraded before probe")
	}
	clientTun.read <- makeTestIPv4UDP(clientIP, controlIP, 49011, 53, buildDNSQuery(t, 0x9011, "example.com", dnsmessage.TypeA))
	rep = readReplyByPort(t, clientTun.written, 1*time.Second)
	if rep.hdr.RCode != dnsmessage.RCodeSuccess || len(rep.answers) != 1 {
		t.Fatalf("all-degraded underlay resolver did not recover on probe: %+v", rep)
	}
	if e.dns.breaker.isDegraded(secondaryAP, fakeNow) {
		t.Fatal("expected breaker state to clear after successful recovery probe")
	}
}

func TestDNSIgnoresNonResponseQRAndPrunesBreakerOnConfigure(t *testing.T) {
	const (
		clientIP  = 0x0a4d0002
		controlIP = 0x0a4d0001
		nsIP      = 0x0a320035
	)
	clientTun := memory()
	e, err := newEngine(clientTun, clientIP, controlIP, 7180, func() time.Duration { return time.Second })
	requireOK(t, err)
	t.Cleanup(e.close)

	// 1. Verify consumeTunnelReply ignores packets with QR=0 (query, not response).
	ch := make(chan []byte, 1)
	e.dns.pendingMu.Lock()
	e.dns.tunnelPending[50000] = tunnelPendingQuery{nsIP: nsIP, nsPort: 53, txID: 0xabcd, ch: ch}
	e.dns.pendingCount.Add(1)
	e.dns.pendingMu.Unlock()

	queryPayload := buildDNSQuery(t, 0xabcd, "app.corp.local", dnsmessage.TypeA)
	spoofedQueryPkt := makeTestIPv4UDP(nsIP, clientIP, 53, 50000, queryPayload)
	if e.dns.consumeTunnelReply(spoofedQueryPkt) {
		t.Fatal("consumeTunnelReply must ignore DNS packets with QR=0")
	}

	replyPayload := buildDNSError(0xabcd, true, dnsmessage.RCodeSuccess)
	validReplyPkt := makeTestIPv4UDP(nsIP, clientIP, 53, 50000, replyPayload)
	if !e.dns.consumeTunnelReply(validReplyPkt) {
		t.Fatal("consumeTunnelReply should accept DNS packets with QR=1")
	}

	// 2. Verify configure() prunes stale entries from breaker.states.
	staleNS := netip.MustParseAddrPort("10.99.0.53:53")
	keptNS := netip.MustParseAddrPort("10.50.0.53:53")
	now := time.Now()
	for range dnsBreakerThreshold {
		e.dns.breaker.recordFailure(staleNS, now)
		e.dns.breaker.recordFailure(keptNS, now)
	}
	requireOK(t, e.setDNS("enabled=1\nvirtual_ip=10.77.0.1\nrule=corp.local 10.50.0.53\n"))

	e.dns.breaker.mu.Lock()
	_, hasStale := e.dns.breaker.states[staleNS]
	_, hasKept := e.dns.breaker.states[keptNS]
	e.dns.breaker.mu.Unlock()
	if hasStale {
		t.Fatal("stale breaker entry was not pruned on configure()")
	}
	if !hasKept {
		t.Fatal("active breaker entry was unexpectedly pruned on configure()")
	}
}
