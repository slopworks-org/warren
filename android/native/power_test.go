package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

func newPowerTestEngine(t *testing.T) (*engine, *capturingBind, *atomic.Int64, *memoryTun) {
	t.Helper()
	var elapsed atomic.Int64
	elapsed.Store(int64(time.Second))
	nowFn := func() time.Duration { return time.Duration(elapsed.Load()) }
	tunDev := memoryBuf(32)
	e := &engine{
		local:       testClientIP,
		control:     testControlIP,
		controlPort: 7180,
		elapsed:     nowFn,
		forwarding:  true,
		lease:       10 * time.Minute,
		wake:        make(chan struct{}, 1),
		shutdown:    make(chan struct{}),
		peers:       make(map[uint32]*lanPeer),
		pinned:      make(map[uint32]bool),
	}
	e.hubPort = newPort(tunDev)
	e.lanPort = newPort(tunDev)
	e.dns = newDNSResolver(e)
	e.hubPort.fromPeer = e.receiveHub
	e.hubPort.toPeer = e.transmitHub
	e.lanPort.fromPeer = e.receiveLAN
	e.lanPort.toPeer = e.transmitLAN
	e.lanPort.toPeerPacket = e.transmitLANPacket
	capBind := &capturingBind{Bind: conn.NewStdNetBind()}
	e.relay = &relayBind{
		Bind:       capBind,
		mu:         &e.mu,
		ip:         testClientIP,
		elapsed:    nowFn,
		authorized: e.authorized,
		onWake:     e.signalWake,
		metrics:    &e.metrics,
	}
	t.Cleanup(func() {
		e.dns.v4Sock.close()
		e.dns.v6Sock.close()
		_ = e.hubPort.Close()
		_ = e.lanPort.Close()
	})
	return e, capBind, &elapsed, tunDev
}

func drainWake(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func drainLANProbes(port *packetPort) int {
	count := 0
	for {
		select {
		case qp := <-port.incoming:
			if len(qp.data) == probeSize {
				count++
			}
			releasePacketBuf(qp.buf)
		default:
			return count
		}
	}
}

func countDatagrams(sent []sentDatagram) (regs, probesV1, probesV2, other int) {
	for _, s := range sent {
		switch {
		case len(s.pkt) == relayHeader && binary.BigEndian.Uint32(s.pkt[4:]) == 0:
			regs++
		case len(s.pkt) == probeV1Len && s.pkt[0] == probeV1ReqKind:
			probesV1++
		case len(s.pkt) == probeV2ReqLen && s.pkt[0] == probeV2ReqKind:
			probesV2++
		default:
			other++
		}
	}
	return
}

func makeWGKeepalive() []byte {
	pkt := make([]byte, 32)
	binary.LittleEndian.PutUint32(pkt, 4)
	return pkt
}

func makeWGRealData(tag byte) []byte {
	pkt := make([]byte, 48)
	binary.LittleEndian.PutUint32(pkt, 4)
	pkt[16] = tag
	return pkt
}

func TestIdlePowerBenchmark60sAfterDiscovery(t *testing.T) {
	e, capBind, elapsed, _ := newPowerTestEngine(t)
	now := func() time.Duration { return time.Duration(elapsed.Load()) }
	b := e.relay

	ep := func(s string) conn.Endpoint {
		t.Helper()
		p, err := b.ParseEndpoint(s)
		requireOK(t, err)
		return p
	}
	serverEP := ep("198.51.100.1:51821")
	lanEP := ep("192.168.1.50:51820")
	wanEP := ep("203.0.113.50:51820")
	roamEP := ep("203.0.113.60:54321")

	relayKey := bytes.Repeat([]byte{0x12}, 32)
	localSK, _ := keys(t)
	_, pkLAN := keys(t)
	_, pkWAN := keys(t)
	_, pkRoam := keys(t)
	spec := fmt.Sprintf("%s %x\n10.77.0.3 %s %s\n10.77.0.4 %s %s\n10.77.0.5 - %s",
		serverEP.DstToString(), relayKey,
		lanEP.DstToString(), pkLAN,
		wanEP.DstToString(), pkWAN,
		pkRoam,
	)
	uapiCfg := fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK)
	pins, err := b.configure(spec, uapiCfg)
	requireOK(t, err)
	e.pinned = pins
	e.peers[testGW1IP] = &lanPeer{address: netip.MustParseAddr("10.77.0.3")}
	e.peers[testGW2IP] = &lanPeer{address: netip.MustParseAddr("10.77.0.4")}
	e.peers[0x0a4d0005] = &lanPeer{address: netip.MustParseAddr("10.77.0.5")}
	// Legacy non-pinned LAN peer.
	const legacyIP = 0x0a4d0009 // 10.77.0.9
	e.peers[legacyIP] = &lanPeer{
		address:       netip.MustParseAddr("10.77.0.9"),
		discoverUntil: now() + peerDiscoveryTTL,
	}

	// Step 1: initial register + discovery probes at t=1s.
	delay, ok := e.stepProbes()
	if !ok {
		t.Fatal("expected armed timer during discovery")
	}
	if delay != probeInterval {
		t.Fatalf("expected discovery delay=%v, got %v", probeInterval, delay)
	}
	// Reply to relay challenge to confirm binding.
	b.receive(sealRelay(relayKey, true, 0, testClientIP, 100, nil), serverEP)

	// Prove direct LAN, WAN, and roamed paths during the discovery window.
	sent := capBind.drain()
	for _, s := range sent {
		if len(s.pkt) == probeV2ReqLen && s.pkt[0] == probeV2ReqKind {
			switch s.dst {
			case lanEP.DstToString():
				b.receive(buildProbeV2Reply(b.peers[testGW1IP].shared, testClientIP, testGW1IP, s.pkt[5:21]), lanEP)
			case wanEP.DstToString():
				b.receive(buildProbeV2Reply(b.peers[testGW2IP].shared, testClientIP, testGW2IP, s.pkt[5:21]), wanEP)
			}
		}
	}
	// Roamed peer introduces itself via authenticated Probe v2 Request.
	var rNonce [16]byte
	rNonce[0] = 0x33
	b.receive(buildProbeV2Request(b.peers[0x0a4d0005].shared, 0x0a4d0005, testClientIP, rNonce), roamEP)
	for _, s := range capBind.drain() {
		if s.dst == roamEP.DstToString() && len(s.pkt) == probeV2ReqLen {
			b.receive(buildProbeV2Reply(b.peers[0x0a4d0005].shared, testClientIP, 0x0a4d0005, s.pkt[5:21]), roamEP)
		}
	}
	if !b.proved(testGW1IP, now()) || !b.proved(testGW2IP, now()) || !b.proved(0x0a4d0005, now()) {
		t.Fatalf("expected all 3 direct peers proved during discovery: lan=%v wan=%v roam=%v",
			b.proved(testGW1IP, now()), b.proved(testGW2IP, now()), b.proved(0x0a4d0005, now()))
	}

	// Prove legacy LAN peer.
	e.mu.Lock()
	legacyNonce := e.peers[legacyIP].probe.nonce
	e.mu.Unlock()
	if e.receiveLAN(probePacket(legacyIP, testClientIP, 2, legacyNonce[:])) {
		t.Fatal("probe reply should not be passed up to TUN")
	}
	if !e.direct(legacyIP, now()) {
		t.Fatal("legacy LAN peer was not proved during discovery")
	}
	drainLANProbes(e.lanPort)

	// Run through the end of discovery (20s), advancing by exact stepProbes delays.
	discoveryEnd := now() + peerDiscoveryTTL
	for now() <= discoveryEnd {
		delay, ok = e.stepProbes()
		if !ok {
			t.Fatal("unexpected unarmed timer while relay active")
		}
		elapsed.Add(int64(delay))
	}
	// Reset counters right at the start of the 60s steady idle window.
	// Step once at the boundary to align right after a scheduled register (t=26s, next=51s).
	delay, ok = e.stepProbes()
	if !ok {
		t.Fatal("expected relay timer after discovery")
	}
	capBind.drain()
	drainLANProbes(e.lanPort)

	// Advance strictly through 60s of idle via stepProbes() + returned delays.
	idleStart := now()
	idleEnd := idleStart + 60*time.Second
	var wakes, totalRegs, totalV1, totalV2, totalLegacy int
	for {
		next := now() + delay
		if next > idleEnd {
			break
		}
		elapsed.Store(int64(next))
		wakes++
		delay, ok = e.stepProbes()
		if !ok {
			t.Fatal("expected relay timer while confirmed")
		}
		if delay != relayRegisterInterval {
			t.Fatalf("expected steady idle delay=%v, got %v", relayRegisterInterval, delay)
		}
		r, v1, v2, _ := countDatagrams(capBind.drain())
		totalRegs += r
		totalV1 += v1
		totalV2 += v2
		totalLegacy += drainLANProbes(e.lanPort)
	}
	if totalV1 != 0 || totalV2 != 0 {
		t.Fatalf("expected 0 direct probes during 60s idle, got v1=%d v2=%d", totalV1, totalV2)
	}
	if totalLegacy != 0 {
		t.Fatalf("expected 0 legacy IPv6 LAN probes during 60s idle, got %d", totalLegacy)
	}
	if totalRegs != 2 {
		t.Fatalf("expected exactly 2 relay registrations in 60s idle (25s interval), got %d", totalRegs)
	}
	if wakes > 3 {
		t.Fatalf("expected <= 3 probeLAN wakeups in 60s idle, got %d", wakes)
	}
	t.Logf("IDLE 60s (3 direct peers + 1 legacy LAN): BEFORE wakeups=30 relayReg=12 directProbes=90 legacyProbes=30 | AFTER wakeups=%d relayReg=%d directProbes=%d legacyProbes=%d",
		wakes, totalRegs, totalV1+totalV2, totalLegacy)

	// Zero-peer confirmed relay backs off to 45s interval (~1 registration in 60s).
	b.mu.Lock()
	_, err = b.configure(fmt.Sprintf("%s %x", serverEP.DstToString(), relayKey), uapiCfg)
	requireOK(t, err)
	e.peers = make(map[uint32]*lanPeer)
	e.pinned = make(map[uint32]bool)
	b.confirmed = true
	b.rebindRetries = 0
	b.nextRegister = now() + b.steadyRegisterInterval()
	b.mu.Unlock()
	if got := b.steadyRegisterInterval(); got != relayRegisterIdleInterval {
		t.Fatalf("expected 0-peer steady interval=%v, got %v", relayRegisterIdleInterval, got)
	}
	zeroStart := now()
	zeroEnd := zeroStart + 60*time.Second
	zeroRegs, zeroWakes := 0, 0
	delay, ok = e.stepProbes()
	if !ok {
		t.Fatal("expected armed timer for 0-peer relay")
	}
	for {
		if now()+delay > zeroEnd {
			break
		}
		elapsed.Store(int64(now() + delay))
		zeroWakes++
		delay, ok = e.stepProbes()
		if !ok {
			t.Fatal("expected armed timer for 0-peer relay after wake")
		}
		if delay != relayRegisterIdleInterval {
			t.Fatalf("expected 0-peer delay=%v, got %v", relayRegisterIdleInterval, delay)
		}
		r, _, _, _ := countDatagrams(capBind.drain())
		zeroRegs += r
	}
	if zeroRegs != 1 {
		t.Fatalf("expected 1 relay registration in 60s with 0 peers (45s interval), got %d", zeroRegs)
	}
	t.Logf("IDLE 60s (0 peers): BEFORE wakeups=30 relayReg=12 | AFTER wakeups=%d relayReg=%d (interval=%v)",
		zeroWakes, zeroRegs, relayRegisterIdleInterval)
}

func TestAdaptiveRelayRegistrationLifecycle(t *testing.T) {
	e, capBind, elapsed, _ := newPowerTestEngine(t)
	now := func() time.Duration { return time.Duration(elapsed.Load()) }
	b := e.relay

	serverEP, err := b.ParseEndpoint("198.51.100.1:51821")
	requireOK(t, err)
	server2EP, err := b.ParseEndpoint("198.51.100.2:51821")
	requireOK(t, err)
	key1 := bytes.Repeat([]byte{0x21}, 32)
	key2 := bytes.Repeat([]byte{0x22}, 32)
	localSK, _ := keys(t)
	_, peerPK := keys(t)
	uapiCfg := fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK)
	specWithPeer := fmt.Sprintf("%s %x\n10.77.0.3 - %s", serverEP.DstToString(), key1, peerPK)
	specNoPeer := fmt.Sprintf("%s %x", serverEP.DstToString(), key1)

	// 1. Unconfirmed retries every 5s.
	_, err = b.configure(specWithPeer, uapiCfg)
	requireOK(t, err)
	b.registerIfDue(now())
	if b.nextRegister != now()+relayRegisterRetryInterval {
		t.Fatalf("unconfirmed register should schedule +5s, got %v", b.nextRegister-now())
	}
	capBind.drain()
	elapsed.Add(int64(relayRegisterRetryInterval))
	b.registerIfDue(now())
	if r, _, _, _ := countDatagrams(capBind.drain()); r != 1 {
		t.Fatalf("expected unconfirmed retry at +5s, got %d", r)
	}

	// 2. Challenge/ACK confirms binding, backs off to 25s, and signals wake.
	drainWake(e.wake)
	b.receive(sealRelay(key1, true, 0, testClientIP, 501, nil), serverEP)
	if !b.confirmed || b.rebindRetries != 0 {
		t.Fatal("challenge ACK did not confirm relay binding")
	}
	if b.nextRegister != now()+relayRegisterInterval {
		t.Fatalf("confirmed register should schedule +25s, got %v", b.nextRegister-now())
	}
	if !drainWake(e.wake) {
		t.Fatal("challenge ACK did not signal wake")
	}
	capBind.drain()

	// 3. clearRoaming() keeps confirmed=true, sets rebindRetries=2 -> immediate + 1 fast 5s retry -> steady 25s.
	b.clearRoaming()
	if !b.confirmed || b.rebindRetries != 2 || b.nextRegister != 0 {
		t.Fatalf("unexpected state after clearRoaming: confirmed=%t retries=%d next=%v",
			b.confirmed, b.rebindRetries, b.nextRegister)
	}
	b.registerIfDue(now())
	if r, _, _, _ := countDatagrams(capBind.drain()); r != 1 {
		t.Fatalf("expected immediate re-register after clearRoaming, got %d", r)
	}
	if b.nextRegister != now()+relayRegisterRetryInterval {
		t.Fatalf("expected 1 fast 5s retry after immediate re-register, got %v", b.nextRegister-now())
	}
	elapsed.Add(int64(relayRegisterRetryInterval))
	b.registerIfDue(now())
	if r, _, _, _ := countDatagrams(capBind.drain()); r != 1 {
		t.Fatalf("expected fast retry at +5s, got %d", r)
	}
	// Even with NO challenge from server (silent same-NAT refresh), back off to steady 25s.
	if b.nextRegister != now()+relayRegisterInterval || b.rebindRetries != 0 {
		t.Fatalf("expected backoff to steady 25s without challenge, got nextDelta=%v retries=%d",
			b.nextRegister-now(), b.rebindRetries)
	}
	capBind.drain()

	// 4. Relayed WG packet while unconfirmed OR during post-resume rebindRetries
	// promotes to confirmed, extends nextRegister to steady 25s, and signals wake.
	b.confirmed = false
	b.rebindRetries = 0
	b.nextRegister = now() + relayRegisterRetryInterval
	drainWake(e.wake)
	b.receive(sealRelay(key1, true, testGW1IP, testClientIP, 1, makeWGRealData(1)), serverEP)
	if !b.confirmed || b.nextRegister < now()+relayRegisterInterval {
		t.Fatalf("relayed WG packet did not confirm binding: confirmed=%t nextDelta=%v",
			b.confirmed, b.nextRegister-now())
	}
	if !drainWake(e.wake) {
		t.Fatal("relayed WG confirmation did not signal wake")
	}
	b.confirmed = true
	b.rebindRetries = 1
	b.nextRegister = now() + relayRegisterRetryInterval
	drainWake(e.wake)
	b.receive(sealRelay(key1, true, testGW1IP, testClientIP, 2, makeWGRealData(2)), serverEP)
	if b.rebindRetries != 0 || b.nextRegister < now()+relayRegisterInterval {
		t.Fatalf("relayed WG packet during rebindRetries did not back off to steady 25s: retries=%d nextDelta=%v",
			b.rebindRetries, b.nextRegister-now())
	}
	if !drainWake(e.wake) {
		t.Fatal("relayed WG packet during rebindRetries did not signal wake")
	}

	// 5. 0 -> 1 peer while confirmed clamps nextRegister from 45s down to <= 25s.
	_, err = b.configure(specNoPeer, uapiCfg)
	requireOK(t, err)
	b.nextRegister = now() + relayRegisterIdleInterval
	_, err = b.configure(specWithPeer, uapiCfg)
	requireOK(t, err)
	if b.nextRegister > now()+relayRegisterInterval {
		t.Fatalf("0->1 peer transition did not clamp nextRegister to <=25s, got %v", b.nextRegister-now())
	}

	// 6. Key rotation resets confirmed and registers immediately with 5s retry.
	rotatedSpec := fmt.Sprintf("%s %x\n10.77.0.3 - %s", serverEP.DstToString(), key2, peerPK)
	_, err = b.configure(rotatedSpec, uapiCfg)
	requireOK(t, err)
	if b.confirmed || b.rebindRetries != 0 || b.nextRegister != 0 {
		t.Fatal("key rotation did not reset confirmed/rebindRetries/nextRegister")
	}

	// 7. Server address change resets confirmed and registers immediately.
	b.confirmed = true
	b.nextRegister = now() + relayRegisterInterval
	server2Spec := fmt.Sprintf("%s %x\n10.77.0.3 - %s", server2EP.DstToString(), key2, peerPK)
	_, err = b.configure(server2Spec, uapiCfg)
	requireOK(t, err)
	if b.confirmed || b.rebindRetries != 0 || b.nextRegister != 0 {
		t.Fatal("server address change did not reset confirmed/rebindRetries/nextRegister")
	}

	// 8. Transient send error during stepProbes() does not return delay == 0 (no hot-spin).
	failBind := &failableCapturingBind{Bind: conn.NewStdNetBind(), failErr: errTransientForTest}
	b.Bind = failBind
	b.nextRegister = 0
	delay, ok := e.stepProbes()
	if !ok || delay <= 0 {
		t.Fatalf("expected positive backoff delay on transient send error, got delay=%v ok=%t", delay, ok)
	}
	if delay < relayRegisterRetryInterval && delay != probeInterval {
		t.Fatalf("unexpected retry delay on send error: %v", delay)
	}
}

var errTransientForTest = &transientErr{}

type transientErr struct{}

func (*transientErr) Error() string { return "transient udp error" }

func TestIdleWakeupStaleCleanupKeepaliveFilterAndRoamingCandidate(t *testing.T) {
	e, capBind, elapsed, _ := newPowerTestEngine(t)
	now := func() time.Duration { return time.Duration(elapsed.Load()) }
	b := e.relay

	ep := func(s string) conn.Endpoint {
		t.Helper()
		p, err := b.ParseEndpoint(s)
		requireOK(t, err)
		return p
	}
	serverEP := ep("198.51.100.1:51821")
	directEP := ep("203.0.113.50:51820")
	roamEP := ep("203.0.113.77:54321")
	meshEP := ep("e2ee/10.77.0.3")
	relayKey := bytes.Repeat([]byte{0x42}, 32)
	localSK, _ := keys(t)
	_, peerPK := keys(t)

	spec := fmt.Sprintf("%s %x\n10.77.0.3 %s %s", serverEP.DstToString(), relayKey, directEP.DstToString(), peerPK)
	uapiCfg := fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK)
	pins, err := b.configure(spec, uapiCfg)
	requireOK(t, err)
	e.pinned = pins
	e.peers[testGW1IP] = &lanPeer{address: netip.MustParseAddr("10.77.0.3")}
	const legacyIP = 0x0a4d0009
	e.peers[legacyIP] = &lanPeer{address: netip.MustParseAddr("10.77.0.9"), discoverUntil: now() + peerDiscoveryTTL}

	// Establish confirmed relay, proved configured direct, and proved roamed path.
	b.receive(sealRelay(relayKey, true, 0, testClientIP, 1, nil), serverEP)
	p := b.peers[testGW1IP]
	e.stepProbes()
	for _, s := range capBind.drain() {
		if s.dst == directEP.DstToString() && len(s.pkt) == probeV2ReqLen {
			b.receive(buildProbeV2Reply(p.shared, testClientIP, testGW1IP, s.pkt[5:21]), directEP)
		}
	}
	var nonce [16]byte
	nonce[0] = 0xaa
	b.receive(buildProbeV2Request(p.shared, testGW1IP, testClientIP, nonce), roamEP)
	for _, s := range capBind.drain() {
		if s.dst == roamEP.DstToString() && len(s.pkt) == probeV2ReqLen {
			b.receive(buildProbeV2Reply(p.shared, testClientIP, testGW1IP, s.pkt[5:21]), roamEP)
		}
	}
	if p.roamed == nil || !p.configuredProbe.alive(now()) {
		t.Fatal("failed to set up configured + roamed paths")
	}

	// Advance past discovery (20s) + probeTTL (8s) + roamedGrace (8s) -> idle with expired state.
	elapsed.Add(int64(peerDiscoveryTTL + probeTTL + roamedGrace))
	drainWake(e.wake)
	drainLANProbes(e.lanPort)
	e.stepProbes()
	if p.roamed != nil {
		t.Fatal("expired roamed endpoint was not cleaned up during idle")
	}
	if p.configuredProbe.provedUntil != 0 {
		t.Fatal("expired configuredProbe was not reset during idle")
	}
	if _, v1, v2, _ := countDatagrams(capBind.drain()); v1 != 0 || v2 != 0 {
		t.Fatalf("expected 0 probes while idle, got v1=%d v2=%d", v1, v2)
	}

	// 1. 32-byte WG keepalive and incoming Probe v2 from known configured addr must NOT wake probing.
	requireOK(t, b.Send([][]byte{makeWGKeepalive()}, meshEP))
	b.receive(sealRelay(relayKey, true, testGW1IP, testClientIP, 10, makeWGKeepalive()), serverEP)
	b.receive(makeWGKeepalive(), directEP)
	b.receive(buildProbeV2Request(p.shared, testGW1IP, testClientIP, nonce), directEP)
	if p.lastTraffic != 0 || p.wantsProbing(now()) || drainWake(e.wake) {
		t.Fatal("keepalive or known-endpoint probe must not mark peer active or wake probing")
	}
	capBind.drain()

	// 2. Real WG packet via Send immediately wakes peer, falls back through relay, and re-proves in 1 RTT.
	requireOK(t, b.Send([][]byte{makeWGRealData(7)}, meshEP))
	if !drainWake(e.wake) {
		t.Fatal("real outbound WG packet did not signal wake")
	}
	sent := capBind.drain()
	if len(sent) != 1 || sent[0].dst != serverEP.DstToString() {
		t.Fatalf("expected seamless relay delivery while re-probing, got %+v", sent)
	}
	e.stepProbes()
	sent = capBind.drain()
	foundProbe := false
	for _, s := range sent {
		if s.dst == directEP.DstToString() && len(s.pkt) == probeV2ReqLen {
			foundProbe = true
			b.receive(buildProbeV2Reply(p.shared, testClientIP, testGW1IP, s.pkt[5:21]), directEP)
		}
	}
	if !foundProbe || !b.proved(testGW1IP, now()) {
		t.Fatal("peer did not immediately re-probe and prove direct path in 1 RTT")
	}

	// 3. Tail-window extension: traffic in the last 2s of the 30s active window signals wake cleanly.
	elapsed.Add(int64(peerActiveTTL - time.Second))
	// Confirm nextProbe is past the old active deadline.
	p.nextProbe = now() + 1500*time.Millisecond
	drainWake(e.wake)
	requireOK(t, b.Send([][]byte{makeWGRealData(8)}, meshEP))
	if !drainWake(e.wake) {
		t.Fatal("traffic in last 2s of active window did not signal wake to extend timer")
	}
	if !p.wantsProbing(p.nextProbe) {
		t.Fatal("extended active window should still include nextProbe")
	}

	// 4. Legacy non-pinned LAN peer fallback via hub wakes probing.
	elapsed.Add(int64(peerActiveTTL + time.Second))
	drainWake(e.wake)
	if e.peers[legacyIP].wantsProbing(now()) {
		t.Fatal("legacy LAN peer should be idle")
	}
	e.receiveHub(ipPacket(legacyIP, testClientIP, 1))
	if !drainWake(e.wake) || !e.peers[legacyIP].wantsProbing(now()) {
		t.Fatal("hub packet from idle legacy LAN peer did not wake probing")
	}
	// Also verify outbound sendTunnelDNS fallback to hub wakes an idle legacy LAN peer.
	elapsed.Add(int64(peerActiveTTL + time.Second))
	drainWake(e.wake)
	if !e.sendTunnelDNS(nil, legacyIP, ipPacket(testClientIP, legacyIP, 2)) {
		t.Fatal("sendTunnelDNS to legacy LAN peer failed")
	}
	if !drainWake(e.wake) || !e.peers[legacyIP].wantsProbing(now()) {
		t.Fatal("sendTunnelDNS to idle legacy LAN peer did not wake probing")
	}

	// 5. Incoming Probe v2 Request from unknown roaming candidate opens discovery without setting lastTraffic.
	elapsed.Add(int64(peerActiveTTL + time.Second))
	prevLastTraffic := p.lastTraffic
	drainWake(e.wake)
	capBind.drain()
	b.receive(buildProbeV2Request(p.shared, testGW1IP, testClientIP, nonce), roamEP)
	if p.lastTraffic != prevLastTraffic {
		t.Fatal("incoming candidate Probe v2 Request must not set lastTraffic")
	}
	if !p.inDiscovery(now()) || !drainWake(e.wake) {
		t.Fatal("unknown roaming candidate did not open discovery window and signal wake")
	}
	for _, s := range capBind.drain() {
		if s.dst == roamEP.DstToString() && len(s.pkt) == probeV2ReqLen {
			b.receive(buildProbeV2Reply(p.shared, testClientIP, testGW1IP, s.pkt[5:21]), roamEP)
		}
	}
	if !b.proved(testGW1IP, now()) || endpointKey(p.roamed) != endpointKey(roamEP) {
		t.Fatal("unknown roaming candidate did not prove and promote to roamed")
	}
}

func TestProbeLANWakePreemptionAndShutdown(t *testing.T) {
	// Unauthorized startup: probeLAN stops its timer and exits promptly on close().
	t.Run("unauthorized_shutdown", func(t *testing.T) {
		tunDev := memoryBuf(8)
		e, err := newEngine(tunDev, testClientIP, testControlIP, 7180, func() time.Duration { return time.Second })
		requireOK(t, err)
		e.work.Add(1)
		go e.probeLAN()
		// Trigger wake so initial jitter timer is preempted into unarmed sleep.
		e.signalWake()
		time.Sleep(20 * time.Millisecond)

		done := make(chan struct{})
		go func() {
			e.close()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("engine.close() hung while probeLAN was unauthorized/unarmed")
		}
	})

	// Authorized idle (25s timer): wake preempts long sleep, and close() exits immediately.
	t.Run("wake_preempts_long_sleep_and_shutdown", func(t *testing.T) {
		tunDev := memoryBuf(8)
		var elapsed atomic.Int64
		elapsed.Store(int64(time.Second))
		nowFn := func() time.Duration { return time.Duration(elapsed.Load()) }
		e, err := newEngine(tunDev, testClientIP, testControlIP, 7180, nowFn)
		requireOK(t, err)

		relayKey := bytes.Repeat([]byte{0x11}, 32)
		srv := newMockRelayServer(t, map[uint32][]byte{testClientIP: relayKey}, 0)
		localSK, _ := keys(t)
		_, peerPK := keys(t)
		cfg := uapi(localSK, peerPK, "e2ee/10.77.0.3", "10.77.0.3/32")
		spec := fmt.Sprintf("%s %x\n10.77.0.3 - %s", srv.addr, relayKey, peerPK)

		e.setForwarding(true)
		e.work.Add(1)
		go e.probeLAN()

		// ConfigurePeers triggers signalWake() which preempts initial 500ms-2s jitter.
		start := time.Now()
		requireOK(t, e.configurePeers(cfg, "10.77.0.3", spec, nowFn()+2*time.Minute))
		await(t, 400*time.Millisecond, func() bool { return srv.isBound(testClientIP) })
		if elapsedWait := time.Since(start); elapsedWait >= 400*time.Millisecond {
			t.Fatalf("wake did not preempt initial jitter promptly: %v", elapsedWait)
		}

		// Force idle 25s timer and ensure wake preempts it immediately for a fresh register.
		regsBefore := srv.registerCount(testClientIP)
		e.mu.Lock()
		e.relay.nextRegister = 0
		e.mu.Unlock()
		wakeStart := time.Now()
		e.signalWake()
		await(t, 400*time.Millisecond, func() bool { return srv.registerCount(testClientIP) > regsBefore })
		if w := time.Since(wakeStart); w >= 400*time.Millisecond {
			t.Fatalf("wake did not preempt long idle timer promptly: %v", w)
		}

		done := make(chan struct{})
		go func() {
			e.close()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("engine.close() hung while probeLAN was sleeping on 25s idle timer")
		}
	})
}

func TestCandidateRefreshDoesNotStarveConfiguredProbesOrWakeSpuriously(t *testing.T) {
	e, capBind, elapsed, _ := newPowerTestEngine(t)
	now := func() time.Duration { return time.Duration(elapsed.Load()) }
	b := e.relay

	ep := func(s string) conn.Endpoint {
		t.Helper()
		p, err := b.ParseEndpoint(s)
		requireOK(t, err)
		return p
	}
	serverEP := ep("198.51.100.1:51821")
	configuredEP := ep("203.0.113.50:51820")
	candEP := ep("203.0.113.88:54321")
	relayKey := bytes.Repeat([]byte{0x44}, 32)
	localSK, _ := keys(t)
	_, peerPK := keys(t)

	spec := fmt.Sprintf("%s %x\n10.77.0.3 %s %s", serverEP.DstToString(), relayKey, configuredEP.DstToString(), peerPK)
	_, err := b.configure(spec, fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK))
	requireOK(t, err)
	p := b.peers[testGW1IP]

	// Start active probing for the configured endpoint; next scheduled probe is now+2s.
	e.stepProbes()
	scheduledNext := p.nextProbe
	if scheduledNext != now()+probeInterval {
		t.Fatalf("expected scheduledNext=%v, got %v", now()+probeInterval, scheduledNext)
	}
	capBind.drain()
	drainWake(e.wake)

	// Send first candidate request while peer is already probing -> must not move p.nextProbe or wake.
	var nonce [16]byte
	nonce[0] = 0x11
	req := buildProbeV2Request(p.shared, testGW1IP, testClientIP, nonce)
	b.receive(req, candEP)
	if p.nextProbe != scheduledNext {
		t.Fatalf("new candidate while active pushed nextProbe from %v to %v", scheduledNext, p.nextProbe)
	}
	if drainWake(e.wake) {
		t.Fatal("new candidate while already actively scheduled emitted a spurious wake")
	}
	capBind.drain()

	// Spam repeated candidate refreshes every 500ms (<2s) across the probe window.
	initialDiscoverUntil := p.discoverUntil
	for range 3 {
		elapsed.Add(int64(500 * time.Millisecond))
		b.receive(req, candEP)
		if p.nextProbe != scheduledNext {
			t.Fatalf("candidate refresh starved configured probe: nextProbe moved from %v to %v", scheduledNext, p.nextProbe)
		}
		if p.discoverUntil != initialDiscoverUntil {
			t.Fatalf("repeated candidate refresh extended discoverUntil from %v to %v", initialDiscoverUntil, p.discoverUntil)
		}
		if drainWake(e.wake) {
			t.Fatal("repeated candidate refresh emitted a spurious wake")
		}
		capBind.drain()
	}

	// At scheduledNext (now == t+2s), stepProbes() must probe the configured endpoint on schedule.
	elapsed.Store(int64(scheduledNext))
	e.stepProbes()
	configuredProbed := false
	for _, s := range capBind.drain() {
		if s.dst == configuredEP.DstToString() && len(s.pkt) == probeV2ReqLen && s.pkt[0] == probeV2ReqKind {
			configuredProbed = true
		}
	}
	if !configuredProbed {
		t.Fatal("configured endpoint was starved and not probed at scheduledNext")
	}
}

func TestExpiredRoamedSlotAcceptsReturningProbeV2Request(t *testing.T) {
	e, capBind, elapsed, _ := newPowerTestEngine(t)
	now := func() time.Duration { return time.Duration(elapsed.Load()) }
	b := e.relay

	ep := func(s string) conn.Endpoint {
		t.Helper()
		p, err := b.ParseEndpoint(s)
		requireOK(t, err)
		return p
	}
	serverEP := ep("198.51.100.1:51821")
	roamEP := ep("203.0.113.77:54321")
	relayKey := bytes.Repeat([]byte{0x45}, 32)
	localSK, _ := keys(t)
	_, peerPK := keys(t)

	// Peer with configured == nil (roamed-only symmetric NAT peer).
	spec := fmt.Sprintf("%s %x\n10.77.0.3 - %s", serverEP.DstToString(), relayKey, peerPK)
	_, err := b.configure(spec, fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK))
	requireOK(t, err)
	p := b.peers[testGW1IP]

	// Establish initial roamed endpoint.
	var nonce [16]byte
	nonce[0] = 0x22
	req := buildProbeV2Request(p.shared, testGW1IP, testClientIP, nonce)
	b.receive(req, roamEP)
	for _, s := range capBind.drain() {
		if s.dst == roamEP.DstToString() && len(s.pkt) == probeV2ReqLen {
			b.receive(buildProbeV2Reply(p.shared, testClientIP, testGW1IP, s.pkt[5:21]), roamEP)
		}
	}
	if !b.proved(testGW1IP, now()) || endpointKey(p.roamed) != endpointKey(roamEP) {
		t.Fatal("failed to establish initial roamed path")
	}

	// Advance past probeTTL + roamedGrace (16s) AND discovery WITHOUT calling tickPeers/stepProbes.
	elapsed.Add(int64(peerDiscoveryTTL + probeTTL + roamedGrace))
	drainWake(e.wake)
	capBind.drain()
	if p.roamed == nil {
		t.Fatal("test precondition: expected stale roamed slot to still be present before receive()")
	}

	// Returning Probe v2 Request from the exact same IP:port must prune stale roamed,
	// accept it as a fresh candidate, probe it back inline, wake probeLAN, and re-promote to roamed.
	b.receive(req, roamEP)
	if !drainWake(e.wake) {
		t.Fatal("returning Probe v2 Request after roamed expiry did not signal wake")
	}
	var challengeNonce []byte
	for _, s := range capBind.drain() {
		if s.dst == roamEP.DstToString() && len(s.pkt) == probeV2ReqLen && s.pkt[0] == probeV2ReqKind {
			challengeNonce = s.pkt[5:21]
		}
	}
	if challengeNonce == nil {
		t.Fatal("stale roamed slot masked returning Probe v2 Request: no inline challenge probe sent")
	}
	b.receive(buildProbeV2Reply(p.shared, testClientIP, testGW1IP, challengeNonce), roamEP)
	if !b.proved(testGW1IP, now()) || endpointKey(p.roamed) != endpointKey(roamEP) {
		t.Fatal("returning Probe v2 Request did not re-promote endpoint back to roamed")
	}
}
