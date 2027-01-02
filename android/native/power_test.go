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
		Bind:        capBind,
		mu:          &e.mu,
		ip:          testClientIP,
		elapsed:     nowFn,
		authorized:  e.authorized,
		interactive: e.isInteractiveLocked,
		onWake:      e.signalWake,
		metrics:     &e.metrics,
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
	if p.lastTraffic != 0 || p.wantsProbing(now(), peerActiveTTL) || drainWake(e.wake) {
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
	if !p.wantsProbing(p.nextProbe, peerActiveTTL) {
		t.Fatal("extended active window should still include nextProbe")
	}

	// 4. Legacy non-pinned LAN peer fallback via hub wakes probing.
	elapsed.Add(int64(peerActiveTTL + time.Second))
	drainWake(e.wake)
	if e.peers[legacyIP].wantsProbing(now(), peerActiveTTL) {
		t.Fatal("legacy LAN peer should be idle")
	}
	e.receiveHub(ipPacket(legacyIP, testClientIP, 1))
	if !drainWake(e.wake) || !e.peers[legacyIP].wantsProbing(now(), peerActiveTTL) {
		t.Fatal("hub packet from idle legacy LAN peer did not wake probing")
	}
	// Also verify outbound sendTunnelDNS fallback to hub wakes an idle legacy LAN peer.
	elapsed.Add(int64(peerActiveTTL + time.Second))
	drainWake(e.wake)
	if !e.sendTunnelDNS(nil, legacyIP, ipPacket(testClientIP, legacyIP, 2)) {
		t.Fatal("sendTunnelDNS to legacy LAN peer failed")
	}
	if !drainWake(e.wake) || !e.peers[legacyIP].wantsProbing(now(), peerActiveTTL) {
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

func TestWireGuardDataTrafficFilter(t *testing.T) {
	cookie := make([]byte, 64)
	binary.LittleEndian.PutUint32(cookie, 3)

	unknown := make([]byte, 48)
	binary.LittleEndian.PutUint32(unknown, 5)

	badInit := make([]byte, 149)
	binary.LittleEndian.PutUint32(badInit, 1)

	oversized := make([]byte, maxWG+1)
	binary.LittleEndian.PutUint32(oversized, 4)

	maxData := make([]byte, maxWG)
	binary.LittleEndian.PutUint32(maxData, 4)

	minData := make([]byte, 33)
	binary.LittleEndian.PutUint32(minData, 4)

	shortType4 := make([]byte, 31)
	binary.LittleEndian.PutUint32(shortType4, 4)

	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"empty", nil, false},
		{"short_3b", []byte{4, 0, 0}, false},
		{"initiation_148", makeWGInit(1), false},
		{"initiation_149", badInit, false},
		{"response_92", makeWGResp(2), false},
		{"cookie_64", cookie, false},
		{"keepalive_32", makeWGKeepalive(), false},
		{"short_type4_31", shortType4, false},
		{"unknown_type_5", unknown, false},
		{"oversized_type4", oversized, false},
		{"data_33", minData, true},
		{"data_48", makeWGRealData(7), true},
		{"data_maxWG", maxData, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isWireGuardDataTraffic(tc.pkt); got != tc.want {
				t.Fatalf("isWireGuardDataTraffic(%s len=%d) = %t, want %t", tc.name, len(tc.pkt), got, tc.want)
			}
		})
	}
}

func TestScreenOffFastUnprovedAndCandidateThenBackoff(t *testing.T) {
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
	wanEP := ep("203.0.113.50:51820")
	roamEP := ep("203.0.113.66:54321")
	meshEP := ep("e2ee/10.77.0.3")
	relayKey := bytes.Repeat([]byte{0x51}, 32)
	localSK, _ := keys(t)
	_, peerPK := keys(t)
	spec := fmt.Sprintf("%s %x\n10.77.0.3 %s %s", serverEP.DstToString(), relayKey, wanEP.DstToString(), peerPK)
	_, err := b.configure(spec, fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK))
	requireOK(t, err)
	const legacyIP = 0x0a4d0009
	e.peers[legacyIP] = &lanPeer{address: netip.MustParseAddr("10.77.0.9")}
	p := b.peers[testGW1IP]

	// Confirm relay and advance past initial discovery so peer starts idle.
	b.receive(sealRelay(relayKey, true, 0, testClientIP, 1, nil), serverEP)
	elapsed.Add(int64(peerDiscoveryTTL + time.Second))
	e.setInteractive(false)
	drainWake(e.wake)
	capBind.drain()
	drainLANProbes(e.lanPort)

	// 1. Real data packet while screen-off wakes probing immediately; unproved path probes at fast 2s cadence.
	requireOK(t, b.Send([][]byte{makeWGRealData(1)}, meshEP))
	if !drainWake(e.wake) {
		t.Fatal("real data packet while screen-off did not wake probing")
	}
	capBind.drain()
	delay, ok := e.stepProbes()
	if !ok {
		t.Fatal("expected armed timer for unproved peer while screen-off")
	}
	if delay != probeInterval {
		t.Fatalf("expected fast 2s delay for unproved peer while screen-off, got %v", delay)
	}
	var nonce []byte
	for _, s := range capBind.drain() {
		if s.dst == wanEP.DstToString() && len(s.pkt) == probeV2ReqLen && s.pkt[0] == probeV2ReqKind {
			nonce = s.pkt[5:21]
		}
	}
	if nonce == nil {
		t.Fatal("expected immediate Probe v2 Request for unproved peer while screen-off")
	}

	// 2. Reply proves direct path in 1 RTT with 25s TTL and backs off nextProbe to 10s.
	elapsed.Add(int64(50 * time.Millisecond))
	replyAt := now()
	drainWake(e.wake)
	b.receive(buildProbeV2Reply(p.shared, testClientIP, testGW1IP, nonce), wanEP)
	if !b.proved(testGW1IP, replyAt) {
		t.Fatal("peer was not proved in 1 RTT while screen-off")
	}
	if got := p.configuredProbe.provedUntil - replyAt; got != screenOffProbeTTL {
		t.Fatalf("expected screen-off provedUntil TTL=%v, got %v", screenOffProbeTTL, got)
	}
	if got := p.nextProbe - replyAt; got != screenOffProbeInterval {
		t.Fatalf("expected screen-off nextProbe backoff=%v, got %v", screenOffProbeInterval, got)
	}
	if !drainWake(e.wake) {
		t.Fatal("proof backoff while screen-off did not signal wake to recompute timer")
	}

	// Keep traffic flowing and discovery open briefly so the peer remains active past 10s;
	// nextWakeLocked must sleep full 10s (no 2s ticks).
	elapsed.Add(int64(5 * time.Second))
	requireOK(t, b.Send([][]byte{makeWGRealData(2)}, meshEP))
	e.mu.Lock()
	delay, ok = e.nextWakeLocked(now(), true)
	e.mu.Unlock()
	expectedDelay := p.nextProbe - now()
	if !ok || delay != expectedDelay {
		t.Fatalf("expected nextWakeLocked to sleep until backed-off nextProbe (%v), got delay=%v ok=%t", expectedDelay, delay, ok)
	}
	elapsed.Store(int64(p.nextProbe))
	p.discoverUntil = now() + 30*time.Second
	delay, ok = e.stepProbes()
	if !ok || delay != screenOffProbeInterval {
		t.Fatalf("expected steady screen-off probe delay=%v, got delay=%v ok=%t", screenOffProbeInterval, delay, ok)
	}
	if _, _, v2, _ := countDatagrams(capBind.drain()); v2 != 1 {
		t.Fatalf("expected 1 keepalive probe at 10s mark, got v2=%d", v2)
	}
	p.discoverUntil = 0

	// 3. Roaming candidate while proved & screen-off switches probeInterval back to fast 2s until promoted.
	var cNonce [16]byte
	cNonce[0] = 0x77
	b.receive(buildProbeV2Request(p.shared, testGW1IP, testClientIP, cNonce), roamEP)
	if got := p.probeInterval(now(), false); got != probeInterval {
		t.Fatalf("expected fast 2s probeInterval while fresh roaming candidate exists, got %v", got)
	}
	var candChallenge []byte
	for _, s := range capBind.drain() {
		if s.dst == roamEP.DstToString() && len(s.pkt) == probeV2ReqLen && s.pkt[0] == probeV2ReqKind {
			candChallenge = s.pkt[5:21]
		}
	}
	if candChallenge == nil {
		t.Fatal("expected inline challenge probe to roaming candidate while screen-off")
	}
	elapsed.Add(int64(40 * time.Millisecond))
	roamAt := now()
	b.receive(buildProbeV2Reply(p.shared, testClientIP, testGW1IP, candChallenge), roamEP)
	if endpointKey(p.roamed) != endpointKey(roamEP) {
		t.Fatal("roaming candidate was not promoted while screen-off")
	}
	if got := p.roamedProbe.provedUntil - roamAt; got != screenOffProbeTTL {
		t.Fatalf("expected promoted roamed TTL=%v, got %v", screenOffProbeTTL, got)
	}
	if got := p.nextProbe - roamAt; got != screenOffProbeInterval {
		t.Fatalf("expected promoted roamed nextProbe=%v, got %v", screenOffProbeInterval, got)
	}
	if got := p.probeInterval(roamAt, false); got != screenOffProbeInterval {
		t.Fatalf("expected probeInterval to return to 10s after promotion, got %v", got)
	}

	// 4. Legacy non-pinned LAN peer also gets 25s TTL and 10s backoff while screen-off.
	legacy := e.peers[legacyIP]
	legacy.lastTraffic = now()
	legacy.nextProbe = 0
	e.stepProbes()
	legacyNonce := legacy.probe.nonce
	drainLANProbes(e.lanPort)
	drainWake(e.wake)
	elapsed.Add(int64(30 * time.Millisecond))
	legacyAt := now()
	if e.receiveLAN(probePacket(legacyIP, testClientIP, 2, legacyNonce[:])) {
		t.Fatal("legacy probe reply should not be passed to TUN")
	}
	if got := legacy.probe.provedUntil - legacyAt; got != screenOffProbeTTL {
		t.Fatalf("expected legacy screen-off TTL=%v, got %v", screenOffProbeTTL, got)
	}
	if got := legacy.nextProbe - legacyAt; got != screenOffProbeInterval {
		t.Fatalf("expected legacy screen-off nextProbe=%v, got %v", screenOffProbeInterval, got)
	}
	if !drainWake(e.wake) {
		t.Fatal("legacy proof backoff while screen-off did not signal wake")
	}
}

func TestSetInteractiveTransitions(t *testing.T) {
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
	wanEP := ep("203.0.113.50:51820")
	roamEP := ep("203.0.113.66:54321")
	candEP := ep("203.0.113.77:54321")
	relayKey := bytes.Repeat([]byte{0x61}, 32)
	localSK, _ := keys(t)
	_, peerPK := keys(t)
	spec := fmt.Sprintf("%s %x\n10.77.0.3 %s %s", serverEP.DstToString(), relayKey, wanEP.DstToString(), peerPK)
	_, err := b.configure(spec, fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK))
	requireOK(t, err)
	const legacyIP = 0x0a4d0009
	legacy := &lanPeer{address: netip.MustParseAddr("10.77.0.9")}
	e.peers[legacyIP] = legacy
	p := b.peers[testGW1IP]

	b.receive(sealRelay(relayKey, true, 0, testClientIP, 1, nil), serverEP)
	elapsed.Add(int64(peerDiscoveryTTL + time.Second))
	drainWake(e.wake)

	// 1. No-op transition does not emit wake.
	e.setInteractive(true)
	if drainWake(e.wake) {
		t.Fatal("no-op setInteractive(true) emitted spurious wake")
	}

	// 2. true -> false does NOT touch provedUntil or nextProbe, wakes timer, and shrinks active tail to 10s.
	p.configuredProbe.provedUntil = now() + probeTTL
	p.nextProbe = now() + probeInterval
	p.lastTraffic = now() - 15*time.Second // Active under 30s, idle under 10s.
	legacy.probe.provedUntil = now() + probeTTL
	legacy.nextProbe = now() + probeInterval
	legacy.lastTraffic = now() - 15*time.Second

	savedConfiguredProved := p.configuredProbe.provedUntil
	savedNextProbe := p.nextProbe
	e.setInteractive(false)
	if !drainWake(e.wake) {
		t.Fatal("true -> false transition did not signal wake")
	}
	if p.configuredProbe.provedUntil != savedConfiguredProved || p.nextProbe != savedNextProbe {
		t.Fatal("true -> false must not touch provedUntil or nextProbe")
	}
	e.setInteractive(false)
	if drainWake(e.wake) {
		t.Fatal("no-op setInteractive(false) emitted spurious wake")
	}
	capBind.drain()
	drainLANProbes(e.lanPort)
	delay, ok := e.stepProbes()
	if !ok {
		t.Fatal("expected relay timer")
	}
	if delay != b.nextRegister-now() {
		t.Fatalf("expected peer aged 15s to be skipped under 10s screen-off tail (delay=%v), got %v",
			b.nextRegister-now(), delay)
	}
	if _, v1, v2, _ := countDatagrams(capBind.drain()); v1 != 0 || v2 != 0 {
		t.Fatalf("expected 0 direct probes for peer aged 15s in screen-off mode, got v1=%d v2=%d", v1, v2)
	}
	if n := drainLANProbes(e.lanPort); n != 0 {
		t.Fatalf("expected 0 legacy probes for peer aged 15s in screen-off mode, got %d", n)
	}

	// 3. false -> true clamps 25s provedUntil down to now+8s across legacy, configured, roamed, and candidate probes,
	// resets nextProbe=0 for active peers, wakes probeLAN, and resumes 2s/8s/30s cadence.
	p.configuredProbe.provedUntil = now() + screenOffProbeTTL
	p.setRoamed(roamEP, mustAddrPort(t, roamEP))
	p.roamedProbe.provedUntil = now() + screenOffProbeTTL
	p.candidates = []candidateEntry{{
		ep:    candEP,
		ap:    mustAddrPort(t, candEP),
		seen:  now(),
		probe: probe{provedUntil: now() + screenOffProbeTTL},
	}}
	p.nextProbe = now() + screenOffProbeInterval
	legacy.probe.provedUntil = now() + screenOffProbeTTL
	legacy.nextProbe = now() + screenOffProbeInterval

	expectedMax := now() + probeTTL
	e.setInteractive(true)
	if !drainWake(e.wake) {
		t.Fatal("false -> true transition did not signal wake")
	}
	if p.configuredProbe.provedUntil != expectedMax {
		t.Fatalf("configuredProbe not clamped: got %v want %v", p.configuredProbe.provedUntil, expectedMax)
	}
	if p.roamedProbe.provedUntil != expectedMax {
		t.Fatalf("roamedProbe not clamped: got %v want %v", p.roamedProbe.provedUntil, expectedMax)
	}
	if p.candidates[0].probe.provedUntil != expectedMax {
		t.Fatalf("candidate probe not clamped: got %v want %v", p.candidates[0].probe.provedUntil, expectedMax)
	}
	if legacy.probe.provedUntil != expectedMax {
		t.Fatalf("legacy probe not clamped: got %v want %v", legacy.probe.provedUntil, expectedMax)
	}
	if p.nextProbe != 0 || legacy.nextProbe != 0 {
		t.Fatalf("expected nextProbe reset to 0 on screen-on, got relay=%v legacy=%v", p.nextProbe, legacy.nextProbe)
	}
	delay, ok = e.stepProbes()
	if !ok || delay != probeInterval {
		t.Fatalf("expected immediate 2s cadence after screen-on, got delay=%v ok=%t", delay, ok)
	}
	if _, _, v2, _ := countDatagrams(capBind.drain()); v2 == 0 {
		t.Fatal("expected immediate direct re-probe after screen-on")
	}
	if n := drainLANProbes(e.lanPort); n != 1 {
		t.Fatalf("expected immediate legacy re-probe after screen-on, got %d", n)
	}
}

func mustAddrPort(t *testing.T, ep conn.Endpoint) netip.AddrPort {
	t.Helper()
	ap, ok := endpointAddrPort(ep)
	if !ok {
		t.Fatalf("invalid endpoint %v", ep)
	}
	return ap
}

func runExitNodeSim23Min(t *testing.T, interactive bool, withAppData bool) (timerWakeups, totalWakeups, directProbes, relayRegs int) {
	t.Helper()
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
	wanEP := ep("203.0.113.50:51820")
	meshEP := ep("e2ee/10.77.0.3")
	relayKey := bytes.Repeat([]byte{0x71}, 32)
	localSK, _ := keys(t)
	_, peerPK := keys(t)
	spec := fmt.Sprintf("%s %x\n10.77.0.3 %s %s", serverEP.DstToString(), relayKey, wanEP.DstToString(), peerPK)
	_, err := b.configure(spec, fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK))
	requireOK(t, err)
	e.lease = 60 * time.Minute
	p := b.peers[testGW1IP]

	// Establish confirmed relay and move past initial 20s discovery window.
	b.receive(sealRelay(relayKey, true, 0, testClientIP, 1, nil), serverEP)
	e.setInteractive(interactive)
	elapsed.Add(int64(peerDiscoveryTTL + time.Second))
	capBind.drain()
	drainWake(e.wake)

	simStart := now()
	const duration = 23 * time.Minute // 1380s
	simEnd := simStart + duration

	// Schedule next timer wake from probeLAN model.
	timerDelay, timerArmed := e.stepProbes()
	nextTimer := simEnd + time.Second
	if timerArmed {
		nextTimer = now() + timerDelay
	}
	capBind.drain()
	drainWake(e.wake)

	// Schedule periodic traffic: 2-minute WG rekey (type 1 + type 2) and optional 30s data burst (type 4 > 32B).
	nextRekey := simStart + 120*time.Second
	nextData := simEnd + time.Second
	if withAppData {
		nextData = simStart + 30*time.Second
	}
	seq := uint64(10)
	const probeRTT = 50 * time.Millisecond
	pendingReplyAt := simEnd + time.Second
	var pendingNonce []byte

	drainAndTrack := func(cur time.Duration) {
		for _, s := range capBind.drain() {
			switch {
			case len(s.pkt) == relayHeader && binary.BigEndian.Uint32(s.pkt[4:]) == 0:
				relayRegs++
			case len(s.pkt) == probeV2ReqLen && s.pkt[0] == probeV2ReqKind:
				directProbes++
				pendingNonce = append([]byte(nil), s.pkt[5:21]...)
				pendingReplyAt = cur + probeRTT
			case len(s.pkt) == probeV1Len && s.pkt[0] == probeV1ReqKind:
				directProbes++
			}
		}
	}

	stepWake := func(cur time.Duration, fromTimer bool) {
		totalWakeups++
		if fromTimer {
			timerWakeups++
		}
		d, ok := e.stepProbes()
		if ok {
			nextTimer = cur + d
			timerArmed = true
		} else {
			nextTimer = simEnd + time.Second
			timerArmed = false
		}
		drainAndTrack(cur)
	}

	for {
		nextEvent := nextRekey
		if nextData < nextEvent {
			nextEvent = nextData
		}
		if timerArmed && nextTimer < nextEvent {
			nextEvent = nextTimer
		}
		if pendingNonce != nil && pendingReplyAt < nextEvent {
			nextEvent = pendingReplyAt
		}
		if nextEvent > simEnd {
			break
		}
		elapsed.Store(int64(nextEvent))

		switch {
		case pendingNonce != nil && nextEvent == pendingReplyAt:
			nonce := pendingNonce
			pendingNonce = nil
			pendingReplyAt = simEnd + time.Second
			b.receive(buildProbeV2Reply(p.shared, testClientIP, testGW1IP, nonce), wanEP)
			if drainWake(e.wake) {
				stepWake(nextEvent, false)
			}
		case nextEvent == nextRekey:
			seq++
			requireOK(t, b.Send([][]byte{makeWGInit(byte(seq))}, meshEP))
			b.receive(sealRelay(relayKey, true, testGW1IP, testClientIP, seq, makeWGResp(byte(seq))), serverEP)
			capBind.drain()
			if drainWake(e.wake) {
				stepWake(nextEvent, false)
			}
			nextRekey += 120 * time.Second
		case nextEvent == nextData:
			seq++
			requireOK(t, b.Send([][]byte{makeWGRealData(byte(seq))}, meshEP))
			capBind.drain()
			if drainWake(e.wake) {
				stepWake(nextEvent, false)
			}
			nextData += 30 * time.Second
		case timerArmed && nextEvent == nextTimer:
			stepWake(nextEvent, true)
		}
	}
	return timerWakeups, totalWakeups, directProbes, relayRegs
}

func TestScreenOffExitNode23MinSimulation(t *testing.T) {
	baseTimerWakes, baseTotalWakes, baseProbes, baseRegs := runExitNodeSim23Min(t, true, true)
	offTimerWakes, offTotalWakes, offProbes, offRegs := runExitNodeSim23Min(t, false, true)
	rekeyOnlyTimerWakes, rekeyOnlyTotalWakes, rekeyOnlyProbes, rekeyOnlyRegs := runExitNodeSim23Min(t, false, false)

	probeReduction := 100.0 * float64(baseProbes-offProbes) / float64(baseProbes)
	timerWakeReduction := 100.0 * float64(baseTimerWakes-offTimerWakes) / float64(baseTimerWakes)
	totalWakeReduction := 100.0 * float64(baseTotalWakes-offTotalWakes) / float64(baseTotalWakes)
	t.Logf("23min Exit Node (2m rekey + 30s data): BEFORE interactive timerWakes=%d totalWakes=%d directProbes=%d relayReg=%d | AFTER screen-off timerWakes=%d totalWakes=%d directProbes=%d relayReg=%d (directProbes -%.1f%%, timerWakes -%.1f%%, totalWakes -%.1f%%)",
		baseTimerWakes, baseTotalWakes, baseProbes, baseRegs,
		offTimerWakes, offTotalWakes, offProbes, offRegs,
		probeReduction, timerWakeReduction, totalWakeReduction)
	t.Logf("23min Exit Node (2m rekey only, screen-off): timerWakes=%d totalWakes=%d directProbes=%d relayReg=%d",
		rekeyOnlyTimerWakes, rekeyOnlyTotalWakes, rekeyOnlyProbes, rekeyOnlyRegs)

	if probeReduction < 80.0 {
		t.Fatalf("expected >=80%% direct probe reduction, got %.1f%% (before=%d after=%d)", probeReduction, baseProbes, offProbes)
	}
	if timerWakeReduction < 80.0 {
		t.Fatalf("expected >=80%% timer wakeup reduction, got %.1f%% (before=%d after=%d)", timerWakeReduction, baseTimerWakes, offTimerWakes)
	}
	if rekeyOnlyProbes != 0 {
		t.Fatalf("expected 0 direct probes for 2m WG rekeys only while screen-off, got %d", rekeyOnlyProbes)
	}
}

func TestScreenOffNewRoamingCandidateClampsNextProbeAndWakes(t *testing.T) {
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
	wanEP := ep("203.0.113.50:51820")
	roamEP := ep("203.0.113.66:54321")
	meshEP := ep("e2ee/10.77.0.3")
	relayKey := bytes.Repeat([]byte{0x81}, 32)
	localSK, _ := keys(t)
	_, peerPK := keys(t)
	spec := fmt.Sprintf("%s %x\n10.77.0.3 %s %s", serverEP.DstToString(), relayKey, wanEP.DstToString(), peerPK)
	_, err := b.configure(spec, fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK))
	requireOK(t, err)
	p := b.peers[testGW1IP]

	b.receive(sealRelay(relayKey, true, 0, testClientIP, 1, nil), serverEP)
	elapsed.Add(int64(peerDiscoveryTTL + time.Second))
	e.setInteractive(false)
	b.nextRegister = now() + relayRegisterInterval

	// Activate and prove configured path so nextProbe backs off to now + 10s.
	requireOK(t, b.Send([][]byte{makeWGRealData(1)}, meshEP))
	capBind.drain()
	e.stepProbes()
	var nonce []byte
	for _, s := range capBind.drain() {
		if s.dst == wanEP.DstToString() && len(s.pkt) == probeV2ReqLen && s.pkt[0] == probeV2ReqKind {
			nonce = s.pkt[5:21]
		}
	}
	if nonce == nil {
		t.Fatal("expected initial Probe v2 Request")
	}
	b.receive(buildProbeV2Reply(p.shared, testClientIP, testGW1IP, nonce), wanEP)
	if !b.proved(testGW1IP, now()) {
		t.Fatal("expected peer proved")
	}

	// Advance 1s and keep traffic active so p.nextProbe == now + 9s with wasProbing/hadNextWake == true.
	elapsed.Add(int64(time.Second))
	requireOK(t, b.Send([][]byte{makeWGRealData(2)}, meshEP))
	if got := p.nextProbe - now(); got != 9*time.Second {
		t.Fatalf("precondition: expected nextProbe in 9s, got %v", got)
	}
	b.nextRegister = now() + relayRegisterInterval
	e.mu.Lock()
	delay, ok := e.nextWakeLocked(now(), true)
	e.mu.Unlock()
	if !ok || delay != 9*time.Second {
		t.Fatalf("precondition: expected nextWakeLocked=9s, got delay=%v ok=%t", delay, ok)
	}
	drainWake(e.wake)
	capBind.drain()

	// Incoming Probe v2 Request from a new roaming candidate must clamp nextProbe to now+2s and wake.
	var cNonce [16]byte
	cNonce[0] = 0x55
	b.receive(buildProbeV2Request(p.shared, testGW1IP, testClientIP, cNonce), roamEP)
	if got := p.nextProbe - now(); got != probeInterval {
		t.Fatalf("expected nextProbe clamped to %v, got %v", probeInterval, got)
	}
	if !drainWake(e.wake) {
		t.Fatal("expected wake signal when new roaming candidate clamped nextProbe")
	}
	e.mu.Lock()
	delay, ok = e.nextWakeLocked(now(), true)
	e.mu.Unlock()
	if !ok || delay != probeInterval {
		t.Fatalf("expected nextWakeLocked=%v after candidate clamp, got delay=%v ok=%t", probeInterval, delay, ok)
	}
}

func TestScreenOffLegacyLANUnmatchedReplyDoesNotBackOff(t *testing.T) {
	e, _, elapsed, _ := newPowerTestEngine(t)
	now := func() time.Duration { return time.Duration(elapsed.Load()) }
	const legacyIP = 0x0a4d0009
	legacy := &lanPeer{address: netip.MustParseAddr("10.77.0.9")}
	e.peers[legacyIP] = legacy
	e.setInteractive(false)

	// Send initial challenge and prove legacy peer in screen-off mode.
	legacy.lastTraffic = now()
	legacy.nextProbe = 0
	e.stepProbes()
	firstNonce := legacy.probe.nonce
	drainLANProbes(e.lanPort)
	drainWake(e.wake)

	if e.receiveLAN(probePacket(legacyIP, testClientIP, 2, firstNonce[:])) {
		t.Fatal("probe reply should not be passed up to TUN")
	}
	if got := legacy.probe.provedUntil - now(); got != screenOffProbeTTL {
		t.Fatalf("expected provedUntil TTL=%v, got %v", screenOffProbeTTL, got)
	}
	if got := legacy.nextProbe - now(); got != screenOffProbeInterval {
		t.Fatalf("expected nextProbe backoff=%v, got %v", screenOffProbeInterval, got)
	}
	if !drainWake(e.wake) {
		t.Fatal("expected wake after matched legacy probe reply")
	}

	// Advance 8s so nextProbe is 2s away while provedUntil is still 17s away.
	elapsed.Add(int64(8 * time.Second))
	savedProvedUntil := legacy.probe.provedUntil
	savedNextProbe := legacy.nextProbe
	drainWake(e.wake)

	// 1. Duplicate replay of consumed nonce must not extend provedUntil or push nextProbe.
	if e.receiveLAN(probePacket(legacyIP, testClientIP, 2, firstNonce[:])) {
		t.Fatal("duplicate probe reply should not be passed up to TUN")
	}
	if legacy.probe.provedUntil != savedProvedUntil {
		t.Fatalf("duplicate reply modified provedUntil: got %v want %v", legacy.probe.provedUntil, savedProvedUntil)
	}
	if legacy.nextProbe != savedNextProbe {
		t.Fatalf("duplicate reply pushed nextProbe forward: got %v want %v", legacy.nextProbe, savedNextProbe)
	}
	if drainWake(e.wake) {
		t.Fatal("duplicate reply emitted spurious wake")
	}

	// 2. Wrong-nonce reply while a new challenge is pending must not back off or clear pending challenge.
	secondNonce := legacy.probe.challenge(now())
	wrongNonce := secondNonce
	wrongNonce[0] ^= 0xff
	if e.receiveLAN(probePacket(legacyIP, testClientIP, 2, wrongNonce[:])) {
		t.Fatal("wrong-nonce probe reply should not be passed up to TUN")
	}
	if legacy.probe.provedUntil != savedProvedUntil {
		t.Fatalf("wrong-nonce reply modified provedUntil: got %v want %v", legacy.probe.provedUntil, savedProvedUntil)
	}
	if legacy.nextProbe != savedNextProbe {
		t.Fatalf("wrong-nonce reply pushed nextProbe forward: got %v want %v", legacy.nextProbe, savedNextProbe)
	}
	if !legacy.probe.pending(now()) {
		t.Fatal("wrong-nonce reply cleared pending challenge")
	}
	if drainWake(e.wake) {
		t.Fatal("wrong-nonce reply emitted spurious wake")
	}

	// 3. Matching reply for the pending challenge extends provedUntil, backs off nextProbe, and wakes.
	if e.receiveLAN(probePacket(legacyIP, testClientIP, 2, secondNonce[:])) {
		t.Fatal("matched probe reply should not be passed up to TUN")
	}
	if got := legacy.probe.provedUntil - now(); got != screenOffProbeTTL {
		t.Fatalf("expected matched reply provedUntil TTL=%v, got %v", screenOffProbeTTL, got)
	}
	if got := legacy.nextProbe - now(); got != screenOffProbeInterval {
		t.Fatalf("expected matched reply nextProbe backoff=%v, got %v", screenOffProbeInterval, got)
	}
	if !drainWake(e.wake) {
		t.Fatal("expected wake after matched reply")
	}
}
