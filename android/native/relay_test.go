package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

type sentDatagram struct {
	pkt []byte
	dst string
}

type capturingBind struct {
	conn.Bind
	sent []sentDatagram
}

func (b *capturingBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, buf := range bufs {
		b.sent = append(b.sent, sentDatagram{
			pkt: append([]byte(nil), buf...),
			dst: ep.DstToString(),
		})
	}
	return nil
}

func (b *capturingBind) drain() []sentDatagram {
	out := b.sent
	b.sent = nil
	return out
}

type recordingBind struct {
	conn.Bind
	sends int
}

func (b *recordingBind) Send(_ [][]byte, _ conn.Endpoint) error { b.sends++; return nil }

func TestRelayBindEnforcesEndpointsAndLeaseForWireGuardAndControl(t *testing.T) {
	now := time.Second
	e := &engine{forwarding: true, lease: 12 * time.Second, elapsed: func() time.Duration { return now }}
	writer := &recordingBind{Bind: conn.NewStdNetBind()}
	b := &relayBind{Bind: writer, mu: &e.mu, ip: 2, elapsed: e.elapsed, authorized: e.authorized}
	endpoint := func(text string) conn.Endpoint {
		ep, err := b.ParseEndpoint(text)
		requireOK(t, err)
		return ep
	}
	server, legacy, direct, stranger, mesh := endpoint("127.0.0.1:8000"), endpoint("127.0.0.1:8001"), endpoint("127.0.0.1:8002"), endpoint("127.0.0.1:8003"), endpoint("e2ee/0.0.0.3")
	key := bytes.Repeat([]byte{9}, 32)
	sk, pk := keys(t)
	spec := fmt.Sprintf("%s %x\n0.0.0.3 %s %s", server.DstToString(), key, direct.DstToString(), pk)
	_, err := b.configure(spec, uapi(sk, pk, legacy.DstToString(), "0.0.0.4/32"))
	requireOK(t, err)

	wg := make([]byte, 148)
	wg[0] = 1
	ingress := func(packet []byte, ep, want conn.Endpoint) {
		t.Helper()
		n, got := b.receive(packet, ep)
		if want == nil {
			if n != 0 || got != nil {
				t.Fatal("unexpected packet admitted", ep.DstToString())
			}
		} else if n != len(wg) || got == nil || got.DstToString() != want.DstToString() {
			t.Fatal("authorized handshake dropped or misrouted")
		}
	}
	challenge := func() []byte { return sealRelay(key, true, 0, b.ip, 42, nil) }
	probe := func() []byte { return append([]byte{1}, make([]byte, 16)...) }

	ingress(wg, stranger, nil)
	ingress(wg, legacy, legacy)
	large := make([]byte, maxWG+16)
	large[0] = 4
	if n, ep := b.receive(large, legacy); n != len(large) || ep != legacy {
		t.Fatal("configured legacy LAN peer was limited to the relay MTU")
	}
	ingress(wg, direct, mesh)
	ingress(sealRelay(key, true, 3, b.ip, 1, wg), server, mesh)
	ingress(probe(), direct, nil)
	ingress(challenge(), server, nil)
	for _, ep := range []conn.Endpoint{mesh, legacy, stranger} {
		requireOK(t, b.Send([][]byte{wg}, ep))
	}
	if writer.sends != 4 {
		t.Fatalf("expected two control replies and two authorized sends, got %d", writer.sends)
	}

	closed := func() {
		t.Helper()
		for _, ep := range []conn.Endpoint{direct, legacy, stranger} {
			ingress(wg, ep, nil)
		}
		ingress(sealRelay(key, true, 3, b.ip, 2, wg), server, nil)
		ingress(probe(), direct, nil)
		ingress(challenge(), server, nil)
		b.tick(now)
		for _, ep := range []conn.Endpoint{mesh, legacy} {
			requireOK(t, b.Send([][]byte{wg}, ep))
		}
		if writer.sends != 4 {
			t.Fatal("expired or withdrawn policy emitted a datagram")
		}
	}
	now = e.lease
	closed()
	now = time.Second
	e.setForwarding(false)
	closed()
	e.forwarding, e.lease = true, 12*time.Second
	_, err = b.configure(spec, "private_key="+sk+"\nreplace_peers=true\n")
	requireOK(t, err)
	ingress(wg, legacy, nil)
	requireOK(t, b.Send([][]byte{wg}, legacy))
	if writer.sends != 4 {
		t.Fatal("removed legacy peer could still send")
	}
}

func TestRelayWireVector(t *testing.T) {
	var nonce [16]byte
	for i := range nonce {
		nonce[i] = byte(i)
	}
	if hex.EncodeToString(directProof([32]byte(bytes.Repeat([]byte{9}, 32)), 0x0a000002, 0x0a000003, nonce[:])) != "233b7bc17a07a58d2ae8d0759c3d2e48" {
		t.Fatal("direct proof differs from protocol vector")
	}
	shared := [32]byte(bytes.Repeat([]byte{0x42}, 32))
	reqNonce := bytes.Repeat([]byte{7}, 16)
	reqMAC := directRequestMAC(shared, 0x0a4d0002, 0x0a4d0003, reqNonce)
	if hex.EncodeToString(reqMAC) != "72d3b093126ce17c4f2fd375f5247354" {
		t.Fatalf("directRequestMAC vector mismatch: got %x", reqMAC)
	}
	if hmac.Equal(reqMAC, directRequestMAC(shared, 0x0a4d0003, 0x0a4d0002, reqNonce)) ||
		hmac.Equal(reqMAC, directProof(shared, 0x0a4d0002, 0x0a4d0003, reqNonce)) {
		t.Fatal("directRequestMAC lacks direction or domain separation")
	}
	key, data := bytes.Repeat([]byte{7}, 32), make([]byte, 32)
	data[0] = 4
	frame := sealRelay(key, false, 0x0a000002, 0x0a000003, 42, data)
	if hex.EncodeToString(frame[16:32]) != "3854f10bc5b6c8e209ff0de924dac786" || hmac.Equal(frame[16:32], relayTag(key, true, frame)) {
		t.Fatal("relay tag check failed")
	}
	var w replayWindow
	for _, seq := range []uint64{3, 1, 2, 68} {
		if !w.accept(seq) {
			t.Fatal(seq)
		}
	}
	for _, seq := range []uint64{0, 3, 68} {
		if w.accept(seq) {
			t.Fatal(seq)
		}
	}
}

func TestBlindRelayDirectLossRecoveryAndClosedQueues(t *testing.T) {
	lab := newNativeLab(t)
	relayKeys := map[uint32][]byte{}
	for i, p := range lab.peers {
		relayKeys[p.ip] = bytes.Repeat([]byte{byte(i + 1)}, 32)
	}
	server, bound, forwarded := testBlindRelay(t, relayKeys)
	configure := func(direct bool, deadline time.Duration) {
		for i, p := range lab.peers {
			remote := lab.peers[1-i]
			cfg := strings.Replace(p.config, lab.relay.endpoint, "e2ee/"+remote.ipText, 1)
			path := "-"
			if direct {
				path = lab.relay.endpoint
			}
			_, after, _ := strings.Cut(p.config, "public_key=")
			pub, _, _ := strings.Cut(after, "\n")
			spec := fmt.Sprintf("%s %x\n%s %s %s", server, relayKeys[p.ip], remote.ipText, path, pub)
			requireOK(t, p.engine.configurePeers(cfg, remote.ipText, spec, deadline))
			p.engine.sendProbes()
		}
	}
	const cellularLease = 120 * time.Second
	configure(false, time.Duration(lab.elapsed.Load())+cellularLease)
	await(t, 3*time.Second, func() bool { return bound.Load() == 2 })
	lab.send(t, 0, 1, false)
	lab.send(t, 1, 2, false)
	if forwarded.Load() == 0 {
		t.Fatal("missing relayed packets")
	}
	a, b := lab.peers[0], lab.peers[1]
	peer := a.engine.peers[b.ip]
	for marker := byte(10); marker < 14; marker++ {
		start := time.Duration(lab.elapsed.Load())
		lab.elapsed.Add(int64(52 * time.Second))
		lab.send(t, 0, marker, false)
		configure(false, start+cellularLease)
		if a.engine.peers[b.ip] != peer {
			t.Fatal("unchanged cellular poll replaced the live WireGuard peer")
		}
	}
	renew := func(direct bool) { configure(direct, time.Duration(lab.elapsed.Load())+testAuthorizationTTL) }
	prove := func() {
		for i, p := range lab.peers {
			remote := lab.peers[1-i]
			await(t, 3*time.Second, func() bool { p.engine.sendProbes(); return p.engine.paths() == remote.ipText })
		}
	}
	renew(true)
	prove()
	before := forwarded.Load()
	lab.send(t, 0, 3, false)
	if forwarded.Load() != before {
		t.Fatal("proven direct path used relay")
	}
	lab.relay.blocked.Store(3)
	lab.elapsed.Add(int64(probeTTL))
	renew(true)
	lab.send(t, 1, 4, false)
	if forwarded.Load() <= before {
		t.Fatal("did not fall back through the encrypted relay")
	}
	lab.relay.blocked.Store(0)
	prove()
	before = forwarded.Load()
	lab.send(t, 1, 5, false)
	if forwarded.Load() != before {
		t.Fatal("failed to recover direct transport")
	}
	lab.elapsed.Add(int64(testAuthorizationTTL))
	packet := ipPacket(a.ip, b.ip, 6)
	if a.engine.transmitLAN(packet) || a.engine.transmitHub(packet) || b.engine.receiveHub(packet) {
		t.Fatal("expired pin allowed application traffic")
	}
	requireOK(t, a.engine.configurePeers("replace_peers=true\n", "", "", 0))
	a.tun.read <- packet
	expectNoPacket(t, lab.hubTun.written, 100*time.Millisecond, "hub received plaintext during loss or reload")
}

func TestProbeV2RoundTripAndSymmetricNatRoaming(t *testing.T) {
	now := time.Second
	e := &engine{
		local:      testClientIP,
		forwarding: true,
		lease:      60 * time.Second,
		elapsed:    func() time.Duration { return now },
	}
	capBind := &capturingBind{Bind: conn.NewStdNetBind()}
	b := &relayBind{Bind: capBind, mu: &e.mu, ip: testClientIP, elapsed: e.elapsed, authorized: e.authorized}
	e.relay = b

	ep := func(s string) conn.Endpoint {
		t.Helper()
		parsed, err := b.ParseEndpoint(s)
		requireOK(t, err)
		return parsed
	}

	serverEP := ep("198.51.100.1:51821")
	peer1Mesh := ep("e2ee/10.77.0.3")
	peer2Mesh := ep("e2ee/10.77.0.4")
	roamEP := ep("203.0.113.20:54321")

	relayKey := bytes.Repeat([]byte{5}, 32)
	localSK, localPK := keys(t)
	peer1SK, peer1PK := keys(t)
	peer2SK, peer2PK := keys(t)

	// Peer 1 and Peer 2 have "-" (no configured endpoint); shared keys must still be derived.
	spec := fmt.Sprintf("%s %x\n10.77.0.3 - %s\n10.77.0.4 - %s", serverEP.DstToString(), relayKey, peer1PK, peer2PK)
	uapiCfg := fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK)
	pins, err := b.configure(spec, uapiCfg)
	requireOK(t, err)
	e.pinned = pins
	e.peers = map[uint32]*lanPeer{
		testGW1IP: {address: ep("10.77.0.3:1").DstIP()},
		testGW2IP: {address: ep("10.77.0.4:1").DstIP()},
	}

	expectedShared1, err := directKey("private_key="+peer1SK+"\n", localPK)
	requireOK(t, err)
	if b.peers[testGW1IP].shared != expectedShared1 {
		t.Fatal("shared key was not derived symmetrically when configured endpoint is -")
	}

	wg := make([]byte, 148)
	wg[0] = 1
	// Initially unproven: Send uses relay and paths() is empty.
	if b.proved(testGW1IP, now) || e.paths() != "" {
		t.Fatal("unproven peer reported as direct")
	}
	requireOK(t, b.Send([][]byte{wg}, peer1Mesh))
	sent := capBind.drain()
	if len(sent) != 1 || sent[0].dst != serverEP.DstToString() {
		t.Fatalf("expected relay send before proof, got %+v", sent)
	}

	// Peer 1 behind symmetric NAT sends authenticated Probe v2 Request from roamEP.
	var peerNonce [16]byte
	for i := range peerNonce {
		peerNonce[i] = byte(i + 1)
	}
	req := buildProbeV2Request(expectedShared1, testGW1IP, testClientIP, peerNonce)
	if n, got := b.receive(req, roamEP); n != 0 || got != nil {
		t.Fatal("probe v2 request leaked to WireGuard")
	}
	sent = capBind.drain()
	if len(sent) != 2 {
		t.Fatalf("expected reply + immediate candidate probe, got %d datagrams", len(sent))
	}
	replyPkt, candProbePkt := sent[0], sent[1]
	if replyPkt.dst != roamEP.DstToString() || len(replyPkt.pkt) != probeV2RespLen || replyPkt.pkt[0] != probeV2RespKind {
		t.Fatalf("unexpected probe v2 reply: dst=%s len=%d kind=%d", replyPkt.dst, len(replyPkt.pkt), replyPkt.pkt[0])
	}
	if !hmac.Equal(replyPkt.pkt[5:21], directProof(expectedShared1, testGW1IP, testClientIP, peerNonce[:])) {
		t.Fatal("probe v2 reply proof mismatch")
	}
	if candProbePkt.dst != roamEP.DstToString() || len(candProbePkt.pkt) != probeV2ReqLen || candProbePkt.pkt[0] != probeV2ReqKind {
		t.Fatalf("unexpected candidate probe v2 request: dst=%s len=%d", candProbePkt.dst, len(candProbePkt.pkt))
	}
	if !hmac.Equal(candProbePkt.pkt[21:37], directRequestMAC(expectedShared1, testClientIP, testGW1IP, candProbePkt.pkt[5:21])) {
		t.Fatal("candidate probe v2 request MAC mismatch")
	}

	// Second immediate request at the same timestamp replies, but rate-limits immediate probe send.
	b.receive(req, roamEP)
	sent = capBind.drain()
	if len(sent) != 1 || len(sent[0].pkt) != probeV2RespLen {
		t.Fatalf("expected rate-limited single reply, got %d datagrams", len(sent))
	}

	// Fresh candidate admits incoming WG packets, but outbound still uses relay until proved.
	if n, got := b.receive(wg, roamEP); n != len(wg) || got != b.peers[testGW1IP].endpoint {
		t.Fatal("fresh candidate did not admit WireGuard packet")
	}
	if b.proved(testGW1IP, now) {
		t.Fatal("unproven candidate reported as proved")
	}

	// Peer 1 answers our candidate challenge with a valid Probe v2 Reply -> promotes candidate to roamed.
	candReply := buildProbeV2Reply(expectedShared1, testClientIP, testGW1IP, candProbePkt.pkt[5:21])
	if n, got := b.receive(candReply, roamEP); n != 0 || got != nil {
		t.Fatal("probe v2 reply leaked to WireGuard")
	}
	if !b.proved(testGW1IP, now) || e.paths() != "10.77.0.3" {
		t.Fatalf("roamed peer not reported as direct: proved=%v paths=%q", b.proved(testGW1IP, now), e.paths())
	}
	if len(b.peers[testGW1IP].candidates) != 0 || b.peers[testGW1IP].roamed == nil {
		t.Fatal("candidate was not promoted cleanly to roamed")
	}

	// Outbound WireGuard traffic now goes directly to roamEP.
	requireOK(t, b.Send([][]byte{wg}, peer1Mesh))
	sent = capBind.drain()
	if len(sent) != 1 || sent[0].dst != roamEP.DstToString() {
		t.Fatalf("expected direct send to roamed endpoint %s, got %+v", roamEP.DstToString(), sent)
	}

	// If Peer 2 later proves the same NAT address roamEP, Peer 1's stale roamed slot is cleared.
	shared2, err := directKey("private_key="+peer2SK+"\n", localPK)
	requireOK(t, err)
	req2 := buildProbeV2Request(shared2, testGW2IP, testClientIP, peerNonce)
	b.receive(req2, roamEP)
	sent = capBind.drain()
	if len(sent) != 2 {
		t.Fatalf("expected reply + probe for peer 2, got %d", len(sent))
	}
	reply2 := buildProbeV2Reply(shared2, testClientIP, testGW2IP, sent[1].pkt[5:21])
	b.receive(reply2, roamEP)
	if !b.proved(testGW2IP, now) {
		t.Fatal("peer 2 did not promote to roamed")
	}
	if b.peers[testGW1IP].roamed != nil || b.proved(testGW1IP, now) {
		t.Fatal("peer 1 stale roamed endpoint was not cleared when peer 2 claimed same address")
	}
	requireOK(t, b.Send([][]byte{wg}, peer2Mesh))
	sent = capBind.drain()
	if len(sent) != 1 || sent[0].dst != roamEP.DstToString() {
		t.Fatalf("expected peer 2 direct send to %s, got %+v", roamEP.DstToString(), sent)
	}
}

func TestProbeV2ReplayCannotOverwriteActiveRoamedAndLeaseClearsState(t *testing.T) {
	now := time.Second
	e := &engine{
		local:      testClientIP,
		forwarding: true,
		lease:      120 * time.Second,
		elapsed:    func() time.Duration { return now },
	}
	capBind := &capturingBind{Bind: conn.NewStdNetBind()}
	b := &relayBind{Bind: capBind, mu: &e.mu, ip: testClientIP, elapsed: e.elapsed, authorized: e.authorized}
	e.relay = b

	ep := func(s string) conn.Endpoint {
		t.Helper()
		parsed, err := b.ParseEndpoint(s)
		requireOK(t, err)
		return parsed
	}

	serverEP := ep("198.51.100.1:51821")
	legitEP := ep("203.0.113.20:54321")
	spoofEP := ep("198.51.100.99:40000")
	peerMesh := ep("e2ee/10.77.0.3")

	relayKey := bytes.Repeat([]byte{6}, 32)
	localSK, _ := keys(t)
	_, peerPK := keys(t)
	spec := fmt.Sprintf("%s %x\n10.77.0.3 - %s", serverEP.DstToString(), relayKey, peerPK)
	uapiCfg := fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK)
	_, err := b.configure(spec, uapiCfg)
	requireOK(t, err)

	shared := b.peers[testGW1IP].shared
	var nonce [16]byte
	nonce[0] = 0xaa
	capturedReq := buildProbeV2Request(shared, testGW1IP, testClientIP, nonce)

	// Legitimate peer establishes roamed endpoint.
	b.receive(capturedReq, legitEP)
	sent := capBind.drain()
	b.receive(buildProbeV2Reply(shared, testClientIP, testGW1IP, sent[1].pkt[5:21]), legitEP)
	if !b.proved(testGW1IP, now) {
		t.Fatal("legitimate roamed path failed to prove")
	}

	// Attacker replays captured Probe v2 Request from spoofEP.
	now += 2 * time.Second
	b.receive(capturedReq, spoofEP)
	sent = capBind.drain()
	if len(sent) != 2 {
		t.Fatalf("expected reply + candidate challenge to spoofEP, got %d", len(sent))
	}
	// Attacker tries a forged Probe v2 Reply with wrong MAC.
	forged := buildProbeV2Reply([32]byte{1}, testClientIP, testGW1IP, sent[1].pkt[5:21])
	b.receive(forged, spoofEP)

	// Active roamed endpoint must remain legitEP!
	wg := make([]byte, 148)
	wg[0] = 1
	requireOK(t, b.Send([][]byte{wg}, peerMesh))
	sent = capBind.drain()
	if len(sent) != 1 || sent[0].dst != legitEP.DstToString() {
		t.Fatalf("replay attack hijacked outbound traffic to %+v", sent)
	}
	if b.peers[testGW1IP].roamed.DstToString() != legitEP.DstToString() {
		t.Fatal("replay attack overwrote roamed slot")
	}

	// Candidate expires after candidateTTL (10s) on tick.
	now += candidateTTL
	b.tick(now)
	capBind.drain()
	if len(b.peers[testGW1IP].candidates) != 0 {
		t.Fatal("expired candidate was not cleared on tick")
	}

	// Roamed grace: after probeTTL (8s), proved is false and traffic uses relay,
	// but tick keeps probing roamed during 8s grace (16s total from last proof), then clears after 16s.
	now = time.Second + probeTTL
	if b.proved(testGW1IP, now) {
		t.Fatal("expired roamed probe still reported as proved")
	}
	requireOK(t, b.Send([][]byte{wg}, peerMesh))
	sent = capBind.drain()
	if len(sent) != 1 || sent[0].dst != serverEP.DstToString() {
		t.Fatalf("expected relay fallback after roamed TTL, got %+v", sent)
	}
	b.tick(now)
	sent = capBind.drain()
	foundRoamedProbe := false
	for _, s := range sent {
		if s.dst == legitEP.DstToString() && len(s.pkt) == probeV2ReqLen && s.pkt[0] == probeV2ReqKind {
			foundRoamedProbe = true
		}
	}
	if !foundRoamedProbe {
		t.Fatal("roamed endpoint was not probed during grace window")
	}
	now = time.Second + probeTTL + roamedGrace
	b.tick(now)
	capBind.drain()
	if b.peers[testGW1IP].roamed != nil {
		t.Fatal("roamed endpoint was not cleared after 16s total window")
	}

	// Re-establish roamed, then verify authorization drop clears roamed/candidates/probes.
	now = 40 * time.Second
	b.receive(capturedReq, legitEP)
	sent = capBind.drain()
	b.receive(buildProbeV2Reply(shared, testClientIP, testGW1IP, sent[1].pkt[5:21]), legitEP)
	if !b.proved(testGW1IP, now) {
		t.Fatal("failed to re-establish roamed")
	}
	e.setForwarding(false)
	if b.peers[testGW1IP].roamed != nil || len(b.peers[testGW1IP].candidates) != 0 || b.peers[testGW1IP].roamedProbe.provedUntil != 0 {
		t.Fatal("setForwarding(false) did not clear roaming state")
	}

	// Re-establish roamed, then verify peer key change clears roaming state.
	e.forwarding, e.lease = true, 200*time.Second
	now = 50 * time.Second
	b.receive(capturedReq, legitEP)
	sent = capBind.drain()
	b.receive(buildProbeV2Reply(shared, testClientIP, testGW1IP, sent[1].pkt[5:21]), legitEP)
	if !b.proved(testGW1IP, now) {
		t.Fatal("failed to establish roamed before key rotation")
	}
	_, rotatedPK := keys(t)
	rotatedSpec := fmt.Sprintf("%s %x\n10.77.0.3 - %s", serverEP.DstToString(), relayKey, rotatedPK)
	_, err = b.configure(rotatedSpec, uapiCfg)
	requireOK(t, err)
	if b.peers[testGW1IP].roamed != nil || b.proved(testGW1IP, now) {
		t.Fatal("peer key rotation did not clear roaming state")
	}
}

func TestLegacyV1LanFallbackAndWanV2Only(t *testing.T) {
	now := time.Second
	e := &engine{
		local:      testClientIP,
		forwarding: true,
		lease:      120 * time.Second,
		elapsed:    func() time.Duration { return now },
	}
	capBind := &capturingBind{Bind: conn.NewStdNetBind()}
	b := &relayBind{Bind: capBind, mu: &e.mu, ip: testClientIP, elapsed: e.elapsed, authorized: e.authorized}

	ep := func(s string) conn.Endpoint {
		t.Helper()
		parsed, err := b.ParseEndpoint(s)
		requireOK(t, err)
		return parsed
	}

	serverEP := ep("198.51.100.1:51821")
	lanEP := ep("192.168.1.50:51820")
	wanV4EP := ep("203.0.113.50:51820")
	wanV6EP := ep("[2001:db8::50]:51820")
	strangerEP := ep("192.168.1.99:51820")

	relayKey := bytes.Repeat([]byte{8}, 32)
	localSK, _ := keys(t)
	_, pkLan := keys(t)
	_, pkV4 := keys(t)
	_, pkV6 := keys(t)

	spec := fmt.Sprintf("%s %x\n10.77.0.3 %s %s\n10.77.0.4 %s %s\n10.77.0.5 %s %s",
		serverEP.DstToString(), relayKey,
		lanEP.DstToString(), pkLan,
		wanV4EP.DstToString(), pkV4,
		wanV6EP.DstToString(), pkV6,
	)
	_, err := b.configure(spec, fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK))
	requireOK(t, err)

	findProbe := func(list []sentDatagram, dst string) *sentDatagram {
		for i := range list {
			if list[i].dst == dst {
				return &list[i]
			}
		}
		return nil
	}

	// Tick 1: all three configured endpoints start with Probe v2 (37B).
	b.tick(now)
	sent := capBind.drain()
	for _, dst := range []string{lanEP.DstToString(), wanV4EP.DstToString(), wanV6EP.DstToString()} {
		p := findProbe(sent, dst)
		if p == nil || len(p.pkt) != probeV2ReqLen || p.pkt[0] != probeV2ReqKind {
			t.Fatalf("tick 1 expected probe v2 to %s, got %+v", dst, p)
		}
	}

	// Tick 2 (still unproven): private LAN alternates to Probe v1 (17B), while WAN IPv4/IPv6 stay Probe v2 (37B).
	now += 2 * time.Second
	b.tick(now)
	sent = capBind.drain()
	lanPkt := findProbe(sent, lanEP.DstToString())
	if lanPkt == nil || len(lanPkt.pkt) != probeV1Len || lanPkt.pkt[0] != probeV1ReqKind {
		t.Fatalf("tick 2 expected probe v1 fallback to LAN peer, got %+v", lanPkt)
	}
	for _, dst := range []string{wanV4EP.DstToString(), wanV6EP.DstToString()} {
		p := findProbe(sent, dst)
		if p == nil || len(p.pkt) != probeV2ReqLen || p.pkt[0] != probeV2ReqKind {
			t.Fatalf("tick 2 WAN peer %s must stay probe v2, got %+v", dst, p)
		}
	}

	// Probe v1 from a non-configured address must be ignored.
	lanShared := b.peers[testGW1IP].shared
	v1Reply := buildProbeV1Reply(lanShared, testClientIP, testGW1IP, lanPkt.pkt[1:17])
	b.receive(v1Reply, strangerEP)
	if b.proved(testGW1IP, now) {
		t.Fatal("probe v1 reply accepted from non-configured endpoint")
	}

	// Probe v1 reply from configured LAN endpoint proves LAN peer and locks configuredVer to v1 while alive.
	b.receive(v1Reply, lanEP)
	if !b.proved(testGW1IP, now) {
		t.Fatal("legacy v1 LAN peer failed to prove")
	}

	// WAN IPv4 and IPv6 reply with Probe v2.
	v4Pkt := findProbe(sent, wanV4EP.DstToString())
	v6Pkt := findProbe(sent, wanV6EP.DstToString())
	b.receive(buildProbeV2Reply(b.peers[testGW2IP].shared, testClientIP, testGW2IP, v4Pkt.pkt[5:21]), wanV4EP)
	b.receive(buildProbeV2Reply(b.peers[0x0a4d0005].shared, testClientIP, 0x0a4d0005, v6Pkt.pkt[5:21]), wanV6EP)
	if !b.proved(testGW2IP, now) || !b.proved(0x0a4d0005, now) {
		t.Fatal("WAN IPv4/IPv6 peers failed to prove via Probe v2")
	}

	// Tick 3 (all alive): LAN peer remembers v1 (17B), WAN peers send v2 (37B).
	now += 2 * time.Second
	b.tick(now)
	sent = capBind.drain()
	lanPkt3 := findProbe(sent, lanEP.DstToString())
	if lanPkt3 == nil || len(lanPkt3.pkt) != probeV1Len || lanPkt3.pkt[0] != probeV1ReqKind {
		t.Fatalf("alive v1 LAN peer should keep sending v1, got %+v", lanPkt3)
	}
	for _, dst := range []string{wanV4EP.DstToString(), wanV6EP.DstToString()} {
		p := findProbe(sent, dst)
		if p == nil || len(p.pkt) != probeV2ReqLen || p.pkt[0] != probeV2ReqKind {
			t.Fatalf("alive WAN peer %s should keep sending v2, got %+v", dst, p)
		}
	}
}

func TestReplayBurstDoesNotClobberInFlightCandidateRoam(t *testing.T) {
	now := time.Second
	e := &engine{
		local:      testClientIP,
		forwarding: true,
		lease:      120 * time.Second,
		elapsed:    func() time.Duration { return now },
	}
	capBind := &capturingBind{Bind: conn.NewStdNetBind()}
	b := &relayBind{Bind: capBind, mu: &e.mu, ip: testClientIP, elapsed: e.elapsed, authorized: e.authorized}

	ep := func(s string) conn.Endpoint {
		t.Helper()
		parsed, err := b.ParseEndpoint(s)
		requireOK(t, err)
		return parsed
	}

	serverEP := ep("198.51.100.1:51821")
	legitCandEP := ep("203.0.113.20:54321")
	spoofEPs := []conn.Endpoint{
		ep("198.51.100.10:40001"),
		ep("198.51.100.11:40002"),
		ep("198.51.100.12:40003"),
		ep("198.51.100.13:40004"),
		ep("198.51.100.14:40005"),
	}

	relayKey := bytes.Repeat([]byte{9}, 32)
	localSK, _ := keys(t)
	_, peerPK := keys(t)
	spec := fmt.Sprintf("%s %x\n10.77.0.3 - %s", serverEP.DstToString(), relayKey, peerPK)
	_, err := b.configure(spec, fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK))
	requireOK(t, err)

	shared := b.peers[testGW1IP].shared
	var nonce [16]byte
	nonce[0] = 0x55
	req := buildProbeV2Request(shared, testGW1IP, testClientIP, nonce)

	// Legitimate peer initiates candidate roam.
	b.receive(req, legitCandEP)
	sent := capBind.drain()
	if len(sent) != 2 {
		t.Fatalf("expected reply + candidate probe for legit roam, got %d", len(sent))
	}
	legitChallengeNonce := append([]byte(nil), sent[1].pkt[5:21]...)

	// Attacker floods replayed Probe v2 Requests from 5 different spoofed endpoints.
	for _, sp := range spoofEPs {
		b.receive(req, sp)
		capBind.drain()
	}
	if got := len(b.peers[testGW1IP].candidates); got != maxCandidates {
		t.Fatalf("expected candidates capped at %d, got %d", maxCandidates, got)
	}

	// Legitimate peer's reply to its in-flight challenge still succeeds and promotes to roamed.
	b.receive(buildProbeV2Reply(shared, testClientIP, testGW1IP, legitChallengeNonce), legitCandEP)
	if !b.proved(testGW1IP, now) {
		t.Fatal("in-flight legitimate candidate roam was clobbered by spoofed replays")
	}
	if got := endpointKey(b.peers[testGW1IP].roamed); got != endpointKey(legitCandEP) {
		t.Fatalf("expected roamed=%s, got %s", endpointKey(legitCandEP), got)
	}
	if len(b.peers[testGW1IP].candidates) != 0 {
		t.Fatal("candidates slice was not cleared on promotion")
	}
}

func TestEndpointKeyCanonicalizesIpv4MappedIpv6(t *testing.T) {
	b := &relayBind{Bind: conn.NewStdNetBind()}
	mapped, err := b.ParseEndpoint("[::ffff:203.0.113.10]:41000")
	requireOK(t, err)
	plain, err := b.ParseEndpoint("203.0.113.10:41000")
	requireOK(t, err)
	if got := endpointKey(mapped); got != "203.0.113.10:41000" {
		t.Fatalf("expected canonical 203.0.113.10:41000, got %q", got)
	}
	if endpointKey(mapped) != endpointKey(plain) {
		t.Fatalf("mapped key %q != plain key %q", endpointKey(mapped), endpointKey(plain))
	}

	// Verify receive() matches a configured plain IPv4 peer when packets arrive via mapped IPv6.
	now := time.Second
	e := &engine{forwarding: true, lease: 60 * time.Second, elapsed: func() time.Duration { return now }}
	capBind := &capturingBind{Bind: conn.NewStdNetBind()}
	rb := &relayBind{Bind: capBind, mu: &e.mu, ip: testClientIP, elapsed: e.elapsed, authorized: e.authorized}
	localSK, _ := keys(t)
	_, peerPK := keys(t)
	spec := fmt.Sprintf("198.51.100.1:51821 %x\n10.77.0.3 203.0.113.10:41000 %s", bytes.Repeat([]byte{3}, 32), peerPK)
	_, err = rb.configure(spec, fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK))
	requireOK(t, err)
	rb.tick(now)
	sent := capBind.drain()
	var challengeNonce []byte
	for _, s := range sent {
		if s.dst == "203.0.113.10:41000" && len(s.pkt) == probeV2ReqLen {
			challengeNonce = s.pkt[5:21]
		}
	}
	if challengeNonce == nil {
		t.Fatal("missing probe v2 challenge to configured peer")
	}
	rb.receive(buildProbeV2Reply(rb.peers[testGW1IP].shared, testClientIP, testGW1IP, challengeNonce), mapped)
	if !rb.proved(testGW1IP, now) {
		t.Fatal("mapped IPv6 reply did not match configured IPv4 peer")
	}
}

func TestMatchWireGuardPeerRoamedGraceWindow(t *testing.T) {
	now := time.Second
	e := &engine{
		local:      testClientIP,
		forwarding: true,
		lease:      120 * time.Second,
		elapsed:    func() time.Duration { return now },
	}
	capBind := &capturingBind{Bind: conn.NewStdNetBind()}
	b := &relayBind{Bind: capBind, mu: &e.mu, ip: testClientIP, elapsed: e.elapsed, authorized: e.authorized}

	ep := func(s string) conn.Endpoint {
		t.Helper()
		parsed, err := b.ParseEndpoint(s)
		requireOK(t, err)
		return parsed
	}

	roamEP := ep("203.0.113.20:54321")
	localSK, _ := keys(t)
	_, peerPK := keys(t)
	spec := fmt.Sprintf("198.51.100.1:51821 %x\n10.77.0.3 - %s", bytes.Repeat([]byte{4}, 32), peerPK)
	_, err := b.configure(spec, fmt.Sprintf("private_key=%s\nreplace_peers=true\n", localSK))
	requireOK(t, err)

	shared := b.peers[testGW1IP].shared
	var nonce [16]byte
	nonce[0] = 0x77
	b.receive(buildProbeV2Request(shared, testGW1IP, testClientIP, nonce), roamEP)
	sent := capBind.drain()
	b.receive(buildProbeV2Reply(shared, testClientIP, testGW1IP, sent[1].pkt[5:21]), roamEP)
	if !b.proved(testGW1IP, now) {
		t.Fatal("failed to prove roamed peer")
	}

	wg := make([]byte, 148)
	wg[0] = 1

	// Within probeTTL (t = 1s + 5s = 6s): active proven, admitted.
	now = time.Second + 5*time.Second
	if n, got := b.receive(wg, roamEP); n != len(wg) || got != b.peers[testGW1IP].endpoint {
		t.Fatal("expected WG admission while roamed is alive")
	}

	// Within grace window (between 8s and 16s after last proof, e.g. t = 1s + 12s = 13s):
	// outbound falls back to relay, but inbound WG from roamed is still admitted.
	now = time.Second + 12*time.Second
	if b.proved(testGW1IP, now) {
		t.Fatal("roamed should not be active outbound during grace window")
	}
	if n, got := b.receive(wg, roamEP); n != len(wg) || got != b.peers[testGW1IP].endpoint {
		t.Fatal("expected inbound WG admission during roamed grace window (8s..16s)")
	}

	// At and after 16s from last proof (t = 1s + 16s = 17s): dropped.
	now = time.Second + 16*time.Second
	if n, got := b.receive(wg, roamEP); n != 0 || got != nil {
		t.Fatal("expected inbound WG packet to be dropped after 16s total roamed window")
	}
}
