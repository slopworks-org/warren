package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

type recordingBind struct {
	conn.Bind
	sends int
}

func (b *recordingBind) Send(_ [][]byte, _ conn.Endpoint) error {
	b.sends++
	return nil
}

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
	server, legacy, direct, stranger := endpoint("127.0.0.1:8000"), endpoint("127.0.0.1:8001"), endpoint("127.0.0.1:8002"), endpoint("127.0.0.1:8003")
	mesh := endpoint("e2ee/0.0.0.3")
	key := bytes.Repeat([]byte{9}, 32)
	sk, pk := keys(t)
	config := uapi(sk, pk, legacy.DstToString(), "0.0.0.4/32")
	spec := fmt.Sprintf("%s %x\n0.0.0.3 %s %s", server.DstToString(), key, direct.DstToString(), pk)
	_, err := b.configure(spec, config)
	requireOK(t, err)
	wg := make([]byte, 148)
	wg[0] = 1 // WireGuard handshake initiation.
	ingress := func(packet []byte, ep conn.Endpoint, want conn.Endpoint) {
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
	proof := directProof([32]byte(bytes.Repeat([]byte{9}, 32)), 0x0a000002, 0x0a000003, nonce[:])
	if hex.EncodeToString(proof) != "233b7bc17a07a58d2ae8d0759c3d2e48" {
		t.Fatal("direct proof differs from protocol vector")
	}
	key := bytes.Repeat([]byte{7}, 32)
	data := make([]byte, 32)
	data[0] = 4
	frame := sealRelay(key, false, 0x0a000002, 0x0a000003, 42, data)
	if hex.EncodeToString(frame[16:32]) != "3854f10bc5b6c8e209ff0de924dac786" {
		t.Fatal("wrong v1 uplink tag")
	}
	if hmac.Equal(frame[16:32], relayTag(key, true, frame)) {
		t.Fatal("reflected frame authenticated")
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

// A relay fixture with no WireGuard implementation or private peer keys.
func testBlindRelay(t *testing.T, keys map[uint32][]byte) (string, *atomic.Uint64, *atomic.Uint64) {
	t.Helper()
	s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	requireOK(t, err)
	var bound, forwarded atomic.Uint64
	done := make(chan struct{})
	t.Cleanup(func() { s.Close(); <-done })
	go func() {
		defer close(done)
		addresses := make(map[uint32]netip.AddrPort)
		pending := make(map[uint32]netip.AddrPort)
		sequence := make(map[uint32]uint64)
		var buf [2048]byte
		for {
			n, addr, err := s.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			frame := buf[:n]
			if n < relayHeader {
				continue
			}
			src, dst := binary.BigEndian.Uint32(frame), binary.BigEndian.Uint32(frame[4:])
			seq := binary.BigEndian.Uint64(frame[8:])
			key, ok := keys[src]
			if !ok || !hmac.Equal(frame[16:32], relayTag(key, false, frame)) {
				continue
			}
			switch {
			case dst == 0:
				if addr != addresses[src] {
					pending[src] = addr
					s.WriteToUDPAddrPort(sealRelay(key, true, 0, src, 1984, nil), addr)
				}
			case dst == src && seq == 1984 && pending[src] == addr:
				addresses[src] = addr
				bound.Store(uint64(len(addresses)))
			case addresses[src] == addr && addresses[dst].IsValid() && wireguardPacket(frame[32:]):
				sequence[dst]++
				s.WriteToUDPAddrPort(sealRelay(keys[dst], true, src, dst, sequence[dst], frame[32:]), addresses[dst])
				forwarded.Add(1)
			}
		}
	}()
	return s.LocalAddr().String(), &bound, &forwarded
}

func TestBlindRelayDirectLossRecoveryAndClosedQueues(t *testing.T) {
	lab := newNativeLab(t)
	keys := map[uint32][]byte{}
	for i, p := range lab.peers {
		keys[p.ip] = bytes.Repeat([]byte{byte(i + 1)}, 32)
	}
	server, bound, forwarded := testBlindRelay(t, keys)
	var configs, specs [2]string
	configure := func(direct bool, deadline time.Duration) {
		for i, p := range lab.peers {
			remote := lab.peers[1-i]
			configs[i] = strings.Replace(p.config, lab.relay.endpoint, "e2ee/"+remote.ipText, 1)
			path := "-"
			if direct {
				path = lab.relay.endpoint
			}
			_, after, _ := strings.Cut(p.config, "public_key=")
			pub, _, _ := strings.Cut(after, "\n")
			specs[i] = fmt.Sprintf("%s %x\n%s %s %s", server, keys[p.ip], remote.ipText, path, pub)
			requireOK(t, p.engine.configurePeers(configs[i], remote.ipText, specs[i], deadline))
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
	renew := func(direct bool) {
		configure(direct, time.Duration(lab.elapsed.Load())+testAuthorizationTTL)
	}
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
	select {
	case <-lab.hubTun.written:
		t.Fatal("hub received plaintext during loss or reload")
	case <-time.After(100 * time.Millisecond):
	}
}
