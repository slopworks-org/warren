package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

func TestPacketPortPoolLifecycle(t *testing.T) {
	t.Run("NonPooledEnqueueNeverEntersPool", func(t *testing.T) {
		port := newPortWriter(func([][]byte, int) (int, error) { return 1, nil })
		defer port.Close()
		var gotBuf *[packetBufSize]byte
		port.toPeerPacket = func(qp queuedPacket) txVerdict {
			gotBuf = qp.buf
			return txSend
		}
		raw := []byte("non-pooled-payload")
		port.enqueue(raw)
		bufs, sizes := [][]byte{make([]byte, mtu)}, []int{0}
		n, err := port.Read(bufs, sizes, 0)
		requireOK(t, err)
		if n != 1 || gotBuf != nil || !bytes.Equal(bufs[0][:sizes[0]], raw) {
			t.Fatalf("unexpected non-pooled read: n=%d buf=%p data=%q", n, gotBuf, bufs[0][:sizes[0]])
		}
	})

	t.Run("OversizedEnqueueCopyFallsBack", func(t *testing.T) {
		port := newPortWriter(func([][]byte, int) (int, error) { return 1, nil })
		defer port.Close()
		big := make([]byte, packetBufSize+17)
		for i := range big {
			big[i] = byte(i)
		}
		port.enqueueCopy(big)
		qp := <-port.incoming
		if qp.buf != nil || !bytes.Equal(qp.data, big) {
			t.Fatalf("oversized enqueueCopy buf=%p len=%d want nil/%d", qp.buf, len(qp.data), len(big))
		}
	})

	t.Run("DropAndCloseDrainReleaseBuffers", func(t *testing.T) {
		var drops atomic.Int64
		port := newPortWriter(func([][]byte, int) (int, error) { return 1, nil })
		port.onDrop = func() { drops.Add(1) }

		raw := make([]byte, mtu)
		raw[0] = 0x45
		for range cap(port.incoming) {
			port.enqueueCopy(raw)
		}
		if len(port.incoming) != cap(port.incoming) {
			t.Fatalf("expected full queue, got %d", len(port.incoming))
		}

		// Queue-full drop must invoke onDrop and release the borrowed buffer.
		port.enqueueCopy(raw)
		if drops.Load() != 1 {
			t.Fatalf("expected 1 drop, got %d", drops.Load())
		}

		// Drain half directly, half through Close().
		for i := range cap(port.incoming) / 2 {
			qp := <-port.incoming
			if qp.buf == nil {
				t.Fatalf("expected pooled buffer at %d", i)
			}
			releasePacketBuf(qp.buf)
		}
		_ = port.Close()
		if len(port.incoming) != 0 {
			t.Fatalf("expected empty queue after Close(), got %d", len(port.incoming))
		}

		// enqueueCopy after Close() must neither enqueue nor count as a drop.
		port.enqueueCopy(raw)
		if len(port.incoming) != 0 || drops.Load() != 1 {
			t.Fatalf("post-close enqueueCopy len=%d drops=%d", len(port.incoming), drops.Load())
		}
	})

	t.Run("ToPeerAndTxDropReleaseBuffers", func(t *testing.T) {
		port := newPortWriter(func([][]byte, int) (int, error) { return 1, nil })
		defer port.Close()

		raw := make([]byte, 64)
		raw[0] = 1
		keep := make([]byte, 64)
		keep[0] = 2

		port.toPeer = func(data []byte) bool { return data[0] == 2 }
		port.enqueueCopy(raw)
		port.enqueueCopy(keep)
		bufs, sizes := [][]byte{make([]byte, mtu)}, []int{0}
		n, err := port.Read(bufs, sizes, 0)
		requireOK(t, err)
		if n != 1 || bufs[0][0] != 2 {
			t.Fatalf("toPeer drop failed: n=%d first=%d", n, bufs[0][0])
		}

		port.toPeer = nil
		var seenBuf *[packetBufSize]byte
		port.toPeerPacket = func(qp queuedPacket) txVerdict {
			seenBuf = qp.buf
			if qp.data[0] == 1 {
				return txDrop
			}
			return txSend
		}
		port.enqueueCopy(raw)
		port.enqueueCopy(keep)
		n, err = port.Read(bufs, sizes, 0)
		requireOK(t, err)
		if n != 1 || bufs[0][0] != 2 || seenBuf == nil {
			t.Fatalf("txDrop failed: n=%d first=%d buf=%p", n, bufs[0][0], seenBuf)
		}
	})
}

func TestTransmitLANPacketOwnershipTransfer(t *testing.T) {
	newTestEngine := func() (*engine, *atomic.Int64) {
		var elapsed atomic.Int64
		elapsed.Store(int64(time.Second))
		e := &engine{
			local:       testClientIP,
			control:     testControlIP,
			controlPort: 7180,
			elapsed:     func() time.Duration { return time.Duration(elapsed.Load()) },
			forwarding:  true,
			lease:       10 * time.Minute,
			peers:       map[uint32]*lanPeer{testGW1IP: {}},
			pinned:      make(map[uint32]bool),
			wake:        make(chan struct{}, 1),
			shutdown:    make(chan struct{}),
		}
		e.hubPort = newPortWriter(func([][]byte, int) (int, error) { return 1, nil })
		e.lanPort = newPortWriter(func([][]byte, int) (int, error) { return 1, nil })
		e.lanPort.toPeer = e.transmitLAN
		e.lanPort.toPeerPacket = e.transmitLANPacket
		return e, &elapsed
	}

	t.Run("RequeuedTransfersExactPooledBuffer", func(t *testing.T) {
		e, _ := newTestEngine()
		defer func() {
			_ = e.lanPort.Close()
			_ = e.hubPort.Close()
		}()

		raw := ipPacket(testClientIP, testGW1IP, 42)
		pooled := borrowPacketBuf()
		n := copy(pooled[:], raw)
		e.lanPort.enqueuePacket(queuedPacket{data: pooled[:n], buf: pooled})
		e.lanPort.enqueue(probePacket(testClientIP, testGW1IP, 1, make([]byte, 16)))

		bufs, sizes := [][]byte{make([]byte, mtu)}, []int{0}
		readN, err := e.lanPort.Read(bufs, sizes, 0)
		requireOK(t, err)
		if readN != 1 || sizes[0] != probeSize {
			t.Fatalf("expected trailing probe, got n=%d size=%d", readN, sizes[0])
		}

		hubQP := <-e.hubPort.incoming
		if hubQP.buf != pooled {
			t.Fatalf("expected ownership transfer of buffer %p, got %p", pooled, hubQP.buf)
		}
		if !bytes.Equal(hubQP.data, raw) {
			t.Fatalf("requeued payload corrupted")
		}
		releasePacketBuf(hubQP.buf)
	})

	t.Run("LegacyToPeerClonesOnFallback", func(t *testing.T) {
		e, _ := newTestEngine()
		defer func() {
			_ = e.lanPort.Close()
			_ = e.hubPort.Close()
		}()
		e.lanPort.toPeerPacket = nil

		raw := ipPacket(testClientIP, testGW1IP, 77)
		pooled := borrowPacketBuf()
		n := copy(pooled[:], raw)
		e.lanPort.enqueuePacket(queuedPacket{data: pooled[:n], buf: pooled})
		e.lanPort.enqueue(probePacket(testClientIP, testGW1IP, 1, make([]byte, 16)))

		bufs, sizes := [][]byte{make([]byte, mtu)}, []int{0}
		readN, err := e.lanPort.Read(bufs, sizes, 0)
		requireOK(t, err)
		if readN != 1 || sizes[0] != probeSize {
			t.Fatalf("expected trailing probe, got n=%d size=%d", readN, sizes[0])
		}

		hubQP := <-e.hubPort.incoming
		if hubQP.buf == pooled {
			t.Fatalf("legacy toPeer fallback must clone instead of aliasing %p", pooled)
		}
		if !bytes.Equal(hubQP.data, raw) {
			t.Fatalf("cloned fallback payload corrupted")
		}
		releasePacketBuf(hubQP.buf)
	})

	t.Run("ConcurrentFallbackRaceFree", func(t *testing.T) {
		e, elapsed := newTestEngine()
		done := make(chan struct{})
		var wg sync.WaitGroup

		readLoop := func(port *packetPort) {
			defer wg.Done()
			bufs, sizes := [][]byte{make([]byte, mtu+64)}, []int{0}
			for {
				_, err := port.Read(bufs, sizes, 16)
				if err != nil {
					return
				}
			}
		}
		wg.Add(2)
		go readLoop(e.lanPort)
		go readLoop(e.hubPort)

		for range 3 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				raw := ipPacket(testClientIP, testGW1IP, 99)
				for i := range 2000 {
					select {
					case <-done:
						return
					default:
					}
					raw[20] = byte(i)
					e.lanPort.enqueueCopy(raw)
				}
			}()
		}

		// Flip proof expiry and forwarding concurrently with reads/writes.
		for i := range 200 {
			e.mu.Lock()
			if i%2 == 0 {
				e.peers[testGW1IP].probe.provedUntil = time.Duration(elapsed.Load()) + time.Minute
			} else {
				e.peers[testGW1IP].probe.provedUntil = 0
			}
			e.forwarding = i%5 != 0
			e.mu.Unlock()
			time.Sleep(10 * time.Microsecond)
		}

		close(done)
		_ = e.lanPort.Close()
		_ = e.hubPort.Close()
		wg.Wait()
	})
}

func TestRelayBindKeyRotationAndConcurrency(t *testing.T) {
	var mu sync.Mutex
	var elapsed atomic.Int64
	elapsed.Store(int64(time.Second))
	capBind := &capturingBind{Bind: conn.NewStdNetBind()}
	rb := &relayBind{
		Bind:       capBind,
		mu:         &mu,
		ip:         testClientIP,
		elapsed:    func() time.Duration { return time.Duration(elapsed.Load()) },
		authorized: func(time.Duration) bool { return true },
	}

	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	for i := range 32 {
		key1[i] = byte(i + 1)
		key2[i] = byte(0xa0 + i)
	}
	clientPriv, _ := keys(t)
	_, gw1Pub := keys(t)
	uapiCfg := "private_key=" + clientPriv + "\n"
	specFor := func(k []byte) string {
		return "203.0.113.1:7182 " + hex.EncodeToString(k) + "\n10.77.0.3 - " + gw1Pub + "\n"
	}

	mu.Lock()
	_, err := rb.configure(specFor(key1), uapiCfg)
	mu.Unlock()
	requireOK(t, err)

	wgPkt := makeBenchWGPacket()
	meshEP := rb.peers[testGW1IP].endpoint
	serverEP := rb.server

	requireOK(t, rb.Send([][]byte{wgPkt}, meshEP))
	sent := capBind.drain()
	if len(sent) != 1 {
		t.Fatalf("expected 1 frame after key1 configure, got %d", len(sent))
	}
	if !hmac.Equal(sent[0].pkt[16:32], relayTag(key1, false, sent[0].pkt)) {
		t.Fatal("key1 frame tag mismatch")
	}
	if hmac.Equal(sent[0].pkt[16:32], relayTag(key2, false, sent[0].pkt)) {
		t.Fatal("key1 frame unexpectedly matched key2")
	}

	// Rotate to key2 and verify cached HMAC refreshes immediately.
	mu.Lock()
	_, err = rb.configure(specFor(key2), uapiCfg)
	mu.Unlock()
	requireOK(t, err)

	requireOK(t, rb.Send([][]byte{wgPkt}, meshEP))
	sent = capBind.drain()
	if len(sent) != 1 {
		t.Fatalf("expected 1 frame after key2 rotation, got %d", len(sent))
	}
	if !hmac.Equal(sent[0].pkt[16:32], relayTag(key2, false, sent[0].pkt)) {
		t.Fatal("key2 frame tag mismatch")
	}
	if hmac.Equal(sent[0].pkt[16:32], relayTag(key1, false, sent[0].pkt)) {
		t.Fatal("key2 frame unexpectedly matched stale key1")
	}

	oldFrame := sealRelay(key1, true, testGW1IP, testClientIP, 1, wgPkt)
	if n, _ := rb.receive(oldFrame, serverEP); n != 0 {
		t.Fatalf("expected stale key1 downstream frame rejected, got n=%d", n)
	}
	newFrame := sealRelay(key2, true, testGW1IP, testClientIP, 1, wgPkt)
	if n, _ := rb.receive(newFrame, serverEP); n != len(wgPkt) {
		t.Fatalf("expected key2 downstream frame accepted, got n=%d want %d", n, len(wgPkt))
	}

	// Clearing relay config resets cached MAC state.
	mu.Lock()
	_, err = rb.configure("", uapiCfg)
	mu.Unlock()
	requireOK(t, err)
	if rb.relayMAC != nil || rb.relayMACReady || rb.serverAP.IsValid() {
		t.Fatalf("expected cleared MAC/serverAP state after empty configure")
	}

	// Concurrent Send/receive/configure stress under -race.
	rb.Bind = noopBind{}
	mu.Lock()
	_, err = rb.configure(specFor(key1), uapiCfg)
	mu.Unlock()
	requireOK(t, err)

	meshEP = rb.peers[testGW1IP].endpoint
	serverEP = rb.server
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = rb.Send([][]byte{wgPkt}, meshEP)
			}
		}
	}()
	go func() {
		defer wg.Done()
		sealed1 := sealRelay(key1, true, testGW1IP, testClientIP, 1, wgPkt)
		sealed2 := sealRelay(key2, true, testGW1IP, testClientIP, 1, wgPkt)
		scratch := make([]byte, len(sealed1))
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				if i%2 == 0 {
					copy(scratch, sealed1)
				} else {
					copy(scratch, sealed2)
				}
				_, _ = rb.receive(scratch, serverEP)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 200 {
			k := key1
			if i%2 == 1 {
				k = key2
			}
			mu.Lock()
			_, err := rb.configure(specFor(k), uapiCfg)
			mu.Unlock()
			if err != nil {
				t.Errorf("concurrent configure failed: %v", err)
				return
			}
		}
		close(stop)
	}()
	wg.Wait()
}

func TestRelayBindAddrPortCanonicalizesMappedIPv6(t *testing.T) {
	var mu sync.Mutex
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	clientPriv, _ := keys(t)
	_, gw1Pub := keys(t)
	serverMapped := &conn.StdNetEndpoint{AddrPort: netip.MustParseAddrPort("[::ffff:203.0.113.1]:7182")}
	rb := &relayBind{
		Bind:       noopBind{},
		mu:         &mu,
		ip:         testClientIP,
		elapsed:    func() time.Duration { return time.Second },
		authorized: func(time.Duration) bool { return true },
	}
	uapiCfg := "private_key=" + clientPriv + "\n"
	spec := "203.0.113.1:7182 " + hex.EncodeToString(key) + "\n10.77.0.3 - " + gw1Pub + "\n"
	mu.Lock()
	_, err := rb.configure(spec, uapiCfg)
	mu.Unlock()
	requireOK(t, err)

	wgPkt := makeBenchWGPacket()
	frame := sealRelay(key, true, testGW1IP, testClientIP, 1, wgPkt)
	n, ep := rb.receive(frame, serverMapped)
	if n != len(wgPkt) || ep == nil {
		t.Fatalf("mapped IPv6 server endpoint rejected: n=%d ep=%v", n, ep)
	}
	if ap, ok := endpointAddrPort(serverMapped); !ok || ap.String() != "203.0.113.1:7182" {
		t.Fatalf("unexpected canonical AddrPort: (%v, %v)", ap, ok)
	}
}

type invalidEndpoint struct{ raw string }

func (e invalidEndpoint) ClearSrc()           {}
func (e invalidEndpoint) SrcToString() string { return "" }
func (e invalidEndpoint) DstToString() string { return e.raw }
func (e invalidEndpoint) DstToBytes() []byte  { return []byte(e.raw) }
func (e invalidEndpoint) DstIP() netip.Addr   { return netip.Addr{} }
func (e invalidEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func TestEndpointAddrPortRejectsInvalidAndTypedNilEndpoints(t *testing.T) {
	var typedNil *conn.StdNetEndpoint
	zeroEP := &conn.StdNetEndpoint{}
	badEP := invalidEndpoint{raw: "not-an-addr-port"}

	cases := []struct {
		name string
		ep   conn.Endpoint
		key  string
	}{
		{"nil", nil, ""},
		{"typedNilStdNet", typedNil, ""},
		{"zeroStdNet", zeroEP, "invalid AddrPort"},
		{"unparseableCustom", badEP, "not-an-addr-port"},
	}

	var mu sync.Mutex
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 5)
	}
	clientPriv, _ := keys(t)
	_, gw1Pub := keys(t)
	capBind := &capturingBind{Bind: conn.NewStdNetBind()}
	rb := &relayBind{
		Bind:       capBind,
		mu:         &mu,
		ip:         testClientIP,
		elapsed:    func() time.Duration { return time.Second },
		authorized: func(time.Duration) bool { return true },
	}
	uapiCfg := "private_key=" + clientPriv + "\n"
	spec := "203.0.113.1:7182 " + hex.EncodeToString(key) + "\n10.77.0.3 - " + gw1Pub + "\n"
	mu.Lock()
	_, err := rb.configure(spec, uapiCfg)
	mu.Unlock()
	requireOK(t, err)

	// Poison zero key in legacy/direct maps to prove invalid endpoints never match.
	rb.legacy[netip.AddrPort{}] = true
	rb.direct[netip.AddrPort{}] = rb.peers[testGW1IP]
	rb.serverAP = netip.AddrPort{}
	rb.peers[testGW1IP].configuredAP = netip.AddrPort{}
	rb.peers[testGW1IP].roamedAP = netip.AddrPort{}
	rb.peers[testGW1IP].candidates = []candidateEntry{{ep: badEP, ap: netip.AddrPort{}, seen: time.Second}}

	wgPkt := makeBenchWGPacket()
	sealedFrame := sealRelay(key, true, testGW1IP, testClientIP, 1, wgPkt)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if ap, ok := endpointAddrPort(tc.ep); ok || ap.IsValid() {
				t.Fatalf("endpointAddrPort(%s) = (%v, %v), want invalid/false", tc.name, ap, ok)
			}
			if got := endpointKey(tc.ep); got != tc.key {
				t.Fatalf("endpointKey(%s) = %q, want %q", tc.name, got, tc.key)
			}
			if n, ep := rb.receive(append([]byte(nil), sealedFrame...), tc.ep); n != 0 || ep != nil {
				t.Fatalf("receive(%s) matched: n=%d ep=%v", tc.name, n, ep)
			}
			if n, ep := rb.receive(append([]byte(nil), wgPkt...), tc.ep); n != 0 || ep != nil {
				t.Fatalf("receive direct wg(%s) matched: n=%d ep=%v", tc.name, n, ep)
			}
			if err := rb.Send([][]byte{wgPkt}, tc.ep); err != nil {
				t.Fatalf("Send(%s) returned err: %v", tc.name, err)
			}
			if got := capBind.drain(); len(got) != 0 {
				t.Fatalf("Send(%s) unexpectedly matched legacy and transmitted %d packets", tc.name, len(got))
			}
		})
	}
}
