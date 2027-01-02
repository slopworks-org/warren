package main

import (
	"crypto/hmac"
	"encoding/binary"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

type noopBind struct{}

func (noopBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 0, nil }
func (noopBind) Close() error                                    { return nil }
func (noopBind) SetMark(uint32) error                            { return nil }
func (noopBind) Send([][]byte, conn.Endpoint) error              { return nil }
func (noopBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return conn.NewStdNetBind().ParseEndpoint(s)
}
func (noopBind) BatchSize() int { return 1 }

type benchTun struct {
	tokens chan struct{}
	done   chan struct{}
	once   sync.Once
	pkt    [mtu]byte
}

func newBenchTun(localIP, dstIP uint32) *benchTun {
	t := &benchTun{
		tokens: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	t.pkt[0] = 0x45
	binary.BigEndian.PutUint16(t.pkt[2:4], mtu)
	t.pkt[9] = 17
	binary.BigEndian.PutUint32(t.pkt[12:16], localIP)
	binary.BigEndian.PutUint32(t.pkt[16:20], dstIP)
	return t
}

func (t *benchTun) File() *os.File { return nil }
func (t *benchTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.done:
		return 0, net.ErrClosed
	case <-t.tokens:
		sizes[0] = copy(bufs[0][offset:], t.pkt[:])
		return 1, nil
	}
}
func (t *benchTun) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }
func (t *benchTun) MTU() (int, error)                       { return mtu, nil }
func (t *benchTun) Name() (string, error)                   { return "bench0", nil }
func (t *benchTun) Events() <-chan tun.Event                { return nil }
func (t *benchTun) BatchSize() int                          { return 1 }
func (t *benchTun) Close() error {
	t.once.Do(func() { close(t.done) })
	return nil
}

func makeBenchWGPacket() []byte {
	pkt := make([]byte, mtu)
	binary.LittleEndian.PutUint32(pkt[:4], 4)
	for i := 4; i < len(pkt); i++ {
		pkt[i] = byte(i)
	}
	return pkt
}

func makeBenchRelayBind(b *testing.B, key [32]byte, localIP, peerIP uint32) (*relayBind, *meshEndpoint, conn.Endpoint) {
	b.Helper()
	var mu sync.Mutex
	std := conn.NewStdNetBind()
	serverEP, err := std.ParseEndpoint("203.0.113.1:7182")
	if err != nil {
		b.Fatal(err)
	}
	virtEP, err := std.ParseEndpoint("10.0.0.3:1")
	if err != nil {
		b.Fatal(err)
	}
	meshEP := &meshEndpoint{Endpoint: virtEP, ip: peerIP}
	rb := &relayBind{
		Bind:       noopBind{},
		mu:         &mu,
		ip:         localIP,
		elapsed:    func() time.Duration { return time.Second },
		authorized: func(time.Duration) bool { return true },
		server:     serverEP,
		key:        key,
		peers: map[uint32]*transportPeer{
			peerIP: {endpoint: meshEP},
		},
	}
	return rb, meshEP, serverEP
}

func BenchmarkRelaySealAndVerify(b *testing.B) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	const (
		src = uint32(0x0a000002)
		dst = uint32(0x0a000003)
	)
	rb, _, _ := makeBenchRelayBind(b, key, src, dst)
	pkt := makeBenchWGPacket()
	b.ReportAllocs()
	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	for i := range b.N {
		tx := relayFramePool.Get().(*relayTxFrame)
		frame := rb.sealRelayInto(tx.buf[:], false, src, dst, uint64(i+1), pkt)
		ok := hmac.Equal(frame[16:32], rb.relayTag(false, frame))
		tx.bufs[0] = nil
		relayFramePool.Put(tx)
		if !ok {
			b.Fatal("tag mismatch")
		}
	}
}

func BenchmarkRelaySendReceive(b *testing.B) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 7)
	}
	const (
		localIP = uint32(0x0a000002)
		peerIP  = uint32(0x0a000003)
	)
	wgPkt := makeBenchWGPacket()

	b.Run("Send", func(b *testing.B) {
		rb, meshEP, _ := makeBenchRelayBind(b, key, localIP, peerIP)
		bufs := [][]byte{wgPkt}
		b.ReportAllocs()
		b.SetBytes(int64(len(wgPkt)))
		b.ResetTimer()
		for range b.N {
			if err := rb.Send(bufs, meshEP); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Receive", func(b *testing.B) {
		rb, _, serverEP := makeBenchRelayBind(b, key, localIP, peerIP)
		sealed := sealRelay(key[:], true, peerIP, localIP, 1, wgPkt)
		scratch := make([]byte, len(sealed))
		b.ReportAllocs()
		b.SetBytes(int64(len(wgPkt)))
		b.ResetTimer()
		for range b.N {
			rb.window = replayWindow{}
			copy(scratch, sealed)
			n, _ := rb.receive(scratch, serverEP)
			if n != len(wgPkt) {
				b.Fatalf("got n=%d want %d", n, len(wgPkt))
			}
		}
	})
}

func BenchmarkPacketPortDispatch(b *testing.B) {
	const (
		localIP = uint32(0x0a000002)
		dstIP   = uint32(0x0a000003)
	)

	b.Run("EngineDispatch", func(b *testing.B) {
		fakeTun := newBenchTun(localIP, dstIP)
		e := &engine{
			local:       localIP,
			control:     testControlIP,
			controlPort: 7180,
			elapsed:     func() time.Duration { return time.Second },
			forwarding:  true,
			lease:       10 * time.Minute,
			pinned:      map[uint32]bool{dstIP: true},
			peers:       map[uint32]*lanPeer{dstIP: {}},
			wake:        make(chan struct{}, 1),
			shutdown:    make(chan struct{}),
		}
		e.dns = &dnsResolver{engine: e}
		e.hubPort = newPortWriter(e.writeTun)
		e.lanPort = newPortWriter(e.writeTun)
		e.hubPort.fromPeer, e.hubPort.toPeer = e.receiveHub, e.transmitHub
		e.lanPort.fromPeer, e.lanPort.toPeer = e.receiveLAN, e.transmitLAN
		e.lanPort.toPeerPacket = e.transmitLANPacket
		slot := &tunSlot{dev: fakeTun}
		e.activeTun.Store(slot)
		e.work.Add(1)
		go e.dispatch(slot)
		defer func() {
			close(e.shutdown)
			_ = fakeTun.Close()
			e.work.Wait()
			_ = e.lanPort.Close()
			_ = e.hubPort.Close()
		}()

		outBufs := [][]byte{make([]byte, mtu+64)}
		outSizes := []int{0}
		b.ReportAllocs()
		b.SetBytes(mtu)
		b.ResetTimer()
		for range b.N {
			fakeTun.tokens <- struct{}{}
			n, err := e.lanPort.Read(outBufs, outSizes, 16)
			if err != nil || n != 1 || outSizes[0] != mtu {
				b.Fatalf("Read=(%d, %d, %v)", n, outSizes[0], err)
			}
		}
	})

	b.Run("PortRoundTrip", func(b *testing.B) {
		port := newPortWriter(func([][]byte, int) (int, error) { return 1, nil })
		defer port.Close()
		raw := make([]byte, mtu)
		raw[0] = 0x45
		binary.BigEndian.PutUint16(raw[2:4], mtu)
		outBufs := [][]byte{make([]byte, mtu+64)}
		outSizes := []int{0}
		b.ReportAllocs()
		b.SetBytes(mtu)
		b.ResetTimer()
		for range b.N {
			port.enqueueCopy(raw)
			n, err := port.Read(outBufs, outSizes, 16)
			if err != nil || n != 1 || outSizes[0] != mtu {
				b.Fatalf("Read=(%d, %d, %v)", n, outSizes[0], err)
			}
		}
	})
}
