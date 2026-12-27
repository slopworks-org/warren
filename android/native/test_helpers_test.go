package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	testAuthorizationTTL = 12 * time.Second
	testClientIP         = 0x0a4d0002 // 10.77.0.2
	testControlIP        = 0x0a4d0001 // 10.77.0.1
	testGW1IP            = 0x0a4d0003 // 10.77.0.3
	testGW2IP            = 0x0a4d0004 // 10.77.0.4
)

type memoryTun struct {
	read, written chan []byte
	done          chan struct{}
}

func memoryBuf(n int) *memoryTun {
	return &memoryTun{make(chan []byte, n), make(chan []byte, n), make(chan struct{})}
}

func memory() *memoryTun { return memoryBuf(8) }

func (*memoryTun) File() *os.File           { return nil }
func (*memoryTun) MTU() (int, error)        { return mtu, nil }
func (*memoryTun) Name() (string, error)    { return "test", nil }
func (*memoryTun) BatchSize() int           { return 1 }
func (*memoryTun) Events() <-chan tun.Event { return nil }
func (m *memoryTun) Close() error           { close(m.done); return nil }

func (m *memoryTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case packet := <-m.read:
		sizes[0] = copy(bufs[0][offset:], packet)
		return 1, nil
	case <-m.done:
		return 0, net.ErrClosed
	}
}

func (m *memoryTun) Write(bufs [][]byte, offset int) (int, error) {
	for i, buf := range bufs {
		select {
		case m.written <- append([]byte(nil), buf[offset:]...):
		case <-m.done:
			return i, net.ErrClosed
		}
	}
	return len(bufs), nil
}

func keys(t *testing.T) (secret, public string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	requireOK(t, err)
	return fmt.Sprintf("%x", k.Bytes()), fmt.Sprintf("%x", k.PublicKey().Bytes())
}

func listen(t *testing.T, dev *device.Device) string {
	t.Helper()
	conf, err := dev.IpcGet()
	requireOK(t, err)
	for line := range strings.SplitSeq(conf, "\n") {
		if port, ok := strings.CutPrefix(line, "listen_port="); ok && port != "0" {
			return "127.0.0.1:" + port
		}
	}
	t.Fatal("missing listen port")
	return ""
}

func uapi(secret, public, endpoint, address string) string {
	return fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=%s\nallowed_ip=%s\n",
		secret, public, endpoint, address)
}

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func ipPacket(src, dst uint32, marker byte) []byte {
	p := make([]byte, 21)
	p[0], p[3], p[8], p[9] = 0x45, 21, 64, 253
	binary.BigEndian.PutUint32(p[12:], src)
	binary.BigEndian.PutUint32(p[16:], dst)
	p[20] = marker
	return p
}

func expectPacket(t *testing.T, input <-chan []byte, marker byte) {
	t.Helper()
	select {
	case packet := <-input:
		if len(packet) != 21 || packet[20] != marker {
			t.Fatal("received the wrong packet")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("packet never reached its destination")
	}
}

func expectNoPacket(t *testing.T, ch <-chan []byte, wait time.Duration, msg string) {
	t.Helper()
	select {
	case <-ch:
		t.Fatal(msg)
	case <-time.After(wait):
	}
}

func await(t *testing.T, max time.Duration, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(max)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatal("path did not change before deadline")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func newTestHub(t *testing.T) (*memoryTun, *packetPort, *device.Device, string, string) {
	t.Helper()
	hubTun := memory()
	hubPort := newPort(hubTun)
	hubPort.fromPeer = func([]byte) bool { return true }
	hub := device.NewDevice(hubPort, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(hub.Close)
	requireOK(t, hub.Up())
	sec, pub := keys(t)
	return hubTun, hubPort, hub, sec, pub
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
		addresses, pending, sequence := make(map[uint32]netip.AddrPort), make(map[uint32]netip.AddrPort), make(map[uint32]uint64)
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
			src, dst, seq := binary.BigEndian.Uint32(frame), binary.BigEndian.Uint32(frame[4:]), binary.BigEndian.Uint64(frame[8:])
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

type twoGatewayLab struct {
	elapsed          atomic.Int64
	hubTun           *memoryTun
	hubPort          *packetPort
	clientTun        *memoryTun
	client           *engine
	clientSecret     string
	gw1Tun, gw2Tun   *memoryTun
	gw1Pub, gw2Pub   string
	gw1Bind, gw2Bind *relayBind
	clientSpec       string
	bound            *atomic.Uint64
}

func (l *twoGatewayLab) now() time.Duration { return time.Duration(l.elapsed.Load()) }

func (l *twoGatewayLab) clientUAPI(gw1Subnets, gw2Subnets []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=e2ee/10.77.0.3\nallowed_ip=10.77.0.3/32\n", l.clientSecret, l.gw1Pub)
	for _, s := range gw1Subnets {
		fmt.Fprintf(&b, "allowed_ip=%s\n", s)
	}
	fmt.Fprintf(&b, "public_key=%s\nendpoint=e2ee/10.77.0.4\nallowed_ip=10.77.0.4/32\n", l.gw2Pub)
	for _, s := range gw2Subnets {
		fmt.Fprintf(&b, "allowed_ip=%s\n", s)
	}
	return b.String()
}

func (l *twoGatewayLab) registerAll(t *testing.T) {
	t.Helper()
	await(t, 5*time.Second, func() bool {
		l.client.sendProbes()
		for _, rb := range []*relayBind{l.gw1Bind, l.gw2Bind} {
			rb.mu.Lock()
			rb.tick(l.now())
			rb.mu.Unlock()
		}
		return l.bound.Load() == 3
	})
}

func newTwoGatewayLab(t *testing.T, bufSize int) *twoGatewayLab {
	t.Helper()
	l := &twoGatewayLab{}
	l.elapsed.Store(int64(time.Second))
	var hub *device.Device
	var hubSecret, hubPublic string
	l.hubTun, l.hubPort, hub, hubSecret, hubPublic = newTestHub(t)

	l.clientTun = memoryBuf(bufSize)
	var err error
	l.client, err = newEngine(l.clientTun, testClientIP, testControlIP, 7180, l.now)
	requireOK(t, err)
	l.client.setForwarding(true)
	t.Cleanup(l.client.close)

	var clientPublic string
	l.clientSecret, clientPublic = keys(t)
	requireOK(t, l.client.hub.IpcSet(uapi(l.clientSecret, hubPublic, listen(t, hub), "10.77.0.0/16")))
	requireOK(t, hub.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=10.77.0.2/32\n",
		hubSecret, clientPublic, listen(t, l.client.hub))))

	gw1Secret, gw1Public := keys(t)
	gw2Secret, gw2Public := keys(t)
	l.gw1Pub, l.gw2Pub = gw1Public, gw2Public
	relayKeys := map[uint32][]byte{
		testClientIP: bytes.Repeat([]byte{11}, 32),
		testGW1IP:    bytes.Repeat([]byte{22}, 32),
		testGW2IP:    bytes.Repeat([]byte{33}, 32),
	}
	relayAddr, bound, _ := testBlindRelay(t, relayKeys)
	l.bound = bound

	makeGateway := func(gwIP uint32, gwSecret string) (*memoryTun, *relayBind) {
		gtun := memoryBuf(bufSize)
		dummy := engine{forwarding: true, lease: time.Hour, elapsed: l.now}
		rb := &relayBind{Bind: conn.NewStdNetBind(), mu: &dummy.mu, ip: gwIP, elapsed: l.now, authorized: dummy.authorized}
		dev := device.NewDevice(gtun, rb, device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)
		requireOK(t, dev.Up())
		gwUAPI := uapi(gwSecret, clientPublic, "e2ee/10.77.0.2", "10.77.0.2/32")
		_, err := rb.configure(fmt.Sprintf("%s %x\n10.77.0.2 - %s", relayAddr, relayKeys[gwIP], clientPublic), gwUAPI)
		requireOK(t, err)
		requireOK(t, dev.IpcSet(gwUAPI))
		return gtun, rb
	}
	l.gw1Tun, l.gw1Bind = makeGateway(testGW1IP, gw1Secret)
	l.gw2Tun, l.gw2Bind = makeGateway(testGW2IP, gw2Secret)
	l.clientSpec = fmt.Sprintf("%s %x\n10.77.0.3 - %s\n10.77.0.4 - %s", relayAddr, relayKeys[testClientIP], gw1Public, gw2Public)
	return l
}
