package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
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

type memoryTun struct {
	read, written chan []byte
	done          chan struct{}
}

func memory() *memoryTun {
	return &memoryTun{make(chan []byte, 8), make(chan []byte, 8), make(chan struct{})}
}

func (*memoryTun) File() *os.File           { return nil }
func (*memoryTun) MTU() (int, error)        { return mtu, nil }
func (*memoryTun) Name() (string, error)    { return "test", nil }
func (*memoryTun) BatchSize() int           { return 1 }
func (*memoryTun) Events() <-chan tun.Event { return nil }
func (m *memoryTun) Close() error {
	close(m.done)
	return nil
}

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
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", k.Bytes()), fmt.Sprintf("%x", k.PublicKey().Bytes())
}

func listen(t *testing.T, dev *device.Device) string {
	t.Helper()
	conf, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(conf, "\n") {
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
	packet := make([]byte, 21)
	packet[0], packet[3], packet[8], packet[9] = 0x45, 21, 64, 253
	binary.BigEndian.PutUint32(packet[12:], src)
	binary.BigEndian.PutUint32(packet[16:], dst)
	packet[20] = marker
	return packet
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

type lanRelay struct {
	endpoint string
	blocked  atomic.Uint32
	dropped  [2]atomic.Uint64
}

func relayLAN(t *testing.T, a, b string) *lanRelay {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	requireOK(t, err)
	relay := &lanRelay{endpoint: socket.LocalAddr().String()}
	peers := [2]netip.AddrPort{netip.MustParseAddrPort(a), netip.MustParseAddrPort(b)}
	done := make(chan struct{})
	t.Cleanup(func() {
		requireOK(t, socket.Close())
		<-done
	})
	go func() {
		defer close(done)
		var buf [2048]byte
		for {
			n, src, err := socket.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
			for from, peer := range peers {
				if src != peer {
					continue
				}
				if relay.blocked.Load()&(1<<from) != 0 {
					relay.dropped[from].Add(1)
				} else if _, err := socket.WriteToUDPAddrPort(buf[:n], peers[1-from]); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
			}
		}
	}()
	return relay
}

type labPeer struct {
	engine *engine
	tun    *memoryTun
	ip     uint32
	ipText string
	config string
}

type nativeLab struct {
	elapsed   atomic.Int64
	peers     [2]labPeer
	relay     *lanRelay
	hubTun    *memoryTun
	hubPort   *packetPort
	hubSecret string
}

const testAuthorizationTTL = 12 * time.Second

func newNativeLab(t *testing.T) *nativeLab {
	t.Helper()
	lab := &nativeLab{
		peers:  [2]labPeer{{ip: 0x0a4d0002, ipText: "10.77.0.2"}, {ip: 0x0a4d0003, ipText: "10.77.0.3"}},
		hubTun: memory(),
	}
	lab.elapsed.Store(int64(time.Second))
	lab.hubPort = newPort(lab.hubTun)
	lab.hubPort.fromPeer = func([]byte) bool { return true }
	hub := device.NewDevice(lab.hubPort, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(hub.Close)
	requireOK(t, hub.Up())
	hubSecret, hubPublic := keys(t)
	lab.hubSecret = hubSecret
	hubConfig := fmt.Sprintf("private_key=%s\n", hubSecret)
	var secrets, publics [2]string
	for i := range lab.peers {
		p := &lab.peers[i]
		p.tun = memory()
		var err error
		p.engine, err = newEngine(p.tun, p.ip, 0x0a4d0001, 7180, func() time.Duration { return time.Duration(lab.elapsed.Load()) })
		requireOK(t, err)
		p.engine.setForwarding(true)
		t.Cleanup(p.engine.close)
		secrets[i], publics[i] = keys(t)
		requireOK(t, p.engine.hub.IpcSet(uapi(secrets[i], hubPublic, listen(t, hub), "10.77.0.0/16")))
		hubConfig += fmt.Sprintf("public_key=%s\nendpoint=%s\nallowed_ip=%s/32\n", publics[i], listen(t, p.engine.hub), p.ipText)
	}
	requireOK(t, hub.IpcSet(hubConfig))
	lab.relay = relayLAN(t, listen(t, lab.peers[0].engine.lan), listen(t, lab.peers[1].engine.lan))
	for i := range lab.peers {
		remote := lab.peers[1-i]
		lab.peers[i].config = uapi(secrets[i], publics[1-i], lab.relay.endpoint, remote.ipText+"/32") +
			fmt.Sprintf("allowed_ip=fd77:6172:7265:6e00::%x:%x/128\n", remote.ip>>16, remote.ip&0xffff)
	}
	return lab
}

func (lab *nativeLab) renewLAN(t *testing.T) {
	t.Helper()
	deadline := time.Duration(lab.elapsed.Load()) + testAuthorizationTTL
	for i, peer := range lab.peers {
		requireOK(t, peer.engine.configureLAN(peer.config, lab.peers[1-i].ipText, deadline))
	}
}

func (lab *nativeLab) proveLAN(t *testing.T) {
	t.Helper()
	for i := range lab.peers {
		lab.proveFrom(t, i)
	}
}

func (lab *nativeLab) proveFrom(t *testing.T, from int) {
	t.Helper()
	peer, remote := lab.peers[from], lab.peers[1-from]
	proofExpires := time.Duration(lab.elapsed.Load()) + probeTTL
	peer.engine.sendProbes()
	await(t, 10*time.Second, func() bool {
		peer.engine.mu.Lock()
		defer peer.engine.mu.Unlock()
		return peer.engine.peers[remote.ip].probe.provedUntil == proofExpires
	})
}

func (lab *nativeLab) send(t *testing.T, from int, marker byte, toHub bool) {
	t.Helper()
	src, dst := lab.peers[from], lab.peers[1-from]
	src.tun.read <- ipPacket(src.ip, dst.ip, marker)
	written := dst.tun.written
	if toHub {
		written = lab.hubTun.written
	}
	expectPacket(t, written, marker)
}

func (lab *nativeLab) rejectLAN(t *testing.T, to int) {
	t.Helper()
	src, dst := lab.peers[1-to], lab.peers[to]
	_, err := dst.engine.lanPort.Write([][]byte{ipPacket(src.ip, dst.ip, 255)}, 0)
	requireOK(t, err)
	select {
	case <-dst.tun.written:
		t.Fatal("ineligible LAN packet reached the TUN")
	default:
	}
}

func TestEncryptedLANAndHubRemainIndependent(t *testing.T) {
	lab := newNativeLab(t)
	lab.send(t, 0, 1, true)
	lab.send(t, 1, 2, true)

	lab.renewLAN(t)
	lab.proveLAN(t)
	for from, peer := range lab.peers {
		lab.send(t, from, 3, false)
		lab.hubPort.enqueue(ipPacket(lab.peers[1-from].ip, peer.ip, 4))
		expectPacket(t, peer.tun.written, 4)
	}

	// Each orientation keeps a working one-way UDP path but cannot produce
	// a round trip. In both cases control continues to renew the same lease.
	for from, peer := range lab.peers {
		lab.relay.blocked.Store(1 << from)
		dropped := lab.relay.dropped[from].Load()
		peer.engine.sendProbes()
		await(t, 5*time.Second, func() bool { return lab.relay.dropped[from].Load() > dropped })
		lab.send(t, 1-from, 5, false)
		for range 4 {
			lab.elapsed.Add(int64(3 * time.Second))
			lab.renewLAN(t)
		}
		for i, peer := range lab.peers {
			if peer.engine.paths() != "" {
				t.Fatal("one-way LAN remained selected with a renewed control lease")
			}
			lab.send(t, i, 6, true)
		}
		lab.relay.blocked.Store(0)
		lab.proveLAN(t)
		lab.send(t, 0, 7, false)
		lab.send(t, 1, 8, false)
	}
}

func TestEncryptedLANIngressWithStaggeredOutboundProofs(t *testing.T) {
	lab := newNativeLab(t)
	lab.renewLAN(t)
	lab.proveFrom(t, 1)
	lab.elapsed.Add(int64(probeTTL / 2))
	lab.proveFrom(t, 0)
	lab.relay.blocked.Store(1 << 1)
	lab.elapsed.Add(int64(probeTTL / 2))
	a, b := lab.peers[0], lab.peers[1]
	for _, peer := range lab.peers {
		peer.engine.mu.Lock()
		live := peer.engine.authorized(peer.engine.elapsed())
		peer.engine.mu.Unlock()
		if !live {
			t.Fatal("both control leases must be live")
		}
	}
	if a.engine.paths() != b.ipText || b.engine.paths() != "" {
		t.Fatal("expected fresh outbound proof only on A")
	}
	dropped := lab.relay.dropped[1].Load()
	b.engine.sendProbes()
	await(t, 5*time.Second, func() bool { return lab.relay.dropped[1].Load() > dropped })
	lab.send(t, 0, 1, false)
	lab.send(t, 1, 2, true)
	lab.hubPort.enqueue(ipPacket(b.ip, a.ip, 2))
	expectPacket(t, a.tun.written, 2)
	if b.engine.receiveLAN(ipPacket(a.ip+32, b.ip, 3)) || b.engine.receiveLAN(ipPacket(a.ip, b.ip+32, 3)) {
		t.Fatal("LAN accepted an unauthorized source or nonlocal destination")
	}
	requireOK(t, b.engine.configureLAN("replace_peers=true\n", "", 0))
	lab.rejectLAN(t, 1)
}

func TestSuspendExpiresLANAuthorizationAndProof(t *testing.T) {
	lab := newNativeLab(t)
	lab.renewLAN(t)
	lab.proveLAN(t)
	lab.send(t, 0, 1, false)
	lab.send(t, 1, 2, false)

	lab.relay.blocked.Store(3)
	a, b := lab.peers[0], lab.peers[1]
	a.engine.sendProbes()
	a.engine.mu.Lock()
	oldNonce := a.engine.peers[b.ip].probe.nonce
	a.engine.mu.Unlock()
	oldResponse := probePacket(b.ip, a.ip, 2, oldNonce[:])

	// Only the injected elapsed clock advances, as CLOCK_BOOTTIME does
	// while Go's scheduler and monotonic timers are paused in suspend.
	lab.elapsed.Add(int64(testAuthorizationTTL))
	a.engine.receiveLAN(oldResponse)
	lab.rejectLAN(t, 0)
	lab.send(t, 0, 3, true)

	lab.renewLAN(t)
	a.engine.receiveLAN(oldResponse)
	a.engine.receiveLAN(probePacket(b.ip, a.ip, 1, oldNonce[:]))
	lab.send(t, 0, 4, true)

	lab.relay.blocked.Store(0)
	lab.proveLAN(t)
	lab.send(t, 0, 5, false)
	lab.send(t, 1, 6, false)
}

func TestDelayedPollCannotAuthorizeLAN(t *testing.T) {
	for _, name := range []string{"initial", "unchanged"} {
		t.Run(name, func(t *testing.T) {
			lab := newNativeLab(t)
			a, b := lab.peers[0], lab.peers[1]
			if name == "unchanged" {
				lab.renewLAN(t)
				lab.proveLAN(t)
				lab.elapsed.Add(int64(time.Second))
			}
			request := time.Duration(lab.elapsed.Load())
			deadline := request + testAuthorizationTTL
			// The hub responded after a normal five-second poll. Simulate suspend
			// after that observation and resume at the request's exact deadline.
			lab.elapsed.Add(int64(5 * time.Second))
			lab.elapsed.Store(int64(deadline))
			requireOK(t, a.engine.configureLAN(a.config, b.ipText, deadline))
			lab.rejectLAN(t, 0)
			if a.engine.paths() != "" {
				t.Fatal("the delayed reply reauthorized a direct path")
			}
			lab.send(t, 0, 1, true)

			// A timely renewal may authorize ingress, but it must not reuse old
			// outbound proof or extend the lease from the time of installation.
			freshDeadline := time.Duration(lab.elapsed.Load()) + testAuthorizationTTL
			lab.elapsed.Add(int64(5 * time.Second))
			requireOK(t, a.engine.configureLAN(a.config, b.ipText, freshDeadline))
			a.engine.mu.Lock()
			lease := a.engine.lease
			a.engine.mu.Unlock()
			if lease != freshDeadline || !a.engine.receiveLAN(ipPacket(b.ip, a.ip, 2)) {
				t.Fatal("timely reply did not install the request-bounded ingress lease")
			}
			lab.send(t, 0, 3, true)
			requireOK(t, b.engine.configureLAN(b.config, a.ipText, freshDeadline))
			lab.proveFrom(t, 0)
			lab.send(t, 0, 4, false)
			lab.elapsed.Store(int64(freshDeadline))
			lab.rejectLAN(t, 0)
			lab.send(t, 0, 5, true)
		})
	}
}

func TestQueuedLANPacketFallsBackWhenProofExpires(t *testing.T) {
	lab := newNativeLab(t)
	lab.renewLAN(t)
	lab.proveFrom(t, 0)
	a, b := lab.peers[0], lab.peers[1]
	port := newPort(a.tun)
	defer port.Close()
	port.toPeer = a.engine.transmitLAN
	port.enqueue(ipPacket(a.ip, b.ip, 1))
	lab.elapsed.Add(int64(probeTTL))
	// The fresh lease still permits probes while the queued data must go via hub.
	port.enqueue(probePacket(a.ip, b.ip, 1, make([]byte, 16)))
	bufs, sizes := [][]byte{make([]byte, mtu)}, []int{0}
	_, err := port.Read(bufs, sizes, 0)
	requireOK(t, err)
	if sizes[0] != probeSize {
		t.Fatal("queued data reached the LAN WireGuard device with expired proof")
	}
	expectPacket(t, lab.hubTun.written, 1)
}

func TestDeniedForwardingLeavesOnlyHubControlAndDiscardsOldLANLease(t *testing.T) {
	lab := newNativeLab(t)
	lab.renewLAN(t)
	lab.proveFrom(t, 0)
	a, b := lab.peers[0], lab.peers[1]
	control := a.engine.control
	tcp := func(src, dst uint32, sourcePort, destinationPort uint16) []byte {
		packet := append(ipPacket(src, dst, 0)[:20], make([]byte, 20)...)
		packet[3], packet[9], packet[32] = 40, 6, 0x50
		binary.BigEndian.PutUint16(packet[20:], sourcePort)
		binary.BigEndian.PutUint16(packet[22:], destinationPort)
		return packet
	}
	request := tcp(a.ip, control, 40000, a.engine.controlPort)
	reply := tcp(control, a.ip, a.engine.controlPort, 40000)
	data := ipPacket(a.ip, b.ip, 1)

	// Recheck at the device queue when forwarding is withdrawn.
	port := newPort(a.tun)
	defer port.Close()
	port.toPeer = a.engine.transmitHub
	port.enqueue(data)
	a.engine.setForwarding(false)
	port.enqueue(request)
	bufs, sizes := [][]byte{make([]byte, mtu)}, []int{0}
	_, err := port.Read(bufs, sizes, 0)
	requireOK(t, err)
	if sizes[0] != len(request) || !a.engine.receiveHub(reply) {
		t.Fatal("control TCP could not pass the forwarding gate")
	}
	if a.engine.receiveHub(tcp(control, a.ip, 22, 40000)) ||
		a.engine.receiveHub(ipPacket(b.ip, a.ip, 2)) ||
		a.engine.transmitHub(tcp(a.ip, control, 40000, 22)) ||
		a.engine.transmitHub(tcp(a.ip, b.ip, 40000, a.engine.controlPort)) ||
		a.engine.transmitLAN(data) {
		t.Fatal("disabled tunnel accepted non-control traffic")
	}
	request[6] = 0x20 // more fragments
	if a.engine.transmitHub(request) {
		t.Fatal("fragmented packet bypassed the control gate")
	}
	lab.rejectLAN(t, 0)

	a.engine.setForwarding(true)
	lab.rejectLAN(t, 0)
	lab.send(t, 0, 3, true)
}

func TestSubnetRoutesMultiGatewayIsolationAndFailClosed(t *testing.T) {
	var elapsed atomic.Int64
	elapsed.Store(int64(time.Second))
	now := func() time.Duration { return time.Duration(elapsed.Load()) }

	const (
		clientIP   = 0x0a4d0002 // 10.77.0.2
		gw1IP      = 0x0a4d0003 // 10.77.0.3
		gw2IP      = 0x0a4d0004 // 10.77.0.4
		controlIP  = 0x0a4d0001 // 10.77.0.1
		hubPeerIP  = 0x0a4d0063 // 10.77.0.99
		gw1HostIP  = 0xc0a80a32 // 192.168.10.50 (in 192.168.10.0/24)
		gw2NetHost = 0xac140509 // 172.20.5.9    (in 172.20.0.0/16)
		gw2Host32  = 0xc0a81405 // 192.168.20.5  (192.168.20.5/32)
	)

	// Hub device so we can verify non-subnet traffic routes to hub and subnet traffic never leaks.
	hubTun := memory()
	hubPort := newPort(hubTun)
	hubPort.fromPeer = func([]byte) bool { return true }
	hub := device.NewDevice(hubPort, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(hub.Close)
	requireOK(t, hub.Up())
	hubSecret, hubPublic := keys(t)

	// Client engine under test.
	clientTun := memory()
	client, err := newEngine(clientTun, clientIP, controlIP, 7180, now)
	requireOK(t, err)
	client.setForwarding(true)
	t.Cleanup(client.close)

	clientSecret, clientPublic := keys(t)
	requireOK(t, client.hub.IpcSet(uapi(clientSecret, hubPublic, listen(t, hub), "10.77.0.0/16")))
	requireOK(t, hub.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=10.77.0.2/32\n",
		hubSecret, clientPublic, listen(t, client.hub))))

	// Two gateway engines sharing the same blind relay.
	gw1Secret, gw1Public := keys(t)
	gw2Secret, gw2Public := keys(t)
	relayKeys := map[uint32][]byte{
		clientIP: make([]byte, 32),
		gw1IP:    make([]byte, 32),
		gw2IP:    make([]byte, 32),
	}
	for i := range 32 {
		relayKeys[clientIP][i] = 1
		relayKeys[gw1IP][i] = 2
		relayKeys[gw2IP][i] = 3
	}
	relayAddr, bound, _ := testBlindRelay(t, relayKeys)

	makeGateway := func(gwIP uint32, gwSecret string) (*memoryTun, *device.Device, *relayBind) {
		gtun := memory()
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
		return gtun, dev, rb
	}

	gw1Tun, _, gw1Bind := makeGateway(gw1IP, gw1Secret)
	gw2Tun, _, gw2Bind := makeGateway(gw2IP, gw2Secret)

	clientUAPI := func(includeGW1Subnet bool) string {
		var b strings.Builder
		fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\n", clientSecret)
		fmt.Fprintf(&b, "public_key=%s\nendpoint=e2ee/10.77.0.3\nallowed_ip=10.77.0.3/32\n", gw1Public)
		if includeGW1Subnet {
			b.WriteString("allowed_ip=192.168.10.0/24\n")
		}
		fmt.Fprintf(&b, "public_key=%s\nendpoint=e2ee/10.77.0.4\nallowed_ip=10.77.0.4/32\nallowed_ip=172.20.0.0/16\nallowed_ip=192.168.20.5/32\n",
			gw2Public)
		return b.String()
	}
	clientSpec := fmt.Sprintf("%s %x\n10.77.0.3 - %s\n10.77.0.4 - %s", relayAddr, relayKeys[clientIP], gw1Public, gw2Public)

	deadline := now() + testAuthorizationTTL
	requireOK(t, client.configurePeers(clientUAPI(true), "10.77.0.3\n10.77.0.4", clientSpec, deadline))

	// Register all three peers on the blind relay.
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

	// Outbound to GW1 subnet reaches GW1.
	clientTun.read <- ipPacket(clientIP, gw1HostIP, 11)
	expectPacket(t, gw1Tun.written, 11)

	// Outbound to GW2 /16 and /32 subnets reaches GW2.
	clientTun.read <- ipPacket(clientIP, gw2NetHost, 12)
	expectPacket(t, gw2Tun.written, 12)
	clientTun.read <- ipPacket(clientIP, gw2Host32, 13)
	expectPacket(t, gw2Tun.written, 13)

	// Return packets from external hosts behind both gateways reach client TUN.
	gw1Tun.read <- ipPacket(gw1HostIP, clientIP, 21)
	expectPacket(t, clientTun.written, 21)
	gw2Tun.read <- ipPacket(gw2NetHost, clientIP, 22)
	expectPacket(t, clientTun.written, 22)
	gw2Tun.read <- ipPacket(gw2Host32, clientIP, 23)
	expectPacket(t, clientTun.written, 23)

	// Unpinned overlay IP still goes through hub.
	clientTun.read <- ipPacket(clientIP, hubPeerIP, 30)
	expectPacket(t, hubTun.written, 30)

	// Anti-spoofing / hub isolation: hub cannot inject packets from pinned subnets
	// and client cannot transmit pinned subnet traffic over hub.
	if client.receiveHub(ipPacket(gw1HostIP, clientIP, 40)) ||
		client.receiveHub(ipPacket(gw2NetHost, clientIP, 41)) ||
		client.receiveHub(ipPacket(gw2Host32, clientIP, 42)) {
		t.Fatal("hub was allowed to spoof a source IP in a pinned subnet")
	}
	if client.transmitHub(ipPacket(clientIP, gw1HostIP, 43)) ||
		client.transmitHub(ipPacket(clientIP, gw2NetHost, 44)) ||
		client.transmitHub(ipPacket(clientIP, gw2Host32, 45)) {
		t.Fatal("pinned subnet traffic was allowed onto the hub path")
	}
	hubPort.enqueue(ipPacket(gw1HostIP, clientIP, 46))
	select {
	case <-clientTun.written:
		t.Fatal("spoofed subnet packet from hub reached client TUN")
	case <-time.After(100 * time.Millisecond):
	}

	// Lease expiry fails closed: neither LAN nor hub may carry pinned subnet traffic.
	elapsed.Store(int64(deadline))
	if client.transmitLAN(ipPacket(clientIP, gw1HostIP, 50)) ||
		client.receiveLAN(ipPacket(gw1HostIP, clientIP, 51)) ||
		client.transmitHub(ipPacket(clientIP, gw1HostIP, 52)) ||
		client.receiveHub(ipPacket(gw1HostIP, clientIP, 53)) {
		t.Fatal("expired lease allowed pinned subnet traffic")
	}
	clientTun.read <- ipPacket(clientIP, gw1HostIP, 54)
	select {
	case <-hubTun.written:
		t.Fatal("expired subnet packet leaked to hub")
	case <-gw1Tun.written:
		t.Fatal("expired subnet packet reached gateway")
	case <-time.After(100 * time.Millisecond):
	}

	// Clearing LAN during reload/loss holds pinned subnets closed so traffic cannot leak to hub.
	requireOK(t, client.configurePeers("replace_peers=true\n", "", "", 0))
	clientTun.read <- ipPacket(clientIP, gw2NetHost, 55)
	select {
	case <-hubTun.written:
		t.Fatal("subnet packet leaked to hub while LAN was cleared")
	case <-time.After(100 * time.Millisecond):
	}

	// Live config renewal removes GW1's subnet while retaining GW2's subnets.
	renewed := now() + testAuthorizationTTL
	requireOK(t, client.configurePeers(clientUAPI(false), "10.77.0.3\n10.77.0.4", clientSpec, renewed))
	if client.receiveLAN(ipPacket(gw1HostIP, clientIP, 60)) {
		t.Fatal("removed subnet route still accepted inbound packets")
	}
	clientTun.read <- ipPacket(clientIP, gw2NetHost, 61)
	expectPacket(t, gw2Tun.written, 61)
	gw2Tun.read <- ipPacket(gw2NetHost, clientIP, 62)
	expectPacket(t, clientTun.written, 62)
}

func TestParseAndLookupSubnetsLongestPrefixAndValidation(t *testing.T) {
	const (
		gw1 = 0x0a4d0003
		gw2 = 0x0a4d0004
	)
	pins := map[uint32]bool{gw1: true, gw2: true}
	cfg := strings.Join([]string{
		"private_key=" + strings.Repeat("11", 32),
		"replace_peers=true",
		"public_key=" + strings.Repeat("22", 32),
		"endpoint=e2ee/10.77.0.3",
		"allowed_ip=10.77.0.3/32",
		"allowed_ip=10.50.0.0/16",
		"public_key=" + strings.Repeat("33", 32),
		"endpoint=e2ee/10.77.0.4",
		"allowed_ip=10.77.0.4/32",
		"allowed_ip=10.50.10.0/24",
	}, "\n")
	routes, err := parseSubnetRoutes(cfg, pins)
	requireOK(t, err)
	e := &engine{pinned: pins, subnets: routes}
	if gw, ok := e.lookupSubnet(0x0a320a05); !ok || gw != gw2 {
		t.Fatalf("expected /24 LPM match gw2, got %x (%v)", gw, ok)
	}
	if gw, ok := e.lookupSubnet(0x0a320b05); !ok || gw != gw1 {
		t.Fatalf("expected /16 match gw1, got %x (%v)", gw, ok)
	}
	if _, ok := e.lookupSubnet(0x0a330001); ok {
		t.Fatal("unexpected subnet match outside configured prefixes")
	}

	// Reject /7 and non-canonical CIDRs defensively.
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/7", "192.168.1.5/24"} {
		badCfg := "public_key=" + strings.Repeat("22", 32) + "\nendpoint=e2ee/10.77.0.3\nallowed_ip=10.77.0.3/32\nallowed_ip=" + bad + "\n"
		if _, err := parseSubnetRoutes(badCfg, pins); err == nil {
			t.Fatalf("expected error for invalid subnet %s", bad)
		}
	}
}

func TestHubInPlaceAllowedIpsUpdatePreservesSession(t *testing.T) {
	lab := newNativeLab(t)
	a := &lab.peers[0]

	// Establish the initial hub WireGuard session.
	lab.send(t, 0, 1, true)

	before, err := a.engine.hub.IpcGet()
	requireOK(t, err)
	var privKey, pubKey, endpoint, handshakeBefore string
	for line := range strings.SplitSeq(before, "\n") {
		switch {
		case strings.HasPrefix(line, "private_key="):
			privKey = strings.TrimPrefix(line, "private_key=")
		case strings.HasPrefix(line, "public_key="):
			pubKey = strings.TrimPrefix(line, "public_key=")
		case strings.HasPrefix(line, "endpoint="):
			endpoint = strings.TrimPrefix(line, "endpoint=")
		case strings.HasPrefix(line, "last_handshake_time_sec="):
			handshakeBefore = strings.TrimPrefix(line, "last_handshake_time_sec=")
		}
	}
	if handshakeBefore == "" || handshakeBefore == "0" {
		t.Fatalf("expected active hub handshake before update, got %q", handshakeBefore)
	}

	// Narrow hub allowed_ip in place (without replace_peers=true).
	inPlace := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=15\nreplace_allowed_ips=true\nallowed_ip=10.77.0.1/32\nallowed_ip=10.77.0.3/32\n",
		privKey, pubKey, endpoint,
	)
	requireOK(t, a.engine.hub.IpcSet(inPlace))

	after, err := a.engine.hub.IpcGet()
	requireOK(t, err)
	var handshakeAfter string
	for line := range strings.SplitSeq(after, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			handshakeAfter = v
		}
	}
	if handshakeAfter != handshakeBefore {
		t.Fatalf("in-place hub update cleared active handshake: before=%s after=%s", handshakeBefore, handshakeAfter)
	}
	lab.send(t, 0, 2, true)

	// Endpoint migration to a fresh hub backend sharing the same static key must
	// replace the peer so stale Noise session keys are discarded immediately.
	hub2Tun := memory()
	hub2Port := newPort(hub2Tun)
	hub2Port.fromPeer = func([]byte) bool { return true }
	hub2 := device.NewDevice(hub2Port, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(hub2.Close)
	requireOK(t, hub2.Up())
	aKey, err := ecdh.X25519().NewPrivateKey(mustDecodeHex(t, privKey))
	requireOK(t, err)
	aPub := fmt.Sprintf("%x", aKey.PublicKey().Bytes())
	requireOK(t, hub2.IpcSet(fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=10.77.0.2/32\n",
		lab.hubSecret, aPub, listen(t, a.engine.hub),
	)))
	replace := fmt.Sprintf(
		"private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=15\nallowed_ip=10.77.0.1/32\nallowed_ip=10.77.0.3/32\n",
		privKey, pubKey, listen(t, hub2),
	)
	requireOK(t, a.engine.hub.IpcSet(replace))
	a.tun.read <- ipPacket(a.ip, lab.peers[1].ip, 3)
	expectPacket(t, hub2Tun.written, 3)
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b := make([]byte, len(s)/2)
	for i := range b {
		var v byte
		if _, err := fmt.Sscanf(s[2*i:2*i+2], "%02x", &v); err != nil {
			t.Fatal(err)
		}
		b[i] = v
	}
	return b
}
