package main

import (
	"crypto/ecdh"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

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
	t.Cleanup(func() { requireOK(t, socket.Close()); <-done })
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

func newNativeLab(t *testing.T) *nativeLab {
	t.Helper()
	hubTun, hubPort, hub, hubSecret, hubPublic := newTestHub(t)
	lab := &nativeLab{
		peers:     [2]labPeer{{ip: testClientIP, ipText: "10.77.0.2"}, {ip: testGW1IP, ipText: "10.77.0.3"}},
		hubTun:    hubTun,
		hubPort:   hubPort,
		hubSecret: hubSecret,
	}
	lab.elapsed.Store(int64(time.Second))
	hubConfig := fmt.Sprintf("private_key=%s\n", hubSecret)
	var secrets, publics [2]string
	for i := range lab.peers {
		p := &lab.peers[i]
		p.tun = memory()
		var err error
		p.engine, err = newEngine(p.tun, p.ip, testControlIP, 7180, func() time.Duration { return time.Duration(lab.elapsed.Load()) })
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
		requireOK(t, peer.engine.configurePeers(peer.config, lab.peers[1-i].ipText, "", deadline))
	}
}

func (lab *nativeLab) proveLAN(t *testing.T) {
	t.Helper()
	lab.proveFrom(t, 0)
	lab.proveFrom(t, 1)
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

	// Each orientation keeps a one-way UDP path without round trip while renewing the lease.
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
	requireOK(t, b.engine.configurePeers("replace_peers=true\n", "", "", 0))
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
			deadline := time.Duration(lab.elapsed.Load()) + testAuthorizationTTL
			lab.elapsed.Store(int64(deadline))
			requireOK(t, a.engine.configurePeers(a.config, b.ipText, "", deadline))
			lab.rejectLAN(t, 0)
			if a.engine.paths() != "" {
				t.Fatal("the delayed reply reauthorized a direct path")
			}
			lab.send(t, 0, 1, true)

			freshDeadline := time.Duration(lab.elapsed.Load()) + testAuthorizationTTL
			lab.elapsed.Add(int64(5 * time.Second))
			requireOK(t, a.engine.configurePeers(a.config, b.ipText, "", freshDeadline))
			a.engine.mu.Lock()
			lease := a.engine.lease
			a.engine.mu.Unlock()
			if lease != freshDeadline || !a.engine.receiveLAN(ipPacket(b.ip, a.ip, 2)) {
				t.Fatal("timely reply did not install the request-bounded ingress lease")
			}
			lab.send(t, 0, 3, true)
			requireOK(t, b.engine.configurePeers(b.config, a.ipText, "", freshDeadline))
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
	tcp := func(src, dst uint32, sport, dport uint16) []byte {
		packet := append(ipPacket(src, dst, 0)[:20], make([]byte, 20)...)
		packet[3], packet[9], packet[32] = 40, 6, 0x50
		binary.BigEndian.PutUint16(packet[20:], sport)
		binary.BigEndian.PutUint16(packet[22:], dport)
		return packet
	}
	request, reply, data := tcp(a.ip, control, 40000, a.engine.controlPort), tcp(control, a.ip, a.engine.controlPort, 40000), ipPacket(a.ip, b.ip, 1)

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
	if a.engine.receiveHub(tcp(control, a.ip, 22, 40000)) || a.engine.receiveHub(ipPacket(b.ip, a.ip, 2)) ||
		a.engine.transmitHub(tcp(a.ip, control, 40000, 22)) || a.engine.transmitHub(tcp(a.ip, b.ip, 40000, a.engine.controlPort)) ||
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
	const (
		hubPeerIP  = 0x0a4d0063 // 10.77.0.99
		gw1HostIP  = 0xc0a80a32 // 192.168.10.50 (in 192.168.10.0/24)
		gw2NetHost = 0xac140509 // 172.20.5.9    (in 172.20.0.0/16)
		gw2Host32  = 0xc0a81405 // 192.168.20.5  (192.168.20.5/32)
	)
	lab := newTwoGatewayLab(t, 8)
	gw2Subnets := []string{"172.20.0.0/16", "192.168.20.5/32"}
	deadline := lab.now() + testAuthorizationTTL
	requireOK(t, lab.client.configurePeers(lab.clientUAPI([]string{"192.168.10.0/24"}, gw2Subnets), "10.77.0.3\n10.77.0.4", lab.clientSpec, deadline))
	lab.registerAll(t)

	// Outbound and return packets across both gateways + unpinned overlay via hub.
	lab.clientTun.read <- ipPacket(testClientIP, gw1HostIP, 11)
	expectPacket(t, lab.gw1Tun.written, 11)
	lab.clientTun.read <- ipPacket(testClientIP, gw2NetHost, 12)
	expectPacket(t, lab.gw2Tun.written, 12)
	lab.clientTun.read <- ipPacket(testClientIP, gw2Host32, 13)
	expectPacket(t, lab.gw2Tun.written, 13)
	lab.gw1Tun.read <- ipPacket(gw1HostIP, testClientIP, 21)
	expectPacket(t, lab.clientTun.written, 21)
	lab.gw2Tun.read <- ipPacket(gw2NetHost, testClientIP, 22)
	expectPacket(t, lab.clientTun.written, 22)
	lab.gw2Tun.read <- ipPacket(gw2Host32, testClientIP, 23)
	expectPacket(t, lab.clientTun.written, 23)
	lab.clientTun.read <- ipPacket(testClientIP, hubPeerIP, 30)
	expectPacket(t, lab.hubTun.written, 30)

	// Anti-spoofing / hub isolation.
	for _, ip := range []uint32{gw1HostIP, gw2NetHost, gw2Host32} {
		if lab.client.receiveHub(ipPacket(ip, testClientIP, 40)) || lab.client.transmitHub(ipPacket(testClientIP, ip, 43)) {
			t.Fatalf("hub permitted pinned subnet %x", ip)
		}
	}
	lab.hubPort.enqueue(ipPacket(gw1HostIP, testClientIP, 46))
	expectNoPacket(t, lab.clientTun.written, 100*time.Millisecond, "spoofed subnet packet from hub reached client TUN")

	// Lease expiry fails closed.
	lab.elapsed.Store(int64(deadline))
	if lab.client.transmitLAN(ipPacket(testClientIP, gw1HostIP, 50)) || lab.client.receiveLAN(ipPacket(gw1HostIP, testClientIP, 51)) ||
		lab.client.transmitHub(ipPacket(testClientIP, gw1HostIP, 52)) || lab.client.receiveHub(ipPacket(gw1HostIP, testClientIP, 53)) {
		t.Fatal("expired lease allowed pinned subnet traffic")
	}
	lab.clientTun.read <- ipPacket(testClientIP, gw1HostIP, 54)
	select {
	case <-lab.hubTun.written:
		t.Fatal("expired subnet packet leaked to hub")
	case <-lab.gw1Tun.written:
		t.Fatal("expired subnet packet reached gateway")
	case <-time.After(100 * time.Millisecond):
	}

	// Clearing LAN holds pinned subnets closed so traffic cannot leak to hub.
	requireOK(t, lab.client.configurePeers("replace_peers=true\n", "", "", 0))
	lab.clientTun.read <- ipPacket(testClientIP, gw2NetHost, 55)
	expectNoPacket(t, lab.hubTun.written, 100*time.Millisecond, "subnet packet leaked to hub while LAN was cleared")

	// Live renewal removes GW1's subnet while retaining GW2's subnets.
	requireOK(t, lab.client.configurePeers(lab.clientUAPI(nil, gw2Subnets), "10.77.0.3\n10.77.0.4", lab.clientSpec, lab.now()+testAuthorizationTTL))
	if lab.client.receiveLAN(ipPacket(gw1HostIP, testClientIP, 60)) {
		t.Fatal("removed subnet route still accepted inbound packets")
	}
	lab.clientTun.read <- ipPacket(testClientIP, gw2NetHost, 61)
	expectPacket(t, lab.gw2Tun.written, 61)
	lab.gw2Tun.read <- ipPacket(gw2NetHost, testClientIP, 62)
	expectPacket(t, lab.clientTun.written, 62)
}

func TestParseAndLookupSubnetsLongestPrefixAndValidation(t *testing.T) {
	pins := map[uint32]bool{testGW1IP: true, testGW2IP: true}
	cfg := strings.Join([]string{
		"private_key=" + strings.Repeat("11", 32), "replace_peers=true",
		"public_key=" + strings.Repeat("22", 32), "endpoint=e2ee/10.77.0.3", "allowed_ip=10.77.0.3/32", "allowed_ip=10.50.0.0/16",
		"public_key=" + strings.Repeat("33", 32), "endpoint=e2ee/10.77.0.4", "allowed_ip=10.77.0.4/32", "allowed_ip=10.50.10.0/24",
	}, "\n")
	routes, err := parseSubnetRoutes(cfg, pins)
	requireOK(t, err)
	e := &engine{pinned: pins, subnets: routes}
	if gw, ok := e.lookupSubnet(0x0a320a05); !ok || gw != testGW2IP {
		t.Fatalf("expected /24 LPM match gw2, got %x (%v)", gw, ok)
	}
	if gw, ok := e.lookupSubnet(0x0a320b05); !ok || gw != testGW1IP {
		t.Fatalf("expected /16 match gw1, got %x (%v)", gw, ok)
	}
	if _, ok := e.lookupSubnet(0x0a330001); ok {
		t.Fatal("unexpected subnet match outside configured prefixes")
	}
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
	lab.send(t, 0, 1, true)

	uapiField := func(conf, key string) string {
		for line := range strings.SplitSeq(conf, "\n") {
			if v, ok := strings.CutPrefix(line, key+"="); ok {
				return v
			}
		}
		return ""
	}
	before, err := a.engine.hub.IpcGet()
	requireOK(t, err)
	privKey, pubKey, endpoint, handshakeBefore := uapiField(before, "private_key"), uapiField(before, "public_key"), uapiField(before, "endpoint"), uapiField(before, "last_handshake_time_sec")
	if handshakeBefore == "" || handshakeBefore == "0" {
		t.Fatalf("expected active hub handshake before update, got %q", handshakeBefore)
	}

	requireOK(t, a.engine.hub.IpcSet(fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=15\nreplace_allowed_ips=true\nallowed_ip=10.77.0.1/32\nallowed_ip=10.77.0.3/32\n",
		privKey, pubKey, endpoint,
	)))
	after, err := a.engine.hub.IpcGet()
	requireOK(t, err)
	if handshakeAfter := uapiField(after, "last_handshake_time_sec"); handshakeAfter != handshakeBefore {
		t.Fatalf("in-place hub update cleared active handshake: before=%s after=%s", handshakeBefore, handshakeAfter)
	}
	lab.send(t, 0, 2, true)

	// Endpoint migration to a fresh hub backend sharing the same static key must replace the peer.
	hub2Tun, _, hub2, _, _ := newTestHub(t)
	skBytes, err := hex.DecodeString(privKey)
	requireOK(t, err)
	aKey, err := ecdh.X25519().NewPrivateKey(skBytes)
	requireOK(t, err)
	requireOK(t, hub2.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%x\nendpoint=%s\nallowed_ip=10.77.0.2/32\n",
		lab.hubSecret, aKey.PublicKey().Bytes(), listen(t, a.engine.hub))))
	requireOK(t, a.engine.hub.IpcSet(fmt.Sprintf(
		"private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=15\nallowed_ip=10.77.0.1/32\nallowed_ip=10.77.0.3/32\n",
		privKey, pubKey, listen(t, hub2),
	)))
	a.tun.read <- ipPacket(a.ip, lab.peers[1].ip, 3)
	expectPacket(t, hub2Tun.written, 3)
}

func TestSwapTunPreservesSessionsDnsAndZeroRxErrors(t *testing.T) {
	t.Cleanup(func() {
		setDebugLogging(false)
		_ = drainNativeLogs()
	})
	setDebugLogging(true)
	_ = drainNativeLogs()

	lab := newNativeLab(t)
	a, b := &lab.peers[0], &lab.peers[1]
	lab.send(t, 0, 1, true)
	lab.renewLAN(t)
	lab.proveLAN(t)
	lab.send(t, 0, 2, false)

	requireOK(t, a.engine.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\ndomain=warren.internal\nhost=nas 10.77.0.9\n"))
	uapiField := func(conf, key string) string {
		for line := range strings.SplitSeq(conf, "\n") {
			if v, ok := strings.CutPrefix(line, key+"="); ok {
				return v
			}
		}
		return ""
	}
	before, err := a.engine.hub.IpcGet()
	requireOK(t, err)
	handshakeBefore := uapiField(before, "last_handshake_time_sec")
	if handshakeBefore == "" || handshakeBefore == "0" {
		t.Fatalf("expected active hub handshake before swap, got %q", handshakeBefore)
	}

	oldTun := a.tun
	newTun := memoryBuf(16)
	requireOK(t, a.engine.swapTun(newTun))
	a.tun = newTun

	select {
	case <-oldTun.done:
	case <-time.After(2 * time.Second):
		t.Fatal("old TUN was not closed by swapTun")
	}

	if errs := a.engine.metrics.tunRxErrs.Load(); errs != 0 {
		t.Fatalf("expected zero tunRxErrs after swapTun, got %d", errs)
	}
	logs := drainNativeLogs()
	if strings.Contains(logs, "tun read error") {
		t.Fatalf("unexpected spurious tun read error after swapTun:\n%s", logs)
	}

	after, err := a.engine.hub.IpcGet()
	requireOK(t, err)
	if handshakeAfter := uapiField(after, "last_handshake_time_sec"); handshakeAfter != handshakeBefore {
		t.Fatalf("swapTun cleared hub handshake: before=%s after=%s", handshakeBefore, handshakeAfter)
	}

	// Verify hub inbound, LAN direct bidirectional, and DNS reply all work on the swapped TUN.
	lab.hubPort.enqueue(ipPacket(b.ip, a.ip, 10))
	expectPacket(t, newTun.written, 10)
	lab.send(t, 0, 11, false)
	lab.send(t, 1, 12, false)

	sendDNSQuery(t, newTun.read, 54321, 0x1234, "nas.warren.internal", dnsmessage.TypeA)
	reply := readDNSReply(t, newTun.written, 5*time.Second)
	if reply.hdr.RCode != dnsmessage.RCodeSuccess || len(reply.answers) != 1 {
		t.Fatalf("expected DNS answer on swapped TUN, got rcode=%v answers=%d", reply.hdr.RCode, len(reply.answers))
	}
}

func TestSwapTunConcurrentWritersAndPostClose(t *testing.T) {
	lab := newNativeLab(t)
	a, b := &lab.peers[0], &lab.peers[1]
	requireOK(t, a.engine.dns.configure("enabled=1\nvirtual_ip=10.77.0.1\ndomain=warren.internal\nhost=nas 10.77.0.9\n"))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pkt := ipPacket(b.ip, a.ip, 77)
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = a.engine.hubPort.Write([][]byte{pkt}, 0)
			}
		}
	}()
	go func() {
		defer wg.Done()
		payload := buildDNSQuery(t, 0x4242, "nas.warren.internal", dnsmessage.TypeA)
		for {
			select {
			case <-stop:
				return
			default:
				a.engine.dns.writeReply(testControlIP, 55000, payload)
			}
		}
	}()

	drainDone := make(chan struct{})
	var drainWG sync.WaitGroup
	drain := func(m *memoryTun) {
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			for {
				select {
				case <-m.written:
				case <-m.done:
					return
				case <-drainDone:
					return
				}
			}
		}()
	}
	drain(a.tun)
	for range 8 {
		next := memoryBuf(64)
		drain(next)
		requireOK(t, a.engine.swapTun(next))
		a.tun = next
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	close(drainDone)
	drainWG.Wait()

	// Closing the engine makes subsequent swapTun fail with net.ErrClosed and close the new TUN.
	a.engine.close()
	extra := memory()
	if err := a.engine.swapTun(extra); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed from swapTun after close, got %v", err)
	}
	select {
	case <-extra.done:
	default:
		t.Fatal("rejected TUN was not closed after swapTun on closed engine")
	}
}

func TestExitNodeFullTunnelAntiSpoofingHubExemptionAndFailClosed(t *testing.T) {
	const (
		internetIP = 0x08080808 // 8.8.8.8
		hubPeerIP  = 0x0a4d0063 // 10.77.0.99
		gw2SubIP   = 0xac140509 // 172.20.5.9 (behind GW2)
	)
	lab := newTwoGatewayLab(t, 16)
	lab.client.setHubCIDRs([]netip.Prefix{netip.MustParsePrefix("10.77.0.0/16")})
	lab.client.setExit(testGW1IP, true)

	// GW1 is the active exit node (with 0.0.0.0/0); GW2 advertises 172.20.0.0/16.
	deadline := lab.now() + testAuthorizationTTL
	uapiWithExit := lab.clientUAPI([]string{"0.0.0.0/0"}, []string{"172.20.0.0/16"})
	requireOK(t, lab.client.configurePeers(uapiWithExit, "10.77.0.3\n10.77.0.4", lab.clientSpec, deadline))
	lab.registerAll(t)

	// 1. Internet traffic routes through GW1 (exit node), and return traffic reaches client TUN.
	lab.clientTun.read <- ipPacket(testClientIP, internetIP, 10)
	expectPacket(t, lab.gw1Tun.written, 10)
	lab.gw1Tun.read <- ipPacket(internetIP, testClientIP, 11)
	expectPacket(t, lab.clientTun.written, 11)

	// 2. Direct pinned peer (GW2) and subnet route (172.20.5.9) still route to GW2, not exit node.
	lab.clientTun.read <- ipPacket(testClientIP, testGW2IP, 12)
	expectPacket(t, lab.gw2Tun.written, 12)
	lab.clientTun.read <- ipPacket(testClientIP, gw2SubIP, 13)
	expectPacket(t, lab.gw2Tun.written, 13)

	// 3. Hub/control overlay stays on hubPort even while exit node is active.
	lab.clientTun.read <- ipPacket(testClientIP, testControlIP, 14)
	expectPacket(t, lab.hubTun.written, 14)
	lab.clientTun.read <- ipPacket(testClientIP, hubPeerIP, 15)
	expectPacket(t, lab.hubTun.written, 15)

	// 4. Anti-spoofing: exit node cannot spoof overlay, control, local, or hub cannot inject internet.
	for _, spoofed := range []uint32{testControlIP, testClientIP, hubPeerIP} {
		if lab.client.receiveLAN(ipPacket(spoofed, testClientIP, 20)) {
			t.Fatalf("receiveLAN accepted spoofed source %s from exit path", formatIPv4(spoofed))
		}
	}
	if lab.client.receiveHub(ipPacket(internetIP, testClientIP, 21)) || lab.client.transmitHub(ipPacket(testClientIP, internetIP, 22)) {
		t.Fatal("hub permitted non-overlay traffic while exit mode is active")
	}

	// 5. Metrics snapshot exposes exit state and counters.
	snap := lab.client.metricsSnapshot(time.Now())
	for _, want := range []string{"exit_selected=true", "exit_active=true", "exit_gw=10.77.0.3"} {
		if !strings.Contains(snap, want) {
			t.Fatalf("expected %q in metrics snapshot:\n%s", want, snap)
		}
	}
	if lab.client.metrics.exitTxPkts.Load() == 0 || lab.client.metrics.exitRxPkts.Load() == 0 {
		t.Fatalf("expected non-zero exit tx/rx metrics: tx=%d rx=%d",
			lab.client.metrics.exitTxPkts.Load(), lab.client.metrics.exitRxPkts.Load())
	}

	// 6. Selected exit node becomes unavailable -> internet drops fail-closed, control stays alive!
	lab.client.setExit(0, true)
	requireOK(t, lab.client.configurePeers(lab.clientUAPI(nil, []string{"172.20.0.0/16"}), "10.77.0.3\n10.77.0.4", lab.clientSpec, lab.now()+testAuthorizationTTL))
	dropsBefore := lab.client.metrics.exitDrop.Load()
	lab.clientTun.read <- ipPacket(testClientIP, internetIP, 30)
	expectNoPacket(t, lab.hubTun.written, 100*time.Millisecond, "internet packet leaked to hub when exit node unavailable")
	expectNoPacket(t, lab.gw1Tun.written, 50*time.Millisecond, "internet packet reached unavailable exit node")
	if lab.client.metrics.exitDrop.Load() <= dropsBefore {
		t.Fatal("expected exitDrop counter to increment when exit node unavailable")
	}
	// Control polling over hub still works while fail-closed!
	lab.clientTun.read <- ipPacket(testClientIP, testControlIP, 31)
	expectPacket(t, lab.hubTun.written, 31)

	// 7. Lease expiry fails closed for exit traffic (never falls back to hub).
	lab.client.setExit(testGW1IP, true)
	requireOK(t, lab.client.configurePeers(uapiWithExit, "10.77.0.3\n10.77.0.4", lab.clientSpec, lab.now()+testAuthorizationTTL))
	lab.elapsed.Add(int64(testAuthorizationTTL))
	if lab.client.transmitLAN(ipPacket(testClientIP, internetIP, 32)) || lab.client.receiveLAN(ipPacket(internetIP, testClientIP, 33)) {
		t.Fatal("expired lease allowed exit traffic")
	}
	lab.clientTun.read <- ipPacket(testClientIP, internetIP, 34)
	expectNoPacket(t, lab.hubTun.written, 100*time.Millisecond, "expired exit packet leaked to hub")
	expectNoPacket(t, lab.gw1Tun.written, 50*time.Millisecond, "expired exit packet reached gateway")

	// 8. parseSubnetRoutesWithExit rejects 0.0.0.0/0 on non-exit peer or multiple peers.
	pins := map[uint32]bool{testGW1IP: true, testGW2IP: true}
	if _, err := parseSubnetRoutesWithExit(uapiWithExit, pins, testGW2IP); err == nil {
		t.Fatal("expected 0.0.0.0/0 on non-exit peer to be rejected")
	}
	if _, err := parseSubnetRoutesWithExit(lab.clientUAPI([]string{"0.0.0.0/0"}, []string{"0.0.0.0/0"}), pins, testGW1IP); err == nil {
		t.Fatal("expected duplicate 0.0.0.0/0 to be rejected")
	}
}

func TestExitNodeBlocksIPv6AndRepliesICMPv6AdminProhibited(t *testing.T) {
	lab := newNativeLab(t)
	a := &lab.peers[0]
	a.engine.setHubCIDRs([]netip.Prefix{netip.MustParsePrefix("10.77.0.0/16")})
	a.engine.setExit(testGW1IP, true)

	// Build a minimal IPv6 TCP packet from dummy ULA to 2606:4700:4700::1111.
	srcV6 := netip.MustParseAddr("fd77:6172:7265:6e00:1::2").As16()
	dstV6 := netip.MustParseAddr("2606:4700:4700::1111").As16()
	v6 := make([]byte, 60)
	v6[0], v6[6], v6[7] = 0x60, 6, 64
	binary.BigEndian.PutUint16(v6[4:6], 20)
	copy(v6[8:24], srcV6[:])
	copy(v6[24:40], dstV6[:])

	dropsBefore := a.engine.metrics.exitDrop.Load()
	a.tun.read <- v6

	// Client TUN receives ICMPv6 Type 1 Code 1 (Administratively Prohibited), zero leak to hub.
	select {
	case reply := <-a.tun.written:
		if len(reply) < 48 || reply[0]>>4 != 6 || reply[6] != 58 || reply[40] != 1 || reply[41] != 1 {
			t.Fatalf("expected ICMPv6 Type 1 Code 1 reply, got len=%d ver=%d nh=%d type=%d code=%d",
				len(reply), reply[0]>>4, reply[6], reply[40], reply[41])
		}
		if string(reply[24:40]) != string(srcV6[:]) {
			t.Fatal("ICMPv6 reply destination did not match original IPv6 source")
		}
		icmpLen := int(binary.BigEndian.Uint16(reply[4:6]))
		if c := rfc1071(uint32(icmpLen)+58, reply[8:40+icmpLen]); c != 0 {
			t.Fatalf("invalid ICMPv6 checksum: %04x", c)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ICMPv6 administratively prohibited reply")
	}
	expectNoPacket(t, lab.hubTun.written, 100*time.Millisecond, "IPv6 packet leaked to hub in exit mode")
	if a.engine.metrics.exitDrop.Load() <= dropsBefore {
		t.Fatal("expected exitDrop to increment for blocked IPv6 packet")
	}

	// Multicast IPv6 packet is dropped silently with no ICMPv6 reply.
	mcast := append([]byte(nil), v6...)
	mcastDst := netip.MustParseAddr("ff02::1").As16()
	copy(mcast[24:40], mcastDst[:])
	a.tun.read <- mcast
	expectNoPacket(t, a.tun.written, 100*time.Millisecond, "multicast IPv6 packet must not trigger ICMPv6 reply")
}
