package main

import (
	"cmp"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// A LAN entry is installed exclusively from the hub's live control config.
type lanPeer struct {
	address netip.Addr
	probe   probe
}

type subnetRoute struct {
	net  uint32
	mask uint32
	bits uint8
	gw   uint32
}

type engine struct {
	tun              tun.Device
	hubPort, lanPort *packetPort
	hub, lan         *device.Device
	relay            *relayBind
	dns              *dnsResolver
	pinned           map[uint32]bool
	subnets          []subnetRoute
	relayConfig      string
	local            uint32
	control          uint32
	controlPort      uint16
	elapsed          func() time.Duration
	mu               sync.Mutex
	forwarding       bool
	peers            map[uint32]*lanPeer
	lease            time.Duration
	lanConfig        string
	shutdown         chan struct{}
	work             sync.WaitGroup
}

func newEngine(in tun.Device, local, control uint32, port uint16, elapsed func() time.Duration) (*engine, error) {
	e := &engine{
		tun: in, local: local, control: control, controlPort: port, elapsed: elapsed, shutdown: make(chan struct{}),
		hubPort: newPort(in), lanPort: newPort(in),
	}
	e.dns = newDNSResolver(e)
	e.hubPort.fromPeer = e.receiveHub
	e.hubPort.toPeer = e.transmitHub
	e.lanPort.fromPeer = e.receiveLAN
	e.lanPort.toPeer = e.transmitLAN
	makeDevice := func(port *packetPort, bind conn.Bind) *device.Device {
		dev := device.NewDevice(port, bind, device.NewLogger(device.LogLevelSilent, ""))
		dev.DisableSomeRoamingForBrokenMobileSemantics()
		return dev
	}
	e.relay = &relayBind{Bind: conn.NewStdNetBind(), mu: &e.mu, ip: local, elapsed: elapsed, authorized: e.authorized}
	e.hub, e.lan = makeDevice(e.hubPort, conn.NewStdNetBind()), makeDevice(e.lanPort, e.relay)
	for _, dev := range []*device.Device{e.hub, e.lan} {
		if err := dev.Up(); err != nil {
			e.close()
			return nil, err
		}
	}
	e.work.Add(1)
	go e.dispatch()
	return e, nil
}

func (e *engine) setForwarding(enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.forwarding = enabled
	if !enabled {
		e.lease = 0
	}
}

func (e *engine) lookupSubnet(ip uint32) (uint32, bool) {
	for _, r := range e.subnets {
		if ip&r.mask == r.net {
			return r.gw, true
		}
	}
	return 0, false
}

func (e *engine) isPinnedSubnet(ip uint32) bool {
	gw, ok := e.lookupSubnet(ip)
	return ok && e.pinned[gw]
}

func sortSubnets(routes []subnetRoute) {
	slices.SortFunc(routes, func(a, b subnetRoute) int {
		if a.bits != b.bits {
			return cmp.Compare(b.bits, a.bits)
		}
		if a.net != b.net {
			return cmp.Compare(a.net, b.net)
		}
		return cmp.Compare(a.gw, b.gw)
	})
}

func mergeSubnets(old, next []subnetRoute) []subnetRoute {
	if len(old) == 0 && len(next) == 0 {
		return nil
	}
	merged := make([]subnetRoute, 0, len(old)+len(next))
	merged = append(merged, old...)
	for _, r := range next {
		if !slices.Contains(merged, r) {
			merged = append(merged, r)
		}
	}
	sortSubnets(merged)
	return merged
}

func parseSubnetRoutes(uapi string, pins map[uint32]bool) ([]subnetRoute, error) {
	var routes []subnetRoute
	var hasGW bool
	var gwIP uint32
	var pending []netip.Prefix

	flush := func() error {
		if !hasGW || !pins[gwIP] {
			return nil
		}
		for _, p := range pending {
			if !p.Addr().Is4() {
				continue
			}
			bits := p.Bits()
			raw := p.Addr().As4()
			addr := binary.BigEndian.Uint32(raw[:])
			if bits == 32 && addr == gwIP {
				continue
			}
			if bits < 8 || bits > 32 {
				return errors.New("invalid subnet prefix length")
			}
			mask := ^uint32(0) << (32 - bits)
			if addr&mask != addr {
				return errors.New("non-canonical subnet route")
			}
			routes = append(routes, subnetRoute{
				net:  addr,
				mask: mask,
				bits: uint8(bits),
				gw:   gwIP,
			})
		}
		return nil
	}

	for line := range strings.SplitSeq(uapi, "\n") {
		switch {
		case strings.HasPrefix(line, "public_key="):
			if err := flush(); err != nil {
				return nil, err
			}
			hasGW = false
			gwIP = 0
			pending = pending[:0]
		case strings.HasPrefix(line, "endpoint="):
			if addr, ok := strings.CutPrefix(line, "endpoint=e2ee/"); ok {
				ip, err := netip.ParseAddr(addr)
				if err != nil || !ip.Is4() {
					return nil, errors.New("invalid e2ee peer endpoint")
				}
				raw := ip.As4()
				gwIP = binary.BigEndian.Uint32(raw[:])
				hasGW = true
			}
		case strings.HasPrefix(line, "allowed_ip="):
			cidr := strings.TrimPrefix(line, "allowed_ip=")
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				return nil, err
			}
			pending = append(pending, p)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	sortSubnets(routes)
	return routes, nil
}

func (e *engine) receiveHub(packet []byte) bool {
	e.mu.Lock()
	src := ipv4(packet, 12)
	allowed := !e.pinned[src] && !e.isPinnedSubnet(src) && ipv4(packet, 16) == e.local &&
		(e.forwarding || controlTCP(packet, 12, 0, e.control, e.controlPort))
	e.mu.Unlock()
	if !allowed {
		return false
	}
	if e.dns != nil && e.dns.consumeTunnelReply(packet) {
		return false
	}
	return true
}

func (e *engine) transmitHub(packet []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	dst := ipv4(packet, 16)
	return !e.pinned[dst] && !e.isPinnedSubnet(dst) && (e.forwarding || controlTCP(packet, 16, 2, e.control, e.controlPort))
}

// During bootstrap only unfragmented IPv4 TCP to/from the control listener
// can cross the hub path, including packets queued before a denial.
func controlTCP(packet []byte, addrOffset, portOffset int, ip uint32, port uint16) bool {
	if ipv4(packet, addrOffset) != ip || len(packet) < 20 || packet[9] != 6 ||
		binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return false
	}
	header := int(packet[0]&0x0f) * 4
	return header >= 20 && len(packet) >= header+20 &&
		binary.BigEndian.Uint16(packet[header+portOffset:]) == port
}

func (e *engine) close() {
	close(e.shutdown)
	e.tun.Close()
	if e.dns != nil {
		e.dns.closeSockets()
	}
	e.work.Wait()
	if e.dns != nil {
		e.dns.wait()
	}
	e.hub.Close()
	e.lan.Close()
}

func (e *engine) setDNS(config string) error {
	if e.dns == nil {
		return errors.New("DNS resolver not initialized")
	}
	return e.dns.configure(config)
}

func (e *engine) dnsSockets() (int, int) {
	if e.dns == nil {
		return -1, -1
	}
	return e.dns.sockets()
}

func (e *engine) isTunnelDest(hubCIDRs, externalCIDRs []netip.Prefix, dstIP uint32) bool {
	e.mu.Lock()
	tunnel := e.pinned[dstIP] || e.isPinnedSubnet(dstIP) || e.peers[dstIP] != nil
	e.mu.Unlock()
	if tunnel {
		return true
	}
	return containsIPv4Prefix(hubCIDRs, dstIP) || containsIPv4Prefix(externalCIDRs, dstIP)
}

func (e *engine) sendTunnelDNS(externalCIDRs []netip.Prefix, dstIP uint32, packet []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.elapsed()
	if e.pinned[dstIP] {
		if !e.authorized(now) || e.peers[dstIP] == nil {
			return false
		}
		e.lanPort.enqueue(packet)
		return true
	}
	if gw, ok := e.lookupSubnet(dstIP); ok && e.pinned[gw] {
		if !e.authorized(now) || e.peers[gw] == nil {
			return false
		}
		e.lanPort.enqueue(packet)
		return true
	}
	// Fail closed for server-advertised external gateway subnets whose route is
	// not installed (pre-setLan, opted out, or local subnet conflict).
	if containsIPv4Prefix(externalCIDRs, dstIP) {
		return false
	}
	if e.direct(dstIP, now) {
		e.lanPort.enqueue(packet)
		return true
	}
	if !e.forwarding {
		return false
	}
	e.hubPort.enqueue(packet)
	return true
}

func (e *engine) dispatch() {
	defer e.work.Done()
	buf := make([]byte, mtu+64)
	packets, sizes := [][]byte{buf}, []int{0}
	for {
		n, err := e.tun.Read(packets, sizes, 0)
		if err != nil {
			return
		}
		if n != 1 || ipv4(buf[:sizes[0]], 12) != e.local {
			continue
		}
		packet := append([]byte(nil), buf[:sizes[0]]...)
		if e.dns != nil && e.dns.intercept(packet) {
			continue
		}
		e.mu.Lock()
		if dst := ipv4(packet, 16); e.pinned[dst] || e.isPinnedSubnet(dst) || e.direct(dst, e.elapsed()) {
			e.lanPort.enqueue(packet)
		} else if e.forwarding || controlTCP(packet, 16, 2, e.control, e.controlPort) {
			e.hubPort.enqueue(packet)
		}
		e.mu.Unlock()
	}
}

func (e *engine) authorized(now time.Duration) bool {
	return e.forwarding && beforeDeadline(now, e.lease)
}

func beforeDeadline(now, deadline time.Duration) bool { return now > 0 && now < deadline }

func (e *engine) direct(ip uint32, now time.Duration) bool {
	if e.pinned[ip] {
		return e.authorized(now) && e.relay.proved(ip, now)
	}
	p := e.peers[ip]
	return p != nil && e.authorized(now) && now < p.probe.provedUntil
}

func (e *engine) transmitLAN(packet []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.elapsed()
	if dst := ipv4(packet, 16); dst != 0 {
		if e.pinned[dst] {
			return e.authorized(now) && e.peers[dst] != nil
		}
		if gw, ok := e.lookupSubnet(dst); ok && e.pinned[gw] {
			return e.authorized(now) && e.peers[gw] != nil
		}
		if e.direct(dst, now) {
			return true
		}
		// The packet may have waited in the queue across suspend or revocation.
		if e.forwarding {
			e.hubPort.enqueue(packet)
		}
		return false
	}
	// The only IPv6 packets enqueued on this port are internal probes.
	return len(packet) == probeSize && e.authorized(now) && e.peers[binary.BigEndian.Uint32(packet[36:])] != nil
}

func (e *engine) receiveLAN(packet []byte) bool {
	e.mu.Lock()
	now := e.elapsed()
	if !e.authorized(now) {
		e.mu.Unlock()
		return false
	}
	// WireGuard checked the decrypted packet against its peer's allowed IPs.
	// Our own round-trip proof only controls where we send traffic.
	if ipv4(packet, 16) == e.local {
		src := ipv4(packet, 12)
		allowed := e.peers[src] != nil
		if !allowed {
			if gw, ok := e.lookupSubnet(src); ok && e.pinned[gw] && e.peers[gw] != nil {
				allowed = true
			}
		}
		if allowed {
			e.mu.Unlock()
			if e.dns != nil && e.dns.consumeTunnelReply(packet) {
				return false
			}
			return true
		}
	}
	if validProbe(packet, e.local) {
		src := binary.BigEndian.Uint32(packet[20:])
		if p := e.peers[src]; p != nil {
			switch packet[48] {
			case 1:
				e.lanPort.enqueue(probePacket(e.local, src, 2, packet[49:]))
			case 2:
				p.probe.response(now, packet[49:])
			}
		}
	}
	e.mu.Unlock()
	return false
}

func (e *engine) probeLAN() {
	defer e.work.Done()
	// Separate the first probe among simultaneously starting clients,
	// which could otherwise send competing WireGuard initiations.
	ticker := time.NewTimer(500*time.Millisecond + rand.N(1500*time.Millisecond))
	defer ticker.Stop()
	for {
		select {
		case <-e.shutdown:
			return
		case <-ticker.C:
			ticker.Reset(2 * time.Second)
			e.sendProbes()
		}
	}
}

func (e *engine) sendProbes() {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.elapsed()
	if !e.authorized(now) {
		return
	}
	e.relay.tick(now)
	for ip, p := range e.peers {
		if e.pinned[ip] {
			continue
		}
		nonce := p.probe.challenge(now)
		e.lanPort.enqueue(probePacket(e.local, ip, 1, nonce[:]))
	}
}

// Keep packet authorization closed during replacement. IpcSet can wait on a
// peer's receive goroutine, so it must run without the packet path lock.
func (e *engine) configureLAN(config, addresses string, deadline time.Duration) error {
	return e.configurePeers(config, addresses, "", deadline)
}

func (e *engine) configurePeers(config, addresses, relay string, deadline time.Duration) error {
	e.mu.Lock()
	now := e.elapsed()
	if deadline != 0 && !beforeDeadline(now, deadline) {
		e.lease = 0
		e.mu.Unlock()
		return nil
	}
	if deadline != 0 && config == e.lanConfig && relay == e.relayConfig && e.authorized(now) {
		e.lease = deadline
		e.mu.Unlock()
		return nil
	}
	pins, err := e.relay.configure(relay, config)
	if err != nil {
		e.forwarding = false
		e.lease = 0
		e.mu.Unlock()
		return err
	}
	subnets, err := parseSubnetRoutes(config, pins)
	if err != nil {
		e.forwarding = false
		e.lease = 0
		e.mu.Unlock()
		return err
	}
	// Hold both old and new pins closed across IpcSet and expired leases.
	if e.pinned == nil {
		e.pinned = make(map[uint32]bool)
	}
	for ip := range pins {
		e.pinned[ip] = true
	}
	e.subnets = mergeSubnets(e.subnets, subnets)
	e.peers = nil
	e.lease = 0
	e.lanConfig = ""
	e.mu.Unlock()

	if err := e.lan.IpcSet(config); err != nil {
		return err
	}
	peers := make(map[uint32]*lanPeer)
	for _, text := range strings.Fields(addresses) {
		ip, err := netip.ParseAddr(text)
		if err != nil || !ip.Is4() {
			continue
		}
		raw := ip.As4()
		peers[binary.BigEndian.Uint32(raw[:])] = &lanPeer{address: ip}
	}
	e.mu.Lock()
	if beforeDeadline(e.elapsed(), deadline) {
		e.peers = peers
		e.pinned = pins
		e.subnets = subnets
		e.lease = deadline
	}
	e.lanConfig = config
	e.relayConfig = relay
	e.mu.Unlock()
	return nil
}

func (e *engine) paths() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var list []string
	now := e.elapsed()
	for ip, p := range e.peers {
		if e.direct(ip, now) {
			list = append(list, p.address.String())
		}
	}
	return strings.Join(list, "\n")
}

func main() {}
