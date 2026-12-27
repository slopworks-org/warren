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
	net, mask, gw uint32
	bits          uint8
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
	local, control   uint32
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
	e.hubPort.fromPeer, e.hubPort.toPeer = e.receiveHub, e.transmitHub
	e.lanPort.fromPeer, e.lanPort.toPeer = e.receiveLAN, e.transmitLAN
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

// pinnedGateway returns the pinned gateway IP (or ip itself if directly pinned).
func (e *engine) pinnedGateway(ip uint32) (uint32, bool) {
	if e.pinned[ip] {
		return ip, true
	}
	if gw, ok := e.lookupSubnet(ip); ok && e.pinned[gw] {
		return gw, true
	}
	return 0, false
}

func sortSubnets(routes []subnetRoute) {
	slices.SortFunc(routes, func(a, b subnetRoute) int {
		return cmp.Or(cmp.Compare(b.bits, a.bits), cmp.Compare(a.net, b.net), cmp.Compare(a.gw, b.gw))
	})
}

func mergeSubnets(old, next []subnetRoute) []subnetRoute {
	merged := slices.Clone(old)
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
			bits, raw := p.Bits(), p.Addr().As4()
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
			routes = append(routes, subnetRoute{net: addr, mask: mask, bits: uint8(bits), gw: gwIP})
		}
		return nil
	}

	for line := range strings.SplitSeq(uapi, "\n") {
		if strings.HasPrefix(line, "public_key=") {
			if err := flush(); err != nil {
				return nil, err
			}
			hasGW, gwIP, pending = false, 0, pending[:0]
		} else if addr, ok := strings.CutPrefix(line, "endpoint=e2ee/"); ok {
			ip, err := netip.ParseAddr(addr)
			if err != nil || !ip.Is4() {
				return nil, errors.New("invalid e2ee peer endpoint")
			}
			raw := ip.As4()
			gwIP, hasGW = binary.BigEndian.Uint32(raw[:]), true
		} else if cidr, ok := strings.CutPrefix(line, "allowed_ip="); ok {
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
	_, isPinned := e.pinnedGateway(ipv4(packet, 12))
	allowed := !isPinned && ipv4(packet, 16) == e.local &&
		(e.forwarding || controlTCP(packet, 12, 0, e.control, e.controlPort))
	e.mu.Unlock()
	return allowed && !e.dns.consumeTunnelReply(packet)
}

func (e *engine) transmitHub(packet []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, isPinned := e.pinnedGateway(ipv4(packet, 16))
	return !isPinned && (e.forwarding || controlTCP(packet, 16, 2, e.control, e.controlPort))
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
	e.dns.v4Sock.close()
	e.dns.v6Sock.close()
	e.work.Wait()
	e.dns.wg.Wait()
	e.hub.Close()
	e.lan.Close()
}

func (e *engine) isTunnelDest(hubCIDRs, externalCIDRs []netip.Prefix, dstIP uint32) bool {
	e.mu.Lock()
	_, isPinned := e.pinnedGateway(dstIP)
	tunnel := isPinned || e.peers[dstIP] != nil
	e.mu.Unlock()
	return tunnel || containsIPv4Prefix(hubCIDRs, dstIP) || containsIPv4Prefix(externalCIDRs, dstIP)
}

func (e *engine) sendTunnelDNS(externalCIDRs []netip.Prefix, dstIP uint32, packet []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.elapsed()
	if gw, ok := e.pinnedGateway(dstIP); ok {
		if !e.authorized(now) || e.peers[gw] == nil {
			return false
		}
		e.lanPort.enqueue(packet)
		return true
	}
	// Fail closed for server-advertised external gateway subnets whose route is not installed.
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
		if e.dns.intercept(packet) {
			continue
		}
		e.mu.Lock()
		dst := ipv4(packet, 16)
		if _, isPinned := e.pinnedGateway(dst); isPinned || e.direct(dst, e.elapsed()) {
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
		if gw, ok := e.pinnedGateway(dst); ok {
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
		gw, isPinned := e.pinnedGateway(src)
		if e.peers[src] != nil || (isPinned && e.peers[gw] != nil) {
			e.mu.Unlock()
			return !e.dns.consumeTunnelReply(packet)
		}
	}
	if validProbe(packet, e.local) {
		if src := binary.BigEndian.Uint32(packet[20:]); e.peers[src] != nil {
			switch packet[48] {
			case 1:
				e.lanPort.enqueue(probePacket(e.local, src, 2, packet[49:]))
			case 2:
				e.peers[src].probe.response(now, packet[49:])
			}
		}
	}
	e.mu.Unlock()
	return false
}

func (e *engine) probeLAN() {
	defer e.work.Done()
	// Separate the first probe among simultaneously starting clients.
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
		if !e.pinned[ip] {
			nonce := p.probe.challenge(now)
			e.lanPort.enqueue(probePacket(e.local, ip, 1, nonce[:]))
		}
	}
}

// Keep packet authorization closed during replacement. IpcSet can wait on a
// peer's receive goroutine, so it must run without the packet path lock.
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
	var subnets []subnetRoute
	if err == nil {
		subnets, err = parseSubnetRoutes(config, pins)
	}
	if err != nil {
		e.forwarding, e.lease = false, 0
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
	e.peers, e.lease, e.lanConfig = nil, 0, ""
	e.mu.Unlock()

	if err := e.lan.IpcSet(config); err != nil {
		return err
	}
	peers := make(map[uint32]*lanPeer)
	for _, text := range strings.Fields(addresses) {
		if ip, err := netip.ParseAddr(text); err == nil && ip.Is4() {
			raw := ip.As4()
			peers[binary.BigEndian.Uint32(raw[:])] = &lanPeer{address: ip}
		}
	}
	e.mu.Lock()
	if beforeDeadline(e.elapsed(), deadline) {
		e.peers, e.pinned, e.subnets, e.lease = peers, pins, subnets, deadline
	}
	e.lanConfig, e.relayConfig = config, relay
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
