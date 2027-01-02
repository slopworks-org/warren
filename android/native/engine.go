package main

import (
	"cmp"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// A LAN entry is installed exclusively from the hub's live control config.
type lanPeer struct {
	address       netip.Addr
	probe         probe
	discoverUntil time.Duration
	lastTraffic   time.Duration
	nextProbe     time.Duration
}

func (p *lanPeer) wantsProbing(now, activeTTL time.Duration) bool {
	return beforeDeadline(now, p.discoverUntil) || (p.lastTraffic > 0 && beforeDeadline(now, p.lastTraffic+activeTTL))
}

func (p *lanPeer) probeInterval(now time.Duration, interactive bool) time.Duration {
	if !interactive && p.probe.alive(now) {
		return screenOffProbeInterval
	}
	return probeInterval
}

type subnetRoute struct {
	net, mask, gw uint32
	bits          uint8
}

type tunSlot struct {
	dev     tun.Device
	retired atomic.Bool
}

type engine struct {
	tunMu            sync.Mutex
	tunClosed        bool
	activeTun        atomic.Pointer[tunSlot]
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
	configMu         sync.Mutex
	mu               sync.Mutex
	forwarding       bool
	screenOff        bool
	peers            map[uint32]*lanPeer
	lease            time.Duration
	lanConfig        string
	hubCIDRs         []netip.Prefix
	exitGW           uint32
	exitSelected     bool
	wake             chan struct{}
	shutdown         chan struct{}
	work             sync.WaitGroup
	metrics          engineMetrics
}

func newEngine(in tun.Device, local, control uint32, port uint16, elapsed func() time.Duration) (*engine, error) {
	e := &engine{
		local: local, control: control, controlPort: port, elapsed: elapsed,
		wake:     make(chan struct{}, 1),
		shutdown: make(chan struct{}),
	}
	initialSlot := &tunSlot{dev: in}
	e.activeTun.Store(initialSlot)
	e.hubPort, e.lanPort = newPortWriter(e.writeTun), newPortWriter(e.writeTun)
	e.dns = newDNSResolver(e)
	e.hubPort.fromPeer, e.hubPort.toPeer = e.receiveHub, e.transmitHub
	e.lanPort.fromPeer, e.lanPort.toPeer = e.receiveLAN, e.transmitLAN
	e.lanPort.toPeerPacket = e.transmitLANPacket
	e.hubPort.onDrop = func() {
		e.metrics.hubQueueDrop.Add(1)
		if e.metrics.rlHubQueue.allow(time.Second) {
			diagLogf("W", "engine", "hub port queue full (dropped=%d)", e.metrics.hubQueueDrop.Load())
		}
	}
	e.lanPort.onDrop = func() {
		e.metrics.lanQueueDrop.Add(1)
		if e.metrics.rlLanQueue.allow(time.Second) {
			diagLogf("W", "engine", "lan port queue full (dropped=%d)", e.metrics.lanQueueDrop.Load())
		}
	}
	onTxErr := func(err error) {
		total := e.metrics.tunTxErrs.Add(1)
		if e.metrics.rlTunTxErr.allow(time.Second) {
			diagLogf("W", "engine", "tun write error (total=%d): %v", total, err)
		}
	}
	e.hubPort.onTxErr = onTxErr
	e.lanPort.onTxErr = onTxErr
	makeDevice := func(tag string, port *packetPort, bind conn.Bind) *device.Device {
		dev := device.NewDevice(port, bind, newWGLogger(tag))
		dev.DisableSomeRoamingForBrokenMobileSemantics()
		return dev
	}
	e.relay = &relayBind{Bind: conn.NewStdNetBind(), mu: &e.mu, ip: local, elapsed: elapsed, authorized: e.authorized, interactive: e.isInteractiveLocked, onWake: e.signalWake, metrics: &e.metrics}
	e.hub, e.lan = makeDevice("wg-hub", e.hubPort, conn.NewStdNetBind()), makeDevice("wg-lan", e.lanPort, e.relay)
	for _, dev := range []*device.Device{e.hub, e.lan} {
		if err := dev.Up(); err != nil {
			diagLogf("E", "engine", "wireguard device up failed: %v", err)
			e.close()
			return nil, err
		}
	}
	diagLogf("I", "engine", "opened local=%s control=%s:%d", formatIPv4(local), formatIPv4(control), port)
	e.work.Add(1)
	go e.dispatch(initialSlot)
	return e, nil
}

func (e *engine) writeTun(bufs [][]byte, offset int) (int, error) {
	slot := e.activeTun.Load()
	if slot == nil {
		return 0, net.ErrClosed
	}
	n, err := slot.dev.Write(bufs, offset)
	if err != nil && slot.retired.Load() {
		if next := e.activeTun.Load(); next != nil && next != slot {
			return next.dev.Write(bufs, offset)
		}
	}
	return n, err
}

func (e *engine) swapTun(newTun tun.Device) error {
	if newTun == nil {
		return errors.New("nil tun device")
	}
	e.tunMu.Lock()
	if e.tunClosed {
		e.tunMu.Unlock()
		_ = newTun.Close()
		return net.ErrClosed
	}
	next := &tunSlot{dev: newTun}
	old := e.activeTun.Swap(next)
	if old != nil {
		old.retired.Store(true)
	}
	e.work.Add(1)
	go e.dispatch(next)
	e.tunMu.Unlock()

	if old != nil {
		_ = old.dev.Close()
	}
	diagLogf("I", "engine", "swapped tun device seamlessly")
	return nil
}

func (e *engine) signalWake() {
	if e == nil || e.wake == nil {
		return
	}
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

func (e *engine) isInteractiveLocked() bool {
	return !e.screenOff
}

func (e *engine) activeTTLLocked() time.Duration {
	if e.screenOff {
		return screenOffPeerActiveTTL
	}
	return peerActiveTTL
}

func (e *engine) setInteractive(interactive bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.screenOff == !interactive {
		return
	}
	e.screenOff = !interactive
	now := e.elapsed()
	if interactive {
		maxProved := now + probeTTL
		for ip, p := range e.peers {
			p.probe.clampProvedUntil(maxProved)
			if !e.pinned[ip] && p.wantsProbing(now, peerActiveTTL) {
				p.nextProbe = 0
			}
		}
		if e.relay != nil {
			for _, p := range e.relay.peers {
				p.configuredProbe.clampProvedUntil(maxProved)
				p.roamedProbe.clampProvedUntil(maxProved)
				for i := range p.candidates {
					p.candidates[i].probe.clampProvedUntil(maxProved)
				}
				if p.wantsProbing(now, peerActiveTTL) {
					p.nextProbe = 0
				}
			}
		}
	}
	e.signalWake()
}

func (e *engine) noteLanPeerTraffic(p *lanPeer, now time.Duration) {
	if p == nil || now <= 0 {
		return
	}
	activeTTL := e.activeTTLLocked()
	wasActive := p.wantsProbing(now, activeTTL)
	hadNextWake := p.nextProbe > now && p.wantsProbing(p.nextProbe, activeTTL)
	p.lastTraffic = now
	if !wasActive {
		if p.probe.provedUntil > 0 && !p.probe.alive(now) && !p.probe.pending(now) {
			p.probe.reset()
		}
		p.nextProbe = 0
		e.signalWake()
	} else if !hadNextWake {
		e.signalWake()
	}
}

func (e *engine) setForwarding(enabled bool) {
	shouldWake := false
	e.mu.Lock()
	prev := e.forwarding
	e.forwarding = enabled
	if !enabled {
		e.lease = 0
		if e.relay != nil {
			e.relay.clearRoaming()
		}
	} else if now := e.elapsed(); e.authorized(now) {
		if !prev {
			for _, p := range e.peers {
				p.discoverUntil = now + peerDiscoveryTTL
				p.nextProbe = 0
			}
			if e.relay != nil {
				for _, p := range e.relay.peers {
					p.discoverUntil = now + peerDiscoveryTTL
					p.nextProbe = 0
				}
			}
		}
		if e.relay != nil {
			e.relay.registerIfDue(now)
		}
		shouldWake = true
	}
	e.mu.Unlock()
	if shouldWake {
		e.signalWake()
	}
	if prev != enabled {
		diagLogf("I", "engine", "forwarding changed %t -> %t", prev, enabled)
	}
}

func (e *engine) setExit(gw uint32, selected bool) {
	e.mu.Lock()
	prevSelected, prevGW := e.exitSelected, e.exitGW
	if !selected {
		e.exitSelected, e.exitGW = false, 0
	} else {
		e.exitSelected, e.exitGW = true, gw
	}
	nextSelected, nextGW := e.exitSelected, e.exitGW
	e.mu.Unlock()
	if prevSelected != nextSelected || prevGW != nextGW {
		diagLogf("I", "engine", "exit changed selected=%t->%t gw=%s->%s",
			prevSelected, nextSelected, formatIPv4(prevGW), formatIPv4(nextGW))
	}
}

func (e *engine) setHubCIDRs(cidrs []netip.Prefix) {
	e.mu.Lock()
	e.hubCIDRs = slices.Clone(cidrs)
	e.mu.Unlock()
}

func (e *engine) isHubOverlay(ip uint32) bool {
	return ip == e.control || containsIPv4Prefix(e.hubCIDRs, ip)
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
	return parseSubnetRoutesWithExit(uapi, pins, 0)
}

func parseSubnetRoutesWithExit(uapi string, pins map[uint32]bool, exitGW uint32) ([]subnetRoute, error) {
	var routes []subnetRoute
	var hasGW bool
	var gwIP uint32
	var pending []netip.Prefix
	var exitDefaultSeen bool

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
			if bits == 0 && addr == 0 {
				if exitGW != 0 && gwIP == exitGW && !exitDefaultSeen {
					exitDefaultSeen = true
					continue
				}
				return errors.New("unexpected default route on non-exit peer")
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
	src := ipv4(packet, 12)
	_, isPinned := e.pinnedGateway(src)
	overlayOK := !e.exitSelected || e.isHubOverlay(src)
	allowed := !isPinned && overlayOK && ipv4(packet, 16) == e.local &&
		(e.forwarding || controlTCP(packet, 12, 0, e.control, e.controlPort))
	if allowed && e.forwarding {
		if now := e.elapsed(); e.authorized(now) {
			if p := e.peers[src]; p != nil && !e.pinned[src] {
				e.noteLanPeerTraffic(p, now)
			}
		}
	}
	e.mu.Unlock()
	if !allowed {
		e.metrics.hubRxDrop.Add(1)
		return false
	}
	e.metrics.hubRxPkts.Add(1)
	e.metrics.hubRxBytes.Add(uint64(len(packet)))
	return !e.dns.consumeTunnelReply(packet)
}

func (e *engine) transmitHub(packet []byte) bool {
	e.mu.Lock()
	dst := ipv4(packet, 16)
	_, isPinned := e.pinnedGateway(dst)
	overlayOK := !e.exitSelected || e.isHubOverlay(dst)
	allowed := !isPinned && overlayOK && (e.forwarding || controlTCP(packet, 16, 2, e.control, e.controlPort))
	e.mu.Unlock()
	if allowed {
		e.metrics.hubTxPkts.Add(1)
		e.metrics.hubTxBytes.Add(uint64(len(packet)))
	} else {
		e.metrics.hubTxDrop.Add(1)
	}
	return allowed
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
	if nativeDebug.Load() {
		diagLogf("I", "engine", "closing engine\n%s", e.metricsSnapshot(time.Now()))
	}
	e.tunMu.Lock()
	if e.tunClosed {
		e.tunMu.Unlock()
		return
	}
	e.tunClosed = true
	old := e.activeTun.Swap(nil)
	if old != nil {
		old.retired.Store(true)
	}
	e.tunMu.Unlock()

	close(e.shutdown)
	if old != nil {
		_ = old.dev.Close()
	}
	e.dns.v4Sock.close()
	e.dns.v6Sock.close()
	e.work.Wait()
	e.dns.wg.Wait()
	e.hub.Close()
	e.lan.Close()
	diagLogf("I", "engine", "closed")
}

func (e *engine) isTunnelDest(hubCIDRs, externalCIDRs []netip.Prefix, dstIP uint32, exitMode bool) bool {
	if exitMode {
		return true
	}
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
	if e.isHubOverlay(dstIP) {
		if !e.forwarding {
			return false
		}
		if p := e.peers[dstIP]; p != nil && !e.pinned[dstIP] {
			e.noteLanPeerTraffic(p, now)
		}
		e.hubPort.enqueue(packet)
		return true
	}
	if e.exitSelected {
		if e.exitGW != 0 && e.peers[e.exitGW] != nil && e.authorized(now) {
			e.lanPort.enqueue(packet)
			return true
		}
		e.metrics.exitDrop.Add(1)
		return false
	}
	if !e.forwarding {
		return false
	}
	if p := e.peers[dstIP]; p != nil && !e.pinned[dstIP] {
		e.noteLanPeerTraffic(p, now)
	}
	e.hubPort.enqueue(packet)
	return true
}

// Synthetic router address outside probePrefix (fd77:6172:7265:6e00::/96) used
// as source when rejecting IPv6 packets in IPv4-only exit-node mode.
var exitIPv6RouterAddr = [16]byte{0xfd, 0x77, 0x61, 0x72, 0x72, 0x65, 0x6e, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 1}

func isZero16(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// buildICMPv6AdminProhibited constructs an RFC 4443 ICMPv6 Destination
// Unreachable (Type 1, Code 1) reply so dual-stack apps immediately fall back
// to IPv4 when exit mode blackholes IPv6.
func buildICMPv6AdminProhibited(orig []byte) []byte {
	if len(orig) < 40 || orig[0]>>4 != 6 {
		return nil
	}
	if orig[24] == 0xff || orig[8] == 0xff || isZero16(orig[8:24]) {
		return nil
	}
	if orig[6] == 58 && len(orig) >= 41 && orig[40] < 128 {
		return nil
	}
	const maxQuoted = 1280 - 40 - 8
	quotedLen := min(len(orig), maxQuoted)
	icmpLen := 8 + quotedLen
	pkt := make([]byte, 40+icmpLen)
	pkt[0], pkt[6], pkt[7] = 0x60, 58, 64
	binary.BigEndian.PutUint16(pkt[4:6], uint16(icmpLen))
	copy(pkt[8:24], exitIPv6RouterAddr[:])
	copy(pkt[24:40], orig[8:24])
	pkt[40] = 1 // Destination Unreachable
	pkt[41] = 1 // Administratively Prohibited
	copy(pkt[48:], orig[:quotedLen])
	binary.BigEndian.PutUint16(pkt[42:44], rfc1071(uint32(icmpLen)+58, pkt[8:]))
	return pkt
}

func (e *engine) dispatch(slot *tunSlot) {
	defer e.work.Done()
	buf := make([]byte, packetBufSize)
	packets, sizes := [][]byte{buf}, []int{0}
	for {
		n, err := slot.dev.Read(packets, sizes, 0)
		if err != nil {
			if !slot.retired.Load() {
				e.metrics.tunRxErrs.Add(1)
				select {
				case <-e.shutdown:
				default:
					diagLogf("W", "engine", "tun read error: %v", err)
				}
			}
			return
		}
		if n != 1 || sizes[0] < 20 {
			e.metrics.tunDropSrc.Add(1)
			continue
		}
		raw := buf[:sizes[0]]
		if raw[0]>>4 == 6 {
			e.mu.Lock()
			exitSelected := e.exitSelected
			e.mu.Unlock()
			if exitSelected {
				e.metrics.tunRxPkts.Add(1)
				e.metrics.tunRxBytes.Add(uint64(len(raw)))
				e.metrics.exitDrop.Add(1)
				if reply := buildICMPv6AdminProhibited(raw); reply != nil {
					out := make([]byte, dnsTunWriteOffset+len(reply))
					copy(out[dnsTunWriteOffset:], reply)
					_, _ = e.writeTun([][]byte{out}, dnsTunWriteOffset)
				}
				continue
			}
			e.metrics.tunDropSrc.Add(1)
			continue
		}
		if ipv4(raw, 12) != e.local {
			e.metrics.tunDropSrc.Add(1)
			continue
		}
		e.metrics.tunRxPkts.Add(1)
		e.metrics.tunRxBytes.Add(uint64(len(raw)))
		if e.dns.intercept(raw) {
			continue
		}
		e.mu.Lock()
		dst := ipv4(raw, 16)
		now := e.elapsed()
		if _, isPinned := e.pinnedGateway(dst); isPinned || e.direct(dst, now) {
			e.lanPort.enqueueCopy(raw)
		} else if e.isHubOverlay(dst) {
			if e.forwarding || controlTCP(raw, 16, 2, e.control, e.controlPort) {
				if e.forwarding {
					if p := e.peers[dst]; p != nil && !e.pinned[dst] {
						e.noteLanPeerTraffic(p, now)
					}
				}
				e.hubPort.enqueueCopy(raw)
			}
		} else if e.exitSelected {
			if e.exitGW != 0 && e.peers[e.exitGW] != nil && e.authorized(now) {
				e.lanPort.enqueueCopy(raw)
			} else {
				e.metrics.exitDrop.Add(1)
			}
		} else if e.forwarding || controlTCP(raw, 16, 2, e.control, e.controlPort) {
			if e.forwarding {
				if p := e.peers[dst]; p != nil && !e.pinned[dst] {
					e.noteLanPeerTraffic(p, now)
				}
			}
			e.hubPort.enqueueCopy(raw)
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
	return e.transmitLANCore(queuedPacket{data: packet}, true) == txSend
}

func (e *engine) transmitLANPacket(qp queuedPacket) txVerdict {
	return e.transmitLANCore(qp, false)
}

func (e *engine) transmitLANCore(qp queuedPacket, cloneOnFallback bool) txVerdict {
	packet := qp.data
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.elapsed()
	if dst := ipv4(packet, 16); dst != 0 {
		if gw, ok := e.pinnedGateway(dst); ok {
			if e.authorized(now) && e.peers[gw] != nil {
				e.relay.notePeerTrafficByIP(gw, now)
				e.metrics.lanTxPkts.Add(1)
				e.metrics.lanTxBytes.Add(uint64(len(packet)))
				return txSend
			}
			e.metrics.lanTxDrop.Add(1)
			return txDrop
		}
		if e.direct(dst, now) {
			e.noteLanPeerTraffic(e.peers[dst], now)
			e.metrics.lanTxPkts.Add(1)
			e.metrics.lanTxBytes.Add(uint64(len(packet)))
			return txSend
		}
		if e.exitSelected && !e.isHubOverlay(dst) {
			if e.exitGW != 0 && e.peers[e.exitGW] != nil && e.authorized(now) {
				if e.pinned[e.exitGW] {
					e.relay.notePeerTrafficByIP(e.exitGW, now)
				} else {
					e.noteLanPeerTraffic(e.peers[e.exitGW], now)
				}
				e.metrics.lanTxPkts.Add(1)
				e.metrics.lanTxBytes.Add(uint64(len(packet)))
				e.metrics.exitTxPkts.Add(1)
				return txSend
			}
			e.metrics.lanTxDrop.Add(1)
			e.metrics.exitDrop.Add(1)
			return txDrop
		}
		if len(e.hubCIDRs) > 0 && !e.isHubOverlay(dst) {
			e.metrics.lanTxDrop.Add(1)
			return txDrop
		}
		// The packet may have waited in the queue across suspend or revocation.
		if e.forwarding {
			if e.authorized(now) {
				if p := e.peers[dst]; p != nil && !e.pinned[dst] {
					e.noteLanPeerTraffic(p, now)
				}
			}
			e.metrics.lanTxFallback.Add(1)
			if cloneOnFallback {
				e.hubPort.enqueueCopy(packet)
				return txDrop
			}
			e.hubPort.enqueuePacket(qp)
			return txRequeued
		}
		e.metrics.lanTxDrop.Add(1)
		return txDrop
	}
	// The only IPv6 packets enqueued on this port are internal probes.
	if len(packet) == probeSize && e.authorized(now) && e.peers[binary.BigEndian.Uint32(packet[36:])] != nil {
		return txSend
	}
	return txDrop
}

func (e *engine) receiveLAN(packet []byte) bool {
	e.mu.Lock()
	now := e.elapsed()
	if !e.authorized(now) {
		e.mu.Unlock()
		e.metrics.lanRxDrop.Add(1)
		return false
	}
	// WireGuard checked the decrypted packet against its peer's allowed IPs.
	// Our own round-trip proof only controls where we send traffic.
	if ipv4(packet, 16) == e.local {
		src := ipv4(packet, 12)
		gw, isPinned := e.pinnedGateway(src)
		if e.peers[src] != nil || (isPinned && e.peers[gw] != nil) {
			if isPinned {
				e.relay.notePeerTrafficByIP(gw, now)
			} else {
				e.noteLanPeerTraffic(e.peers[src], now)
			}
			e.mu.Unlock()
			e.metrics.lanRxPkts.Add(1)
			e.metrics.lanRxBytes.Add(uint64(len(packet)))
			return !e.dns.consumeTunnelReply(packet)
		}
		_, inSubnet := e.lookupSubnet(src)
		if e.exitSelected && e.exitGW != 0 && e.peers[e.exitGW] != nil &&
			!e.isHubOverlay(src) && src != e.local && src != e.control && !inSubnet && !e.pinned[src] {
			if e.pinned[e.exitGW] {
				e.relay.notePeerTrafficByIP(e.exitGW, now)
			} else {
				e.noteLanPeerTraffic(e.peers[e.exitGW], now)
			}
			e.mu.Unlock()
			e.metrics.lanRxPkts.Add(1)
			e.metrics.lanRxBytes.Add(uint64(len(packet)))
			e.metrics.exitRxPkts.Add(1)
			return !e.dns.consumeTunnelReply(packet)
		}
	}
	if validProbe(packet, e.local) {
		if src := binary.BigEndian.Uint32(packet[20:]); e.peers[src] != nil {
			switch packet[48] {
			case 1:
				e.lanPort.enqueue(probePacket(e.local, src, 2, packet[49:]))
			case 2:
				ttl := probeTTL
				if e.screenOff {
					ttl = screenOffProbeTTL
				}
				wasProved := now < e.peers[src].probe.provedUntil
				matched := e.peers[src].probe.responseWithTTL(now, ttl, packet[49:])
				e.metrics.probeResp.Add(1)
				if !wasProved && now < e.peers[src].probe.provedUntil {
					diagLogf("I", "probe", "lan peer %s direct proved", formatIPv4(src))
				}
				if matched && e.screenOff && e.peers[src].nextProbe < now+screenOffProbeInterval {
					e.peers[src].nextProbe = now + screenOffProbeInterval
					e.signalWake()
				}
			}
		}
	} else {
		e.metrics.lanRxDrop.Add(1)
	}
	e.mu.Unlock()
	return false
}

func (e *engine) nextWakeLocked(now time.Duration, afterStep bool) (time.Duration, bool) {
	if !e.authorized(now) {
		return 0, false
	}
	var earliest time.Duration
	hasEarliest := false
	consider := func(d time.Duration) {
		if !hasEarliest || d < earliest {
			earliest = d
			hasEarliest = true
		}
	}
	if e.relay != nil && e.relay.server != nil {
		d := e.relay.nextRegister
		if afterStep && d <= now {
			d = now + relayRegisterRetryInterval
		}
		consider(d)
	}
	interactive := e.isInteractiveLocked()
	activeTTL := e.activeTTLLocked()
	if e.relay != nil {
		for _, p := range e.relay.peers {
			if !p.wantsProbing(now, activeTTL) {
				continue
			}
			var d time.Duration
			if p.nextProbe <= now {
				if afterStep {
					d = now + p.probeInterval(now, interactive)
				} else {
					d = now
				}
			} else {
				if !p.wantsProbing(p.nextProbe, activeTTL) {
					continue
				}
				d = p.nextProbe
			}
			consider(d)
		}
	}
	for ip, p := range e.peers {
		if e.pinned[ip] || !p.wantsProbing(now, activeTTL) {
			continue
		}
		var d time.Duration
		if p.nextProbe <= now {
			if afterStep {
				d = now + p.probeInterval(now, interactive)
			} else {
				d = now
			}
		} else {
			if !p.wantsProbing(p.nextProbe, activeTTL) {
				continue
			}
			d = p.nextProbe
		}
		consider(d)
	}
	if !hasEarliest {
		return 0, false
	}
	if earliest <= now {
		return 0, true
	}
	return earliest - now, true
}

func (e *engine) stepProbes() (time.Duration, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.elapsed()
	if !e.authorized(now) {
		if e.relay != nil {
			e.relay.clearRoaming()
		}
		return 0, false
	}
	if e.relay != nil {
		e.relay.tickScheduled(now)
	}
	interactive := e.isInteractiveLocked()
	activeTTL := e.activeTTLLocked()
	for ip, p := range e.peers {
		if e.pinned[ip] {
			continue
		}
		if !p.wantsProbing(now, activeTTL) {
			if p.probe.provedUntil > 0 && !p.probe.alive(now) && !p.probe.pending(now) {
				p.probe.reset()
			}
			continue
		}
		if now < p.nextProbe {
			continue
		}
		nonce := p.probe.challenge(now)
		e.metrics.probeSent.Add(1)
		e.lanPort.enqueue(probePacket(e.local, ip, 1, nonce[:]))
		p.nextProbe = now + p.probeInterval(now, interactive)
	}
	return e.nextWakeLocked(now, true)
}

func (e *engine) probeLAN() {
	defer e.work.Done()
	// Separate the first probe among simultaneously starting clients.
	timer := time.NewTimer(500*time.Millisecond + rand.N(1500*time.Millisecond))
	defer timer.Stop()
	armed := true
	resetTimer := func(d time.Duration, ok bool) {
		if !timer.Stop() && armed {
			select {
			case <-timer.C:
			default:
			}
		}
		if ok {
			timer.Reset(d)
			armed = true
		} else {
			armed = false
		}
	}
	for {
		select {
		case <-e.shutdown:
			return
		case <-timer.C:
			armed = false
			resetTimer(e.stepProbes())
		case <-e.wake:
			resetTimer(e.stepProbes())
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
	if e.relay != nil {
		e.relay.tick(now)
	}
	interactive := e.isInteractiveLocked()
	activeTTL := e.activeTTLLocked()
	for ip, p := range e.peers {
		if e.pinned[ip] {
			continue
		}
		if !p.wantsProbing(now, activeTTL) {
			if p.probe.provedUntil > 0 && !p.probe.alive(now) && !p.probe.pending(now) {
				p.probe.reset()
			}
			continue
		}
		nonce := p.probe.challenge(now)
		e.metrics.probeSent.Add(1)
		e.lanPort.enqueue(probePacket(e.local, ip, 1, nonce[:]))
		p.nextProbe = now + p.probeInterval(now, interactive)
	}
}

// Keep packet authorization closed during replacement. IpcSet can wait on a
// peer's receive goroutine, so it must run without the packet path lock.
func (e *engine) configurePeers(config, addresses, relay string, deadline time.Duration) error {
	e.configMu.Lock()
	defer e.configMu.Unlock()
	e.mu.Lock()
	now := e.elapsed()
	if deadline != 0 && !beforeDeadline(now, deadline) {
		e.lease = 0
		if e.relay != nil {
			e.relay.clearRoaming()
		}
		e.mu.Unlock()
		diagLogf("W", "engine", "configurePeers skipped: expired deadline (now=%dms deadline=%dms)", now.Milliseconds(), deadline.Milliseconds())
		return nil
	}
	if deadline != 0 && config == e.lanConfig && relay == e.relayConfig && e.authorized(now) {
		e.lease = deadline
		e.mu.Unlock()
		diagLogf("D", "engine", "configurePeers lease renewed remaining=%dms", (deadline - now).Milliseconds())
		return nil
	}
	pins, err := e.relay.configure(relay, config)
	var subnets []subnetRoute
	if err == nil {
		exitGW := uint32(0)
		if e.exitSelected {
			exitGW = e.exitGW
		}
		subnets, err = parseSubnetRoutesWithExit(config, pins, exitGW)
	}
	if err != nil {
		e.forwarding, e.lease = false, 0
		if e.relay != nil {
			e.relay.clearRoaming()
		}
		e.mu.Unlock()
		diagLogf("E", "engine", "configurePeers failed: %v", err)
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
	wasAuthorized := e.authorized(now)
	oldPeers := e.peers
	e.peers, e.lease, e.lanConfig = nil, 0, ""
	e.relay.beginConfigure()
	e.mu.Unlock()

	if err := e.lan.IpcSet(config); err != nil {
		e.mu.Lock()
		e.relay.finishConfigure(e.elapsed())
		e.mu.Unlock()
		diagLogf("E", "engine", "configurePeers lan IpcSet failed: %v", err)
		return err
	}
	peers := make(map[uint32]*lanPeer)
	for _, text := range strings.Fields(addresses) {
		if ip, err := netip.ParseAddr(text); err == nil && ip.Is4() {
			raw := ip.As4()
			id := binary.BigEndian.Uint32(raw[:])
			lp := &lanPeer{address: ip}
			if wasAuthorized {
				if old := oldPeers[id]; old != nil {
					lp.lastTraffic = old.lastTraffic
				}
			}
			peers[id] = lp
		}
	}
	e.mu.Lock()
	leaseSet := false
	elapsedAfter := e.elapsed()
	if beforeDeadline(elapsedAfter, deadline) {
		for _, lp := range peers {
			lp.discoverUntil = elapsedAfter + peerDiscoveryTTL
		}
		e.peers, e.pinned, e.subnets, e.lease = peers, pins, subnets, deadline
		leaseSet = true
	}
	e.lanConfig, e.relayConfig = config, relay
	e.relay.finishConfigure(elapsedAfter)
	shouldWake := e.authorized(elapsedAfter)
	e.mu.Unlock()
	if shouldWake {
		e.signalWake()
	}
	diagLogf("I", "engine", "configurePeers applied peers=%d pinned=%d subnets=%d leaseSet=%t leaseMs=%d",
		len(peers), len(pins), len(subnets), leaseSet, (deadline - elapsedAfter).Milliseconds())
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
