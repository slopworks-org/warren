package main

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// Same envelope and direction labels as warren-proto::relay. Device IDs on
// this socket are overlay IPv4 addresses. WireGuard owns the inner packet.
const (
	relayHeader = 32
	maxWG       = 1440

	probeV1ReqKind  = 1
	probeV1RespKind = 2
	probeV2ReqKind  = 3
	probeV2RespKind = 4

	probeV1Len     = 17
	probeV2ReqLen  = 37
	probeV2RespLen = 21

	maxCandidates        = 4
	roamedGrace          = 8 * time.Second
	candidateTTL         = 10 * time.Second
	candidateProbeWindow = 2 * time.Second

	wgInitiationLen = 148
	wgResponseLen   = 92
	pendingInitTTL  = 5 * time.Second

	relayRegisterRetryInterval = 5 * time.Second
	relayRegisterInterval      = 25 * time.Second
	relayRegisterIdleInterval  = 45 * time.Second
)

func isWireGuardInitiation(p []byte) bool {
	return len(p) == wgInitiationLen && binary.LittleEndian.Uint32(p) == 1
}

func isWireGuardResponse(p []byte) bool {
	return len(p) == wgResponseLen && binary.LittleEndian.Uint32(p) == 2
}

func isWireGuardDataTraffic(p []byte) bool {
	return len(p) > 32 && len(p) <= maxWG && binary.LittleEndian.Uint32(p) == 4
}

func wireguardPacket(p []byte) bool {
	if len(p) < 4 || len(p) > maxWG {
		return false
	}
	switch binary.LittleEndian.Uint32(p) {
	case 1:
		return len(p) == wgInitiationLen
	case 2:
		return len(p) == wgResponseLen
	case 3:
		return len(p) == 64
	case 4:
		return len(p) >= 32
	default:
		return false
	}
}

var (
	relayLabelUp   = []byte("warren-relay-v1/up")
	relayLabelDown = []byte("warren-relay-v1/down")
)

type relayTxFrame struct {
	buf  [relayHeader + maxWG]byte
	bufs [1][]byte
}

var relayFramePool = sync.Pool{
	New: func() any {
		return new(relayTxFrame)
	},
}

func computeRelayTag(mac hash.Hash, sumBuf []byte, down bool, frame []byte) []byte {
	mac.Reset()
	if down {
		mac.Write(relayLabelDown)
	} else {
		mac.Write(relayLabelUp)
	}
	mac.Write(frame[:16])
	mac.Write(frame[relayHeader:])
	return mac.Sum(sumBuf[:0])[:16]
}

func relayTag(key []byte, down bool, frame []byte) []byte {
	return computeRelayTag(hmac.New(sha256.New, key), nil, down, frame)
}

func sealRelayInto(dst []byte, mac hash.Hash, sumBuf []byte, down bool, src, dstIP uint32, seq uint64, packet []byte) []byte {
	frame := dst[:relayHeader+len(packet)]
	binary.BigEndian.PutUint32(frame, src)
	binary.BigEndian.PutUint32(frame[4:], dstIP)
	binary.BigEndian.PutUint64(frame[8:], seq)
	copy(frame[relayHeader:], packet)
	copy(frame[16:32], computeRelayTag(mac, sumBuf, down, frame))
	return frame
}

func sealRelay(key []byte, down bool, src, dst uint32, seq uint64, packet []byte) []byte {
	frame := make([]byte, relayHeader+len(packet))
	return sealRelayInto(frame, hmac.New(sha256.New, key), nil, down, src, dst, seq, packet)
}

type replayWindow struct{ high, bits uint64 }

func (w *replayWindow) accept(seq uint64) bool {
	if seq == 0 {
		return false
	}
	if seq > w.high {
		w.bits <<= seq - w.high
		w.high = seq
	}
	mask := uint64(1) << (w.high - seq)
	if mask == 0 || w.bits&mask != 0 {
		return false
	}
	w.bits |= mask
	return true
}

// WireGuard caches this logical endpoint even when the underlying route changes.
type meshEndpoint struct {
	conn.Endpoint
	ip uint32
}

type probeVersion uint8

const (
	probeVerUnknown probeVersion = iota
	probeVerV1
	probeVerV2
)

type candidateEntry struct {
	ep        conn.Endpoint
	ap        netip.AddrPort
	seen      time.Duration
	probe     probe
	lastProbe time.Duration
}

func (c *candidateEntry) fresh(now time.Duration) bool {
	return c.ep != nil && c.seen > 0 && now >= c.seen && now-c.seen < candidateTTL
}

type transportPeer struct {
	endpoint *meshEndpoint
	shared   [32]byte

	configured      conn.Endpoint
	configuredAP    netip.AddrPort
	configuredProbe probe
	configuredVer   probeVersion
	configuredAltV1 bool

	roamed      conn.Endpoint
	roamedAP    netip.AddrPort
	roamedProbe probe

	candidates []candidateEntry

	discoverUntil time.Duration
	lastTraffic   time.Duration
	nextProbe     time.Duration
}

func (p *transportPeer) setConfigured(ep conn.Endpoint) {
	p.configured = ep
	p.configuredAP, _ = endpointAddrPort(ep)
}

func (p *transportPeer) setRoamed(ep conn.Endpoint, ap netip.AddrPort) {
	p.roamed = ep
	p.roamedAP = ap
}

func (p *transportPeer) clearRoamed() {
	p.roamed = nil
	p.roamedAP = netip.AddrPort{}
	p.roamedProbe.reset()
}

func (p *transportPeer) inDiscovery(now time.Duration) bool {
	return beforeDeadline(now, p.discoverUntil)
}

func (p *transportPeer) trafficActive(now, activeTTL time.Duration) bool {
	return p.lastTraffic > 0 && beforeDeadline(now, p.lastTraffic+activeTTL)
}

func (p *transportPeer) hasFreshCandidates(now time.Duration) bool {
	for i := range p.candidates {
		if p.candidates[i].fresh(now) {
			return true
		}
	}
	return false
}

func (p *transportPeer) hasProbeTarget(now time.Duration) bool {
	return p.configured != nil || p.roamed != nil || p.hasFreshCandidates(now)
}

func (p *transportPeer) wantsProbing(now, activeTTL time.Duration) bool {
	return p.hasProbeTarget(now) && (p.inDiscovery(now) || p.trafficActive(now, activeTTL) || p.hasFreshCandidates(now))
}

func (p *transportPeer) probeInterval(now time.Duration, interactive bool) time.Duration {
	if !interactive && p.activeDirect(now) != nil && !p.hasFreshCandidates(now) {
		return screenOffProbeInterval
	}
	return probeInterval
}

func (p *transportPeer) activeDirect(now time.Duration) conn.Endpoint {
	if p.configured != nil && p.configuredProbe.alive(now) {
		return p.configured
	}
	if p.roamed != nil && p.roamedProbe.alive(now) {
		return p.roamed
	}
	return nil
}

func (p *transportPeer) roamedInGrace(now time.Duration) bool {
	return p.roamed != nil && p.roamedProbe.provedUntil > 0 && beforeDeadline(now, p.roamedProbe.provedUntil+roamedGrace)
}

func (p *transportPeer) pruneCandidates(now time.Duration) {
	n := 0
	for i := range p.candidates {
		if p.candidates[i].fresh(now) {
			if n != i {
				p.candidates[n] = p.candidates[i]
			}
			n++
		}
	}
	clear(p.candidates[n:])
	p.candidates = p.candidates[:n]
}

func (p *transportPeer) clearRoaming() {
	p.configuredProbe.reset()
	p.configuredVer = probeVerUnknown
	p.configuredAltV1 = false
	p.clearRoamed()
	p.candidates = nil
	p.nextProbe = 0
}

func endpointAddrPort(ep conn.Endpoint) (netip.AddrPort, bool) {
	if ep == nil {
		return netip.AddrPort{}, false
	}
	if se, ok := ep.(*conn.StdNetEndpoint); ok {
		if se == nil || !se.AddrPort.IsValid() {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(se.AddrPort.Addr().Unmap(), se.AddrPort.Port()), true
	}
	ap, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func endpointKey(ep conn.Endpoint) string {
	if ep == nil {
		return ""
	}
	if se, ok := ep.(*conn.StdNetEndpoint); ok && se == nil {
		return ""
	}
	if ap, ok := endpointAddrPort(ep); ok {
		return ap.String()
	}
	return ep.DstToString()
}

func isLanEndpoint(ep conn.Endpoint) bool {
	if ep == nil {
		return false
	}
	ip := ep.DstIP().Unmap()
	return ip.Is4() && ip.IsPrivate()
}

type pendingInitiation struct {
	pkt  [wgInitiationLen]byte
	sent time.Duration
}

type relayBind struct {
	conn.Bind
	// Shared with the engine so packet I/O and policy replacement see the same lease.
	mu            *sync.Mutex
	ip            uint32
	elapsed       func() time.Duration
	authorized    func(time.Duration) bool
	interactive   func() bool
	server        conn.Endpoint
	serverAP      netip.AddrPort
	key           [32]byte
	relayMAC      hash.Hash
	relayMACKey   [32]byte
	relayMACReady bool
	relayTagBuf   [sha256.Size]byte
	seq           uint64
	window        replayWindow
	confirmed     bool
	rebindRetries int
	onWake        func()
	nextRegister  time.Duration
	pendingInit   map[uint32]pendingInitiation
	configuring   bool
	stagedInit    map[uint32][wgInitiationLen]byte
	peers         map[uint32]*transportPeer
	direct        map[netip.AddrPort]*transportPeer
	legacy        map[netip.AddrPort]bool
	metrics       *engineMetrics
}

func (b *relayBind) ensureRelayMAC() hash.Hash {
	if !b.relayMACReady || b.relayMACKey != b.key {
		b.relayMAC = hmac.New(sha256.New, b.key[:])
		b.relayMACKey = b.key
		b.relayMACReady = true
	}
	return b.relayMAC
}

func (b *relayBind) relayTag(down bool, frame []byte) []byte {
	return computeRelayTag(b.ensureRelayMAC(), b.relayTagBuf[:0], down, frame)
}

func (b *relayBind) sealRelayInto(dst []byte, down bool, src, dstIP uint32, seq uint64, packet []byte) []byte {
	return sealRelayInto(dst, b.ensureRelayMAC(), b.relayTagBuf[:0], down, src, dstIP, seq, packet)
}

func (b *relayBind) signalWake() {
	if b.onWake != nil {
		b.onWake()
	}
}

func (b *relayBind) steadyRegisterInterval() time.Duration {
	if len(b.peers) == 0 {
		return relayRegisterIdleInterval
	}
	return relayRegisterInterval
}

func (b *relayBind) currentRegisterInterval() time.Duration {
	if !b.confirmed || b.rebindRetries > 0 {
		return relayRegisterRetryInterval
	}
	return b.steadyRegisterInterval()
}

func (b *relayBind) isInteractive() bool {
	return b.interactive == nil || b.interactive()
}

func (b *relayBind) activeTTL() time.Duration {
	if b.isInteractive() {
		return peerActiveTTL
	}
	return screenOffPeerActiveTTL
}

func (b *relayBind) directProbeTTL() time.Duration {
	if b.isInteractive() {
		return probeTTL
	}
	return screenOffProbeTTL
}

func (b *relayBind) backoffAfterProof(p *transportPeer, now time.Duration) {
	if !b.isInteractive() && p.activeDirect(now) != nil && !p.hasFreshCandidates(now) {
		if p.nextProbe < now+screenOffProbeInterval {
			p.nextProbe = now + screenOffProbeInterval
			b.signalWake()
		}
	}
}

func (b *relayBind) notePeerTraffic(p *transportPeer, now time.Duration) {
	if p == nil || now <= 0 {
		return
	}
	activeTTL := b.activeTTL()
	wasActive := p.wantsProbing(now, activeTTL)
	hadNextWake := p.nextProbe > now && p.wantsProbing(p.nextProbe, activeTTL)
	p.lastTraffic = now
	if !wasActive {
		if p.roamed != nil && !p.roamedProbe.alive(now) && !p.roamedInGrace(now) {
			p.clearRoamed()
		}
		if p.configured != nil && !p.configuredProbe.alive(now) && !p.configuredProbe.pending(now) {
			p.configuredProbe.reset()
		}
		if !p.hasProbeTarget(now) {
			return
		}
		p.nextProbe = 0
		b.signalWake()
	} else if !hadNextWake && p.hasProbeTarget(now) {
		b.signalWake()
	}
}

func (b *relayBind) notePeerTrafficByIP(ip uint32, now time.Duration) {
	if b == nil {
		return
	}
	b.notePeerTraffic(b.peers[ip], now)
}

func (b *relayBind) clearRoaming() {
	for _, p := range b.peers {
		p.clearRoaming()
	}
	b.pendingInit = nil
	b.nextRegister = 0
	if b.confirmed {
		b.rebindRetries = 2
	}
	if !b.configuring {
		b.stagedInit = nil
	}
}

func (b *relayBind) beginConfigure() {
	b.configuring = true
	b.stagedInit = nil
}

func (b *relayBind) registerIfDue(now time.Duration) {
	if b.server == nil || !b.authorized(now) || now < b.nextRegister {
		return
	}
	if err := b.sendRelay(0, nil); err == nil {
		// Decrement before reading the interval so a rebind budget of 2
		// sends an immediate register plus one fast 5s retry, then backs off.
		if b.confirmed && b.rebindRetries > 0 {
			b.rebindRetries--
		}
		interval := b.currentRegisterInterval()
		diagLogf("D", "relay", "register sent to %s next=%ds confirmed=%t retries=%d",
			b.server.DstToString(), int(interval/time.Second), b.confirmed, b.rebindRetries)
		b.nextRegister = now + interval
	}
}

func (b *relayBind) recordPendingInit(peerIP uint32, packet []byte, now time.Duration) {
	if b.server == nil || !isWireGuardInitiation(packet) {
		return
	}
	entry := pendingInitiation{sent: now}
	copy(entry.pkt[:], packet)
	if b.pendingInit == nil {
		b.pendingInit = make(map[uint32]pendingInitiation)
	}
	b.pendingInit[peerIP] = entry
}

func (b *relayBind) flushPendingInits(now time.Duration) {
	if len(b.pendingInit) == 0 || b.server == nil || !b.authorized(now) {
		return
	}
	for ip, entry := range b.pendingInit {
		delete(b.pendingInit, ip)
		if now < entry.sent || now-entry.sent >= pendingInitTTL {
			continue
		}
		if p := b.peers[ip]; p == nil || p.activeDirect(now) != nil {
			continue
		}
		if err := b.sendRelay(ip, entry.pkt[:]); err == nil {
			diagLogf("D", "relay", "replayed handshake initiation to %s after challenge", formatIPv4(ip))
		}
	}
}

func (b *relayBind) finishConfigure(now time.Duration) {
	b.configuring = false
	staged := b.stagedInit
	b.stagedInit = nil
	if !b.authorized(now) {
		b.clearRoaming()
		return
	}
	b.registerIfDue(now)
	for ip, raw := range staged {
		p := b.peers[ip]
		if p == nil {
			continue
		}
		if target := p.activeDirect(now); target != nil {
			err := b.Bind.Send([][]byte{raw[:]}, target)
			if b.metrics != nil {
				if err != nil {
					b.metrics.directSendErr.Add(1)
					if b.metrics.rlDirectSend.allow(time.Second) {
						diagLogf("W", "relay", "direct send to %s (%s) failed: %v", formatIPv4(ip), target.DstToString(), err)
					}
				} else {
					b.metrics.directTxPkts.Add(1)
				}
			}
		} else if b.server != nil {
			b.recordPendingInit(ip, raw[:], now)
			_ = b.sendRelay(ip, raw[:])
		}
	}
}

func (b *relayBind) ParseEndpoint(text string) (conn.Endpoint, error) {
	addr, ok := strings.CutPrefix(text, "e2ee/")
	if !ok {
		return b.Bind.ParseEndpoint(text)
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is4() {
		return nil, errors.New("invalid peer overlay address")
	}
	ep, err := b.Bind.ParseEndpoint(netip.AddrPortFrom(ip, 1).String())
	if err != nil {
		return nil, err
	}
	raw := ip.As4()
	return &meshEndpoint{ep, binary.BigEndian.Uint32(raw[:])}, nil
}

// First line: resolved relay endpoint and key. Remaining lines: overlay
// address, optional direct endpoint (LAN or WAN), and peer public key.
func (b *relayBind) configure(spec, uapi string) (map[uint32]bool, error) {
	pins := make(map[uint32]bool)
	peers := make(map[uint32]*transportPeer)
	direct := make(map[netip.AddrPort]*transportPeer)
	legacy := make(map[netip.AddrPort]bool)
	for line := range strings.SplitSeq(uapi, "\n") {
		if addr, ok := strings.CutPrefix(line, "endpoint="); ok && !strings.HasPrefix(addr, "e2ee/") {
			ep, err := b.Bind.ParseEndpoint(addr)
			if err != nil {
				return nil, err
			}
			if ap, ok := endpointAddrPort(ep); ok {
				legacy[ap] = true
			}
		}
	}
	if spec == "" {
		b.server, b.serverAP, b.peers, b.direct, b.legacy = nil, netip.AddrPort{}, peers, direct, legacy
		b.relayMAC, b.relayMACKey, b.relayMACReady = nil, [32]byte{}, false
		b.confirmed, b.rebindRetries, b.nextRegister, b.pendingInit = false, 0, 0, nil
		return pins, nil
	}
	lines := strings.Split(strings.TrimSpace(spec), "\n")
	head := strings.Fields(lines[0])
	if len(head) != 2 {
		return nil, errors.New("invalid relay configuration")
	}
	server, err := b.Bind.ParseEndpoint(head[0])
	if err != nil {
		return nil, err
	}
	serverAP, _ := endpointAddrPort(server)
	key, err := hex.DecodeString(head[1])
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid relay key")
	}
	now := b.elapsed()
	authorized := b.authorized(now)
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, errors.New("invalid encrypted peer")
		}
		ep, err := b.ParseEndpoint("e2ee/" + f[0])
		if err != nil {
			return nil, err
		}
		virt := ep.(*meshEndpoint)
		shared, err := directKey(uapi, f[2])
		if err != nil {
			return nil, err
		}
		p := &transportPeer{endpoint: virt, shared: shared}
		if f[1] != "-" {
			cfgEP, err := b.Bind.ParseEndpoint(f[1])
			if err != nil {
				return nil, err
			}
			p.setConfigured(cfgEP)
		}
		if old := b.peers[virt.ip]; old != nil && old.shared == p.shared && authorized {
			p.lastTraffic = old.lastTraffic
			if (old.configured == nil && p.configured == nil) || (old.configuredAP.IsValid() && p.configuredAP.IsValid() && old.configuredAP == p.configuredAP) {
				p.discoverUntil = old.discoverUntil
				p.nextProbe = old.nextProbe
				if p.configured != nil {
					p.configuredProbe = old.configuredProbe
					p.configuredVer = old.configuredVer
					p.configuredAltV1 = old.configuredAltV1
				}
			} else {
				p.discoverUntil = now + peerDiscoveryTTL
				p.nextProbe = 0
			}
			if old.roamed != nil {
				if p.configured == nil || !old.roamedAP.IsValid() || !p.configuredAP.IsValid() || old.roamedAP != p.configuredAP {
					p.setRoamed(old.roamed, old.roamedAP)
					p.roamedProbe = old.roamedProbe
				} else if !p.configuredProbe.alive(now) && old.roamedProbe.alive(now) {
					p.configuredProbe = old.roamedProbe
					p.configuredVer = probeVerV2
				}
			}
			for _, c := range old.candidates {
				if !c.fresh(now) {
					continue
				}
				if (p.configured != nil && p.configuredAP.IsValid() && c.ap == p.configuredAP) || (p.roamed != nil && p.roamedAP.IsValid() && c.ap == p.roamedAP) {
					continue
				}
				if len(p.candidates) < maxCandidates {
					p.candidates = append(p.candidates, c)
				}
			}
		} else {
			p.discoverUntil = now + peerDiscoveryTTL
			p.nextProbe = 0
		}
		if p.configured != nil && p.configuredAP.IsValid() {
			direct[p.configuredAP] = p
		}
		pins[virt.ip], peers[virt.ip] = true, p
	}
	serverChanged := b.server == nil || !b.serverAP.IsValid() || b.serverAP != serverAP
	keyChanged := b.key != [32]byte(key)
	if keyChanged {
		b.key, b.seq, b.window = [32]byte(key), 0, replayWindow{}
		b.relayMAC = hmac.New(sha256.New, b.key[:])
		b.relayMACKey = b.key
		b.relayMACReady = true
	}
	b.server, b.serverAP, b.peers, b.direct, b.legacy, b.pendingInit = server, serverAP, peers, direct, legacy, nil
	if serverChanged || keyChanged {
		b.confirmed = false
		b.rebindRetries = 0
		b.nextRegister = 0
	} else if !authorized {
		b.nextRegister = 0
		if b.confirmed {
			b.rebindRetries = 2
		}
	} else if !b.confirmed {
		b.nextRegister = 0
	} else {
		steady := now + b.steadyRegisterInterval()
		if b.nextRegister > steady {
			b.nextRegister = steady
		}
	}
	diagLogf("I", "relay", "configured server=%s peers=%d direct=%d legacy=%d keyRotated=%t",
		server.DstToString(), len(peers), len(direct), len(legacy), keyChanged)
	return pins, nil
}

// Key possession distinguishes the configured peer from an unrelated device
// or a UDP echo service at a reused private LAN address.
func directKey(uapi, peerKey string) ([32]byte, error) {
	var shared [32]byte
	private, _, _ := strings.Cut(strings.TrimPrefix(uapi, "private_key="), "\n")
	sk, err := hex.DecodeString(private)
	if err != nil {
		return shared, err
	}
	pk, err := hex.DecodeString(peerKey)
	if err != nil {
		return shared, err
	}
	local, err := ecdh.X25519().NewPrivateKey(sk)
	if err != nil {
		return shared, err
	}
	remote, err := ecdh.X25519().NewPublicKey(pk)
	if err != nil {
		return shared, err
	}
	secret, err := local.ECDH(remote)
	if err == nil {
		copy(shared[:], secret)
	}
	return shared, err
}

func directProof(key [32]byte, challenger, responder uint32, nonce []byte) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("warren-direct-proof-v1"))
	var ids [8]byte
	binary.BigEndian.PutUint32(ids[:], challenger)
	binary.BigEndian.PutUint32(ids[4:], responder)
	mac.Write(ids[:])
	mac.Write(nonce)
	return mac.Sum(nil)[:16]
}

func directRequestMAC(key [32]byte, challenger, responder uint32, nonce []byte) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("warren-direct-req-v2"))
	var ids [8]byte
	binary.BigEndian.PutUint32(ids[:], challenger)
	binary.BigEndian.PutUint32(ids[4:], responder)
	mac.Write(ids[:])
	mac.Write(nonce)
	return mac.Sum(nil)[:16]
}

func buildProbeV1Request(nonce [16]byte) []byte {
	pkt := make([]byte, probeV1Len)
	pkt[0] = probeV1ReqKind
	copy(pkt[1:], nonce[:])
	return pkt
}

func buildProbeV1Reply(shared [32]byte, challenger, responder uint32, nonce []byte) []byte {
	pkt := make([]byte, probeV1Len)
	pkt[0] = probeV1RespKind
	copy(pkt[1:], directProof(shared, challenger, responder, nonce))
	return pkt
}

func buildProbeV2Request(shared [32]byte, challenger, responder uint32, nonce [16]byte) []byte {
	pkt := make([]byte, probeV2ReqLen)
	pkt[0] = probeV2ReqKind
	binary.BigEndian.PutUint32(pkt[1:5], challenger)
	copy(pkt[5:21], nonce[:])
	copy(pkt[21:37], directRequestMAC(shared, challenger, responder, nonce[:]))
	return pkt
}

func buildProbeV2Reply(shared [32]byte, challenger, responder uint32, nonce []byte) []byte {
	pkt := make([]byte, probeV2RespLen)
	pkt[0] = probeV2RespKind
	binary.BigEndian.PutUint32(pkt[1:5], responder)
	copy(pkt[5:21], directProof(shared, challenger, responder, nonce))
	return pkt
}

func verifyDirectReply(pr *probe, now, ttl time.Duration, shared [32]byte, challenger, responder uint32, tag []byte) bool {
	if !pr.pending(now) {
		return false
	}
	if !hmac.Equal(tag, directProof(shared, challenger, responder, pr.nonce[:])) {
		return false
	}
	pr.provedUntil = now + ttl
	pr.pendingUntil = 0
	return true
}

func (b *relayBind) sendProbeV1(pr *probe, ep conn.Endpoint, now time.Duration) {
	nonce := pr.challenge(now)
	if b.metrics != nil {
		b.metrics.directProofSent.Add(1)
	}
	_ = b.Bind.Send([][]byte{buildProbeV1Request(nonce)}, ep)
}

func (b *relayBind) sendProbeV2(p *transportPeer, pr *probe, ep conn.Endpoint, now time.Duration) {
	nonce := pr.challenge(now)
	if b.metrics != nil {
		b.metrics.directProofSent.Add(1)
	}
	_ = b.Bind.Send([][]byte{buildProbeV2Request(p.shared, b.ip, p.endpoint.ip, nonce)}, ep)
}

func (b *relayBind) probeConfigured(p *transportPeer, now time.Duration) {
	if !isLanEndpoint(p.configured) {
		b.sendProbeV2(p, &p.configuredProbe, p.configured, now)
		return
	}
	if p.configuredProbe.alive(now) {
		if p.configuredVer == probeVerV1 {
			b.sendProbeV1(&p.configuredProbe, p.configured, now)
		} else {
			b.sendProbeV2(p, &p.configuredProbe, p.configured, now)
		}
		return
	}
	useV1 := p.configuredAltV1
	p.configuredAltV1 = !p.configuredAltV1
	if useV1 {
		b.sendProbeV1(&p.configuredProbe, p.configured, now)
	} else {
		b.sendProbeV2(p, &p.configuredProbe, p.configured, now)
	}
}

func (b *relayBind) sendSealedRelay(dst uint32, seq uint64, packet []byte) error {
	if len(packet) <= maxWG {
		tx := relayFramePool.Get().(*relayTxFrame)
		defer func() {
			tx.bufs[0] = nil
			relayFramePool.Put(tx)
		}()
		tx.bufs[0] = b.sealRelayInto(tx.buf[:], false, b.ip, dst, seq, packet)
		return b.Bind.Send(tx.bufs[:], b.server)
	}
	return b.Bind.Send([][]byte{sealRelay(b.key[:], false, b.ip, dst, seq, packet)}, b.server)
}

func (b *relayBind) sendRelay(dst uint32, packet []byte) error {
	if b.server == nil || b.seq == ^uint64(0) {
		return nil
	}
	b.seq++
	err := b.sendSealedRelay(dst, b.seq, packet)
	if err != nil {
		if b.metrics != nil {
			b.metrics.relaySendErr.Add(1)
			if b.metrics.rlRelaySend.allow(time.Second) {
				diagLogf("W", "relay", "send to %s dst=%s failed: %v", b.server.DstToString(), formatIPv4(dst), err)
			}
		}
		return err
	}
	if b.metrics != nil {
		if dst == 0 && len(packet) == 0 {
			b.metrics.relayRegSent.Add(1)
		} else if len(packet) > 0 {
			b.metrics.relayTxPkts.Add(1)
			b.metrics.relayTxBytes.Add(uint64(len(packet)))
		}
	}
	return nil
}

func (b *relayBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.elapsed()
	if !b.authorized(now) {
		if b.configuring {
			if peer, ok := ep.(*meshEndpoint); ok && b.peers[peer.ip] != nil {
				for _, packet := range bufs {
					if isWireGuardInitiation(packet) {
						var raw [wgInitiationLen]byte
						copy(raw[:], packet)
						if b.stagedInit == nil {
							b.stagedInit = make(map[uint32][wgInitiationLen]byte)
						}
						b.stagedInit[peer.ip] = raw
					}
				}
			}
			return nil
		}
		b.clearRoaming()
		return nil
	}
	peer, ok := ep.(*meshEndpoint)
	if !ok {
		if addr, ok := endpointAddrPort(ep); ok && b.legacy[addr] {
			return b.Bind.Send(bufs, ep)
		}
		return nil
	}
	p := b.peers[peer.ip]
	if p == nil {
		return nil
	}
	for _, packet := range bufs {
		if isWireGuardDataTraffic(packet) {
			b.notePeerTraffic(p, now)
			break
		}
	}
	if target := p.activeDirect(now); target != nil {
		delete(b.pendingInit, peer.ip)
		err := b.Bind.Send(bufs, target)
		if b.metrics != nil {
			if err != nil {
				b.metrics.directSendErr.Add(1)
				if b.metrics.rlDirectSend.allow(time.Second) {
					diagLogf("W", "relay", "direct send to %s (%s) failed: %v", formatIPv4(peer.ip), target.DstToString(), err)
				}
			} else {
				b.metrics.directTxPkts.Add(uint64(len(bufs)))
			}
		}
		return err
	}
	for _, packet := range bufs {
		if wireguardPacket(packet) {
			b.recordPendingInit(peer.ip, packet, now)
			if err := b.sendRelay(peer.ip, packet); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *relayBind) tick(now time.Duration) {
	b.tickPeers(now, false)
}

func (b *relayBind) tickScheduled(now time.Duration) {
	b.tickPeers(now, true)
}

func (b *relayBind) tickPeers(now time.Duration, scheduled bool) {
	if b.server == nil {
		return
	}
	if !b.authorized(now) {
		b.clearRoaming()
		return
	}
	b.registerIfDue(now)
	interactive := b.isInteractive()
	activeTTL := b.activeTTL()
	for _, p := range b.peers {
		p.pruneCandidates(now)
		roamedAlive := false
		if p.roamed != nil {
			roamedAlive = p.roamedProbe.alive(now)
			if !roamedAlive && !p.roamedInGrace(now) {
				p.clearRoamed()
			}
		}
		if !p.wantsProbing(now, activeTTL) {
			if p.configured != nil && p.configuredProbe.provedUntil > 0 && !p.configuredProbe.alive(now) && !p.configuredProbe.pending(now) {
				p.configuredProbe.reset()
			}
			continue
		}
		if scheduled && now < p.nextProbe {
			continue
		}
		if p.roamed != nil {
			b.sendProbeV2(p, &p.roamedProbe, p.roamed, now)
		}
		if p.configured != nil && (!roamedAlive || isLanEndpoint(p.configured)) {
			b.probeConfigured(p, now)
		}
		for i := range p.candidates {
			p.candidates[i].lastProbe = now
			b.sendProbeV2(p, &p.candidates[i].probe, p.candidates[i].ep, now)
		}
		p.nextProbe = now + p.probeInterval(now, interactive)
	}
}

func (b *relayBind) proved(ip uint32, now time.Duration) bool {
	if !b.authorized(now) {
		b.clearRoaming()
		return false
	}
	p := b.peers[ip]
	return p != nil && p.activeDirect(now) != nil
}

func (b *relayBind) matchWireGuardPeer(addr netip.AddrPort, now time.Duration) *transportPeer {
	// Priority 1: active proven configured or roamed.
	if p := b.direct[addr]; p != nil && p.configuredProbe.alive(now) {
		return p
	}
	for _, p := range b.peers {
		if p.roamed != nil && p.roamedAP == addr && p.roamedProbe.alive(now) {
			return p
		}
	}
	// Priority 2: configured (unproven).
	if p := b.direct[addr]; p != nil {
		return p
	}
	// Priority 2.5: roamed within grace window.
	for _, p := range b.peers {
		if p.roamedInGrace(now) && p.roamedAP == addr {
			return p
		}
	}
	// Priority 3: fresh authenticated candidate.
	for _, p := range b.peers {
		for i := range p.candidates {
			if p.candidates[i].fresh(now) && p.candidates[i].ap == addr {
				return p
			}
		}
	}
	return nil
}

func (b *relayBind) receive(frame []byte, ep conn.Endpoint) (int, conn.Endpoint) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.elapsed()
	if !b.authorized(now) {
		if !b.configuring {
			b.clearRoaming()
		}
		return 0, nil
	}
	addr, addrOK := endpointAddrPort(ep)
	if b.server != nil && !b.serverAP.IsValid() {
		b.serverAP, _ = endpointAddrPort(b.server)
	}
	if b.server != nil && addrOK && b.serverAP.IsValid() && addr == b.serverAP {
		if len(frame) < relayHeader || len(frame) > relayHeader+maxWG || binary.BigEndian.Uint32(frame[4:]) != b.ip ||
			!hmac.Equal(frame[16:32], b.relayTag(true, frame)) {
			if b.metrics != nil {
				b.metrics.relayDropAuth.Add(1)
				if b.metrics.rlRelayAuth.allow(time.Second) {
					diagLogf("W", "relay", "dropped invalid/unauthenticated frame len=%d from %s (total=%d)", len(frame), addr.String(), b.metrics.relayDropAuth.Load())
				}
			}
			return 0, nil
		}
		src, seq := binary.BigEndian.Uint32(frame), binary.BigEndian.Uint64(frame[8:])
		if src == 0 && len(frame) == relayHeader {
			if b.metrics != nil {
				b.metrics.relayKeepalive.Add(1)
			}
			diagLogf("D", "relay", "keepalive challenge seq=%d from %s", seq, addr.String())
			if err := b.sendSealedRelay(b.ip, seq, nil); err == nil {
				b.confirmed = true
				b.rebindRetries = 0
				b.nextRegister = now + b.steadyRegisterInterval()
				b.flushPendingInits(now)
				b.signalWake()
			}
		} else if p := b.peers[src]; p != nil && wireguardPacket(frame[relayHeader:]) {
			if !b.window.accept(seq) {
				if b.metrics != nil {
					total := b.metrics.relayDropReplay.Add(1)
					if seq != 0 && seq == b.window.high {
						if nativeDebug.Load() && b.metrics.rlRelayDup.allow(time.Second) {
							diagLogf("D", "relay", "dropped duplicate frame src=%s seq=%d high=%d (total=%d)",
								formatIPv4(src), seq, b.window.high, total)
						}
					} else if b.metrics.rlRelayReplay.allow(time.Second) {
						diagLogf("W", "relay", "dropped replay frame src=%s seq=%d high=%d (total=%d)",
							formatIPv4(src), seq, b.window.high, total)
					}
				}
				return 0, nil
			}
			if !b.confirmed || b.rebindRetries > 0 {
				b.confirmed = true
				b.rebindRetries = 0
				steady := now + b.steadyRegisterInterval()
				if b.nextRegister < steady {
					b.nextRegister = steady
				}
				b.signalWake()
			}
			payload := frame[relayHeader:]
			if isWireGuardDataTraffic(payload) {
				b.notePeerTraffic(p, now)
			}
			if isWireGuardResponse(payload) {
				delete(b.pendingInit, src)
			}
			if b.metrics != nil {
				b.metrics.relayRxPkts.Add(1)
				b.metrics.relayRxBytes.Add(uint64(len(payload)))
			}
			return copy(frame, payload), p.endpoint
		} else if b.metrics != nil {
			b.metrics.relayDropUnknown.Add(1)
		}
		return 0, nil
	}

	// Probe v2 Request (37 bytes): self-identifying & authenticated.
	if len(frame) == probeV2ReqLen && frame[0] == probeV2ReqKind {
		senderIP := binary.BigEndian.Uint32(frame[1:5])
		p := b.peers[senderIP]
		if p == nil {
			if b.metrics != nil {
				b.metrics.relayDropUnknown.Add(1)
			}
			return 0, nil
		}
		if !hmac.Equal(frame[21:37], directRequestMAC(p.shared, senderIP, b.ip, frame[5:21])) {
			if b.metrics != nil {
				b.metrics.relayDropAuth.Add(1)
			}
			return 0, nil
		}
		_ = b.Bind.Send([][]byte{buildProbeV2Reply(p.shared, senderIP, b.ip, frame[5:21])}, ep)
		if p.roamed != nil && !p.roamedProbe.alive(now) && !p.roamedInGrace(now) {
			p.clearRoamed()
		}
		matchesConfigured := addrOK && p.configured != nil && p.configuredAP == addr
		matchesRoamed := addrOK && p.roamed != nil && p.roamedAP == addr
		if addrOK && !matchesConfigured && !matchesRoamed {
			p.pruneCandidates(now)
			activeTTL := b.activeTTL()
			wasProbing := p.wantsProbing(now, activeTTL)
			hadNextWake := wasProbing && p.nextProbe > now && p.wantsProbing(p.nextProbe, activeTTL)
			idx := -1
			for i := range p.candidates {
				if p.candidates[i].ap == addr {
					idx = i
					break
				}
			}
			candidateUpdated := false
			newCandidate := false
			if idx >= 0 {
				c := &p.candidates[idx]
				c.ep = ep
				c.seen = now
				candidateUpdated = true
				if c.lastProbe == 0 || now < c.lastProbe || now-c.lastProbe >= candidateProbeWindow {
					c.lastProbe = now
					b.sendProbeV2(p, &c.probe, ep, now)
				}
			} else if len(p.candidates) < maxCandidates {
				p.candidates = append(p.candidates, candidateEntry{
					ep:        ep,
					ap:        addr,
					seen:      now,
					lastProbe: now,
				})
				c := &p.candidates[len(p.candidates)-1]
				candidateUpdated = true
				newCandidate = true
				b.sendProbeV2(p, &c.probe, ep, now)
			}
			if candidateUpdated {
				if (newCandidate || !wasProbing) && p.discoverUntil < now+peerDiscoveryTTL {
					p.discoverUntil = now + peerDiscoveryTTL
				}
				tightened := false
				if !wasProbing || (newCandidate && p.nextProbe > now+probeInterval) {
					p.nextProbe = now + probeInterval
					tightened = true
				}
				if !wasProbing || !hadNextWake || tightened {
					b.signalWake()
				}
			}
		}
		return 0, nil
	}

	// Probe v2 Reply (21 bytes).
	if len(frame) == probeV2RespLen && frame[0] == probeV2RespKind {
		responderIP := binary.BigEndian.Uint32(frame[1:5])
		p := b.peers[responderIP]
		if p == nil {
			if b.metrics != nil {
				b.metrics.relayDropUnknown.Add(1)
			}
			return 0, nil
		}
		tag := frame[5:21]
		ttl := b.directProbeTTL()
		switch {
		case addrOK && p.configured != nil && p.configuredAP == addr:
			wasProved := p.configuredProbe.alive(now)
			if verifyDirectReply(&p.configuredProbe, now, ttl, p.shared, b.ip, responderIP, tag) {
				p.configuredVer = probeVerV2
				if b.metrics != nil {
					b.metrics.directProofResp.Add(1)
				}
				if !wasProved {
					diagLogf("I", "relay", "direct path proved (v2) peer=%s ep=%s", formatIPv4(responderIP), addr.String())
				}
				b.backoffAfterProof(p, now)
			}
		case addrOK && p.roamed != nil && p.roamedAP == addr:
			wasProved := p.roamedProbe.alive(now)
			if verifyDirectReply(&p.roamedProbe, now, ttl, p.shared, b.ip, responderIP, tag) {
				p.setRoamed(ep, addr)
				if b.metrics != nil {
					b.metrics.directProofResp.Add(1)
				}
				if !wasProved {
					diagLogf("I", "relay", "direct path proved (roamed) peer=%s ep=%s", formatIPv4(responderIP), addr.String())
				}
				b.backoffAfterProof(p, now)
			}
		default:
			if addrOK {
				for i := range p.candidates {
					c := &p.candidates[i]
					if c.fresh(now) && c.ap == addr {
						if verifyDirectReply(&c.probe, now, ttl, p.shared, b.ip, responderIP, tag) {
							p.setRoamed(ep, addr)
							p.roamedProbe = c.probe
							p.candidates = nil
							for ip, other := range b.peers {
								if ip != responderIP && other.roamed != nil && other.roamedAP == addr {
									other.clearRoamed()
								}
							}
							if b.metrics != nil {
								b.metrics.directProofResp.Add(1)
							}
							diagLogf("I", "relay", "direct path roamed peer=%s ep=%s", formatIPv4(responderIP), addr.String())
							b.backoffAfterProof(p, now)
						}
						break
					}
				}
			}
		}
		return 0, nil
	}

	// Probe v1 (17 bytes, legacy): only accept from a peer's configured endpoint.
	if len(frame) == probeV1Len && (frame[0] == probeV1ReqKind || frame[0] == probeV1RespKind) {
		var p *transportPeer
		if addrOK {
			p = b.direct[addr]
		}
		if p == nil {
			if b.metrics != nil {
				b.metrics.relayDropUnknown.Add(1)
			}
			return 0, nil
		}
		switch frame[0] {
		case probeV1ReqKind:
			_ = b.Bind.Send([][]byte{buildProbeV1Reply(p.shared, p.endpoint.ip, b.ip, frame[1:17])}, ep)
		case probeV1RespKind:
			wasProved := p.configuredProbe.alive(now)
			if verifyDirectReply(&p.configuredProbe, now, b.directProbeTTL(), p.shared, b.ip, p.endpoint.ip, frame[1:17]) {
				p.configuredVer = probeVerV1
				if b.metrics != nil {
					b.metrics.directProofResp.Add(1)
				}
				if !wasProved {
					diagLogf("I", "relay", "direct path proved (v1) peer=%s ep=%s", formatIPv4(p.endpoint.ip), addr.String())
				}
				b.backoffAfterProof(p, now)
			}
		}
		return 0, nil
	}

	// Direct WireGuard packets from proven, configured, or fresh candidate peers.
	if addrOK && wireguardPacket(frame) {
		if p := b.matchWireGuardPeer(addr, now); p != nil {
			if isWireGuardDataTraffic(frame) {
				b.notePeerTraffic(p, now)
			}
			if b.metrics != nil {
				b.metrics.directRxPkts.Add(1)
			}
			return len(frame), p.endpoint
		}
	}

	// Legacy peers use WireGuard's native datagram sizes and validation.
	if addrOK && b.legacy[addr] {
		return len(frame), ep
	}
	if b.metrics != nil {
		b.metrics.relayDropUnknown.Add(1)
	}
	return 0, nil
}

func (b *relayBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	for i, recv := range fns {
		fns[i] = func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := recv(bufs, sizes, eps)
			for j := range n {
				if sizes[j] > 0 {
					sizes[j], eps[j] = b.receive(bufs[j][:sizes[j]], eps[j])
				}
			}
			return n, err
		}
	}
	return fns, actual, nil
}
