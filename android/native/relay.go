package main

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// Same envelope and direction labels as warren-proto::relay. Device IDs on
// this socket are overlay IPv4 addresses. WireGuard owns the inner packet.
const relayHeader = 32
const maxWG = 1440

func wireguardPacket(p []byte) bool {
	if len(p) < 4 || len(p) > maxWG {
		return false
	}
	switch binary.LittleEndian.Uint32(p) {
	case 1:
		return len(p) == 148
	case 2:
		return len(p) == 92
	case 3:
		return len(p) == 64
	case 4:
		return len(p) >= 32
	default:
		return false
	}
}

func relayTag(key []byte, down bool, frame []byte) []byte {
	mac := hmac.New(sha256.New, key)
	if down {
		mac.Write([]byte("warren-relay-v1/down"))
	} else {
		mac.Write([]byte("warren-relay-v1/up"))
	}
	mac.Write(frame[:16])
	mac.Write(frame[relayHeader:])
	return mac.Sum(nil)[:16]
}

func sealRelay(key []byte, down bool, src, dst uint32, seq uint64, packet []byte) []byte {
	frame := make([]byte, relayHeader+len(packet))
	binary.BigEndian.PutUint32(frame, src)
	binary.BigEndian.PutUint32(frame[4:], dst)
	binary.BigEndian.PutUint64(frame[8:], seq)
	copy(frame[relayHeader:], packet)
	copy(frame[16:32], relayTag(key, down, frame))
	return frame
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

type transportPeer struct {
	endpoint *meshEndpoint
	direct   conn.Endpoint
	proof    probe
	shared   [32]byte
}

type relayBind struct {
	conn.Bind
	// Shared with the engine so packet I/O and policy replacement see the same lease.
	mu           *sync.Mutex
	ip           uint32
	elapsed      func() time.Duration
	authorized   func(time.Duration) bool
	server       conn.Endpoint
	key          [32]byte
	seq          uint64
	window       replayWindow
	nextRegister time.Duration
	peers        map[uint32]*transportPeer
	direct       map[string]*transportPeer
	legacy       map[string]bool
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
// address, optional locally reachable LAN endpoint, and peer public key.
// The engine holds mu while configuring routes and publishing their lease.
func (b *relayBind) configure(spec, uapi string) (map[uint32]bool, error) {
	pins := make(map[uint32]bool)
	peers := make(map[uint32]*transportPeer)
	direct := make(map[string]*transportPeer)
	legacy := make(map[string]bool)
	for line := range strings.SplitSeq(uapi, "\n") {
		if addr, ok := strings.CutPrefix(line, "endpoint="); ok && !strings.HasPrefix(addr, "e2ee/") {
			ep, err := b.Bind.ParseEndpoint(addr)
			if err != nil {
				return nil, err
			}
			legacy[ep.DstToString()] = true
		}
	}
	if spec == "" {
		b.server = nil
		b.peers, b.direct, b.legacy = peers, direct, legacy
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
	key, err := hex.DecodeString(head[1])
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid relay key")
	}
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
		p := &transportPeer{endpoint: virt}
		if f[1] != "-" {
			p.direct, err = b.Bind.ParseEndpoint(f[1])
			if err != nil {
				return nil, err
			}
			p.shared, err = directKey(uapi, f[2])
			if err != nil {
				return nil, err
			}
			addr := p.direct.DstToString()
			if old := b.peers[virt.ip]; old != nil && old.shared == p.shared && old.direct != nil && old.direct.DstToString() == addr && b.authorized(b.elapsed()) {
				p.proof = old.proof
			}
			direct[addr] = p
		}
		pins[virt.ip] = true
		peers[virt.ip] = p
	}
	if b.key != [32]byte(key) {
		b.key = [32]byte(key)
		b.seq, b.window = 0, replayWindow{}
	}
	b.server, b.peers, b.direct, b.legacy = server, peers, direct, legacy
	b.nextRegister = 0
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

func (b *relayBind) sendRelay(dst uint32, packet []byte) error {
	if b.server == nil || b.seq == ^uint64(0) {
		return nil
	}
	b.seq++
	return b.Bind.Send([][]byte{sealRelay(b.key[:], false, b.ip, dst, b.seq, packet)}, b.server)
}

func (b *relayBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.elapsed()
	if !b.authorized(now) {
		return nil
	}
	peer, ok := ep.(*meshEndpoint)
	if !ok {
		if b.legacy[ep.DstToString()] {
			return b.Bind.Send(bufs, ep)
		}
		return nil
	}
	p := b.peers[peer.ip]
	if p == nil {
		return nil
	}
	if p.direct != nil && beforeDeadline(now, p.proof.provedUntil) {
		return b.Bind.Send(bufs, p.direct)
	}
	for _, packet := range bufs {
		if wireguardPacket(packet) {
			if err := b.sendRelay(peer.ip, packet); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *relayBind) tick(now time.Duration) {
	// Called with the engine lock held, like proved and configure.
	if b.server == nil || !b.authorized(now) {
		return
	}
	if now >= b.nextRegister {
		_ = b.sendRelay(0, nil)
		b.nextRegister = now + 5*time.Second
	}
	for _, p := range b.direct {
		nonce := p.proof.challenge(now)
		_ = b.Bind.Send([][]byte{append([]byte{1}, nonce[:]...)}, p.direct)
	}
}

func (b *relayBind) proved(ip uint32, now time.Duration) bool {
	p := b.peers[ip]
	return p != nil && p.direct != nil && beforeDeadline(now, p.proof.provedUntil)
}

func (b *relayBind) receive(frame []byte, ep conn.Endpoint) (int, conn.Endpoint) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.elapsed()
	if !b.authorized(now) {
		return 0, nil
	}
	addr := ep.DstToString()
	if b.server != nil && addr == b.server.DstToString() {
		if len(frame) < relayHeader || len(frame) > relayHeader+maxWG || binary.BigEndian.Uint32(frame[4:]) != b.ip ||
			!hmac.Equal(frame[16:32], relayTag(b.key[:], true, frame)) {
			return 0, nil
		}
		src, seq := binary.BigEndian.Uint32(frame), binary.BigEndian.Uint64(frame[8:])
		if src == 0 && len(frame) == relayHeader {
			_ = b.Bind.Send([][]byte{sealRelay(b.key[:], false, b.ip, b.ip, seq, nil)}, b.server)
		} else if p := b.peers[src]; p != nil && wireguardPacket(frame[relayHeader:]) && b.window.accept(seq) {
			return copy(frame, frame[relayHeader:]), p.endpoint
		}
		return 0, nil
	}
	if p := b.direct[addr]; p != nil {
		if wireguardPacket(frame) {
			return len(frame), p.endpoint
		}
		if len(frame) == 17 {
			switch frame[0] {
			case 1:
				frame[0] = 2
				copy(frame[1:], directProof(p.shared, p.endpoint.ip, b.ip, frame[1:]))
				_ = b.Bind.Send([][]byte{frame}, p.direct)
			case 2:
				if hmac.Equal(frame[1:], directProof(p.shared, b.ip, p.endpoint.ip, p.proof.nonce[:])) {
					p.proof.response(now, p.proof.nonce[:])
				}
			}
		}
		return 0, nil
	}
	// Legacy peers use WireGuard's native datagram sizes and validation.
	if b.legacy[addr] {
		return len(frame), ep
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
			for j := 0; j < n; j++ {
				if sizes[j] > 0 {
					sizes[j], eps[j] = b.receive(bufs[j][:sizes[j]], eps[j])
				}
			}
			return n, err
		}
	}
	return fns, actual, nil
}
