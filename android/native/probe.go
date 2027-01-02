package main

import (
	"crypto/rand"
	"encoding/binary"
	"slices"
	"time"
)

const (
	probePort              = 51821
	probeUDP               = 8 + 17
	probeSize              = 40 + probeUDP
	probeTTL               = 8 * time.Second
	probeInterval          = 2 * time.Second
	peerDiscoveryTTL       = 20 * time.Second
	peerActiveTTL          = 30 * time.Second
	screenOffProbeInterval = 10 * time.Second
	screenOffProbeTTL      = 25 * time.Second
	screenOffPeerActiveTTL = 10 * time.Second
)

var probePrefix = []byte{0xfd, 0x77, 0x61, 0x72, 0x72, 0x65, 0x6e, 0, 0, 0, 0, 0}

type probe struct {
	nonce        [16]byte
	pendingUntil time.Duration
	provedUntil  time.Duration
}

func (p *probe) alive(now time.Duration) bool {
	return beforeDeadline(now, p.provedUntil)
}

func (p *probe) pending(now time.Duration) bool {
	return beforeDeadline(now, p.pendingUntil)
}

func (p *probe) reset() {
	*p = probe{}
}

func (p *probe) challenge(now time.Duration) [16]byte {
	if now >= p.pendingUntil {
		rand.Read(p.nonce[:])
		p.pendingUntil = now + probeTTL
	}
	return p.nonce
}

func (p *probe) responseWithTTL(now, ttl time.Duration, nonce []byte) bool {
	if now < p.pendingUntil && slices.Equal(nonce, p.nonce[:]) {
		p.provedUntil = now + ttl
		p.pendingUntil = 0
		return true
	}
	return false
}

func (p *probe) response(now time.Duration, nonce []byte) bool {
	return p.responseWithTTL(now, probeTTL, nonce)
}

func (p *probe) clampProvedUntil(max time.Duration) {
	if p.provedUntil > max {
		p.provedUntil = max
	}
}

func probePacket(src, dst uint32, kind byte, nonce []byte) []byte {
	packet := make([]byte, probeSize)
	packet[0], packet[6], packet[7] = 0x60, 17, 64
	binary.BigEndian.PutUint16(packet[4:], probeUDP)
	copy(packet[8:], probePrefix)
	binary.BigEndian.PutUint32(packet[20:], src)
	copy(packet[24:], probePrefix)
	binary.BigEndian.PutUint32(packet[36:], dst)
	binary.BigEndian.PutUint16(packet[40:], probePort)
	binary.BigEndian.PutUint16(packet[42:], probePort)
	binary.BigEndian.PutUint16(packet[44:], probeUDP)
	packet[48] = kind
	copy(packet[49:], nonce)
	// UDP's IPv6 pseudo-header: 32 address bytes at [8:40] run into the UDP datagram.
	csum := rfc1071(probeUDP+17, packet[8:])
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(packet[46:], csum)
	return packet
}

func validProbe(packet []byte, dst uint32) bool {
	return len(packet) == probeSize && packet[0]>>4 == 6 && packet[6] == 17 &&
		binary.BigEndian.Uint16(packet[4:]) == probeUDP &&
		slices.Equal(packet[8:20], probePrefix) && slices.Equal(packet[24:36], probePrefix) &&
		binary.BigEndian.Uint32(packet[36:]) == dst &&
		binary.BigEndian.Uint16(packet[40:]) == probePort &&
		binary.BigEndian.Uint16(packet[42:]) == probePort &&
		binary.BigEndian.Uint16(packet[44:]) == probeUDP &&
		binary.BigEndian.Uint16(packet[46:]) != 0 && rfc1071(probeUDP+17, packet[8:]) == 0
}
