package main

import (
	"crypto/rand"
	"time"
)

const (
	probeTTL               = 8 * time.Second
	probeInterval          = 2 * time.Second
	peerDiscoveryTTL       = 20 * time.Second
	peerActiveTTL          = 30 * time.Second
	screenOffProbeInterval = 10 * time.Second
	screenOffProbeTTL      = 25 * time.Second
	screenOffPeerActiveTTL = 10 * time.Second
)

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

func (p *probe) clampProvedUntil(max time.Duration) {
	if p.provedUntil > max {
		p.provedUntil = max
	}
}
