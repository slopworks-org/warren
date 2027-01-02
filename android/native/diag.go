package main

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

const nativeLogMaxLines = 2048

var nativeDebug atomic.Bool

type logRing struct {
	mu      sync.Mutex
	buf     [nativeLogMaxLines]string
	head    int
	count   int
	dropped uint64
}

var nativeLogs logRing

func setDebugLogging(enabled bool) {
	prev := nativeDebug.Swap(enabled)
	if enabled && !prev {
		diagLogf("I", "diag", "native debug logging enabled")
	}
}

func sanitizeLogMessage(msg string) string {
	msg = strings.TrimRight(msg, "\r\n")
	msg = strings.ReplaceAll(msg, "\r\n", " | ")
	msg = strings.ReplaceAll(msg, "\n", " | ")
	msg = strings.ToValidUTF8(msg, "\uFFFD")
	var b strings.Builder
	b.Grow(len(msg))
	for _, r := range msg {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&b, "\\x%02x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func diagLogf(level, tag, format string, args ...any) {
	if !nativeDebug.Load() {
		return
	}
	msg := sanitizeLogMessage(fmt.Sprintf(format, args...))
	line := fmt.Sprintf("%s %s/native/%s: %s", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), level, tag, msg)

	nativeLogs.mu.Lock()
	if nativeLogs.count < nativeLogMaxLines {
		idx := (nativeLogs.head + nativeLogs.count) % nativeLogMaxLines
		nativeLogs.buf[idx] = line
		nativeLogs.count++
	} else {
		nativeLogs.buf[nativeLogs.head] = line
		nativeLogs.head = (nativeLogs.head + 1) % nativeLogMaxLines
		nativeLogs.dropped++
	}
	nativeLogs.mu.Unlock()
}

func drainNativeLogs() string {
	nativeLogs.mu.Lock()
	if nativeLogs.count == 0 && nativeLogs.dropped == 0 {
		nativeLogs.mu.Unlock()
		return ""
	}
	lines := make([]string, nativeLogs.count)
	for i := range nativeLogs.count {
		idx := (nativeLogs.head + i) % nativeLogMaxLines
		lines[i] = nativeLogs.buf[idx]
		nativeLogs.buf[idx] = ""
	}
	dropped := nativeLogs.dropped
	nativeLogs.head = 0
	nativeLogs.count = 0
	nativeLogs.dropped = 0
	nativeLogs.mu.Unlock()

	var b strings.Builder
	if dropped > 0 {
		fmt.Fprintf(&b, "%s W/native/diag: dropped %d native log lines before drain\n",
			time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), dropped)
	}
	for i, line := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
	}
	return b.String()
}

func newWGLogger(tag string) *device.Logger {
	return &device.Logger{
		Verbosef: func(format string, args ...any) {
			if nativeDebug.Load() {
				diagLogf("D", tag, format, args...)
			}
		},
		Errorf: func(format string, args ...any) {
			if nativeDebug.Load() {
				diagLogf("E", tag, format, args...)
			}
		},
	}
}

type rateLimiter struct {
	last atomic.Int64
}

func (r *rateLimiter) allow(interval time.Duration) bool {
	if r == nil {
		return true
	}
	now := time.Now().UnixNano()
	prev := r.last.Load()
	if prev != 0 && now-prev < int64(interval) {
		return false
	}
	return r.last.CompareAndSwap(prev, now)
}

type engineMetrics struct {
	tunRxPkts, tunRxBytes, tunRxErrs, tunDropSrc, tunTxErrs atomic.Uint64

	hubTxPkts, hubTxBytes, hubRxPkts, hubRxBytes atomic.Uint64
	hubTxDrop, hubRxDrop, hubQueueDrop           atomic.Uint64

	lanTxPkts, lanTxBytes, lanRxPkts, lanRxBytes     atomic.Uint64
	lanTxDrop, lanTxFallback, lanRxDrop, lanQueueDrop atomic.Uint64

	exitTxPkts, exitRxPkts, exitDrop atomic.Uint64

	relayTxPkts, relayTxBytes, relayRxPkts, relayRxBytes     atomic.Uint64
	relayRegSent, relayKeepalive                             atomic.Uint64
	relayDropAuth, relayDropReplay, relayDropUnknown         atomic.Uint64
	relaySendErr, directTxPkts, directRxPkts, directSendErr  atomic.Uint64

	probeSent, probeResp, directProofSent, directProofResp atomic.Uint64

	dnsQueries, dnsLocal, dnsSplit, dnsPublic  atomic.Uint64
	dnsTunnel, dnsUnderlay                     atomic.Uint64
	dnsOk, dnsNxdomain, dnsServfail, dnsTimeout atomic.Uint64
	dnsSemDrop, dnsBreakerOpen, dnsTruncated   atomic.Uint64

	rlHubQueue, rlLanQueue, rlRelayAuth, rlRelayReplay, rlRelayDup, rlRelaySend, rlDirectSend, rlTunTxErr, rlDnsSemDrop rateLimiter
}

func formatIPv4(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip))
}

func shortKey(key string) string {
	if len(key) <= 16 {
		return key
	}
	return key[:16] + "..."
}

// sanitizeUapi formats WireGuard UAPI output while stripping secret keys
// (private_key, preshared_key) and summarizing per-peer handshake & byte stats.
func sanitizeUapi(name, raw string, now time.Time) string {
	type peerStat struct {
		pubKey      string
		endpoint    string
		keepalive   string
		rxBytes     string
		txBytes     string
		handshake   int64
		allowedCnt  int
		allowedHead []string
	}

	var listenPort string
	var peers []*peerStat
	var cur *peerStat

	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "private_key", "preshared_key":
			continue
		case "listen_port":
			listenPort = v
		case "public_key":
			cur = &peerStat{pubKey: shortKey(v)}
			peers = append(peers, cur)
		case "endpoint":
			if cur != nil {
				cur.endpoint = v
			}
		case "persistent_keepalive_interval":
			if cur != nil {
				cur.keepalive = v
			}
		case "rx_bytes":
			if cur != nil {
				cur.rxBytes = v
			}
		case "tx_bytes":
			if cur != nil {
				cur.txBytes = v
			}
		case "last_handshake_time_sec":
			if cur != nil {
				if sec, err := strconv.ParseInt(v, 10, 64); err == nil {
					cur.handshake = sec
				}
			}
		case "allowed_ip":
			if cur != nil {
				cur.allowedCnt++
				if len(cur.allowedHead) < 4 {
					cur.allowedHead = append(cur.allowedHead, v)
				}
			}
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "wg[%s] listen_port=%s peers=%d", name, listenPort, len(peers))
	nowSec := now.Unix()
	for _, p := range peers {
		hs := "never"
		if p.handshake > 0 {
			age := nowSec - p.handshake
			if age < 0 {
				age = 0
			}
			hs = fmt.Sprintf("%ds_ago", age)
		}
		allowed := strings.Join(p.allowedHead, ",")
		if p.allowedCnt > len(p.allowedHead) {
			allowed = fmt.Sprintf("%s,+%d", allowed, p.allowedCnt-len(p.allowedHead))
		}
		fmt.Fprintf(&b, "\n  peer=%s ep=%s ka=%s hs=%s rx=%sB tx=%sB allowed(%d)=[%s]",
			p.pubKey, p.endpoint, p.keepalive, hs, p.rxBytes, p.txBytes, p.allowedCnt, allowed)
	}
	return b.String()
}

func (e *engine) metricsSnapshot(now time.Time) string {
	if e == nil {
		return "native engine: closed"
	}

	e.mu.Lock()
	elapsedNow := e.elapsed()
	forwarding := e.forwarding
	leaseMs := int64(0)
	if beforeDeadline(elapsedNow, e.lease) {
		leaseMs = (e.lease - elapsedNow).Milliseconds()
	}
	peerCount := len(e.peers)
	pinnedCount := len(e.pinned)
	subnetCount := len(e.subnets)
	exitSelected := e.exitSelected
	exitGW := e.exitGW
	exitActive := exitSelected && exitGW != 0 && e.peers[exitGW] != nil && e.authorized(elapsedNow)
	var directList []string
	for ip, p := range e.peers {
		if e.direct(ip, elapsedNow) {
			directList = append(directList, p.address.String())
		}
	}
	relayServer := ""
	if e.relay != nil && e.relay.server != nil {
		relayServer = e.relay.server.DstToString()
	}
	e.mu.Unlock()

	m := &e.metrics
	var b strings.Builder
	fmt.Fprintf(&b, "engine local=%s control=%s:%d forwarding=%t lease_ms=%d peers=%d pinned=%d subnets=%d direct=[%s] relay=%s goroutines=%d",
		formatIPv4(e.local), formatIPv4(e.control), e.controlPort, forwarding, leaseMs,
		peerCount, pinnedCount, subnetCount, strings.Join(directList, ","), relayServer, runtime.NumGoroutine())
	fmt.Fprintf(&b, "\ntun rx=%d(%dB) rx_err=%d drop_src=%d tx_err=%d",
		m.tunRxPkts.Load(), m.tunRxBytes.Load(), m.tunRxErrs.Load(), m.tunDropSrc.Load(), m.tunTxErrs.Load())
	fmt.Fprintf(&b, "\nhub tx=%d(%dB) rx=%d(%dB) tx_drop=%d rx_drop=%d q_drop=%d",
		m.hubTxPkts.Load(), m.hubTxBytes.Load(), m.hubRxPkts.Load(), m.hubRxBytes.Load(),
		m.hubTxDrop.Load(), m.hubRxDrop.Load(), m.hubQueueDrop.Load())
	fmt.Fprintf(&b, "\nlan tx=%d(%dB) rx=%d(%dB) tx_drop=%d fallback=%d rx_drop=%d q_drop=%d",
		m.lanTxPkts.Load(), m.lanTxBytes.Load(), m.lanRxPkts.Load(), m.lanRxBytes.Load(),
		m.lanTxDrop.Load(), m.lanTxFallback.Load(), m.lanRxDrop.Load(), m.lanQueueDrop.Load())
	exitGWStr := "none"
	if exitGW != 0 {
		exitGWStr = formatIPv4(exitGW)
	}
	fmt.Fprintf(&b, "\nexit exit_selected=%t exit_active=%t exit_gw=%s tx=%d rx=%d drop=%d",
		exitSelected, exitActive, exitGWStr, m.exitTxPkts.Load(), m.exitRxPkts.Load(), m.exitDrop.Load())
	fmt.Fprintf(&b, "\nrelay tx=%d(%dB) rx=%d(%dB) reg=%d pong=%d drop_auth=%d drop_replay=%d drop_unk=%d send_err=%d direct_tx=%d direct_rx=%d direct_err=%d",
		m.relayTxPkts.Load(), m.relayTxBytes.Load(), m.relayRxPkts.Load(), m.relayRxBytes.Load(),
		m.relayRegSent.Load(), m.relayKeepalive.Load(), m.relayDropAuth.Load(), m.relayDropReplay.Load(),
		m.relayDropUnknown.Load(), m.relaySendErr.Load(), m.directTxPkts.Load(), m.directRxPkts.Load(), m.directSendErr.Load())
	fmt.Fprintf(&b, "\nprobe sent=%d resp=%d direct_proof_sent=%d direct_proof_resp=%d",
		m.probeSent.Load(), m.probeResp.Load(), m.directProofSent.Load(), m.directProofResp.Load())
	fmt.Fprintf(&b, "\ndns q=%d local=%d split=%d pub=%d tun=%d ul=%d ok=%d nx=%d sf=%d to=%d sem_drop=%d brk=%d tc=%d",
		m.dnsQueries.Load(), m.dnsLocal.Load(), m.dnsSplit.Load(), m.dnsPublic.Load(),
		m.dnsTunnel.Load(), m.dnsUnderlay.Load(), m.dnsOk.Load(), m.dnsNxdomain.Load(),
		m.dnsServfail.Load(), m.dnsTimeout.Load(), m.dnsSemDrop.Load(), m.dnsBreakerOpen.Load(), m.dnsTruncated.Load())

	if e.hub != nil {
		if raw, err := e.hub.IpcGet(); err == nil {
			b.WriteByte('\n')
			b.WriteString(sanitizeUapi("hub", raw, now))
		} else {
			fmt.Fprintf(&b, "\nwg[hub] ipc_err=%v", err)
		}
	}
	if e.lan != nil {
		if raw, err := e.lan.IpcGet(); err == nil {
			b.WriteByte('\n')
			b.WriteString(sanitizeUapi("lan", raw, now))
		} else {
			fmt.Fprintf(&b, "\nwg[lan] ipc_err=%v", err)
		}
	}
	return b.String()
}
