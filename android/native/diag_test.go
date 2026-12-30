package main

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSanitizeUapiStripsSecretsAndFormatsPeers(t *testing.T) {
	now := time.Unix(1_700_000_100, 0)
	raw := strings.Join([]string{
		"private_key=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
		"listen_port=51820",
		"public_key=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"preshared_key=cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe",
		"endpoint=203.0.113.10:51820",
		"persistent_keepalive_interval=15",
		"last_handshake_time_sec=1700000058",
		"rx_bytes=12345",
		"tx_bytes=67890",
		"allowed_ip=10.77.0.1/32",
		"allowed_ip=10.77.0.0/16",
		"allowed_ip=192.168.1.0/24",
		"allowed_ip=192.168.2.0/24",
		"allowed_ip=192.168.3.0/24",
	}, "\n")

	out := sanitizeUapi("hub", raw, now)
	if strings.Contains(out, "deadbeef") {
		t.Fatalf("private key leaked into sanitized UAPI: %s", out)
	}
	if strings.Contains(out, "cafebabe") {
		t.Fatalf("preshared key leaked into sanitized UAPI: %s", out)
	}
	for _, want := range []string{
		"wg[hub] listen_port=51820 peers=1",
		"peer=0123456789abcdef...",
		"ep=203.0.113.10:51820",
		"ka=15",
		"hs=42s_ago",
		"rx=12345B",
		"tx=67890B",
		"allowed(5)=[10.77.0.1/32,10.77.0.0/16,192.168.1.0/24,192.168.2.0/24,+1]",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in sanitized UAPI:\n%s", want, out)
		}
	}
}

func TestNativeLogRingToggleAndOverflow(t *testing.T) {
	t.Cleanup(func() {
		setDebugLogging(false)
		_ = drainNativeLogs()
	})

	setDebugLogging(false)
	_ = drainNativeLogs()
	diagLogf("I", "test", "should not be logged")
	if got := drainNativeLogs(); got != "" {
		t.Fatalf("expected empty logs when disabled, got %q", got)
	}

	setDebugLogging(true)
	diagLogf("D", "test", "line one\nline two")
	got := drainNativeLogs()
	if !strings.Contains(got, "D/native/test: line one | line two") {
		t.Fatalf("expected normalized single-line log, got %q", got)
	}
	if again := drainNativeLogs(); again != "" {
		t.Fatalf("expected drain to clear buffer, got %q", again)
	}

	for i := range nativeLogMaxLines + 25 {
		diagLogf("D", "flood", "msg=%d", i)
	}
	overflow := drainNativeLogs()
	if !strings.Contains(overflow, "dropped 25 native log lines before drain") {
		t.Fatalf("expected overflow drop notice, got prefix: %q", overflow[:min(len(overflow), 200)])
	}
	if !strings.Contains(overflow, "msg=25\n") || strings.Contains(overflow, "msg=24\n") {
		t.Fatalf("expected circular FIFO order starting at msg=25, got prefix: %q", overflow[:min(len(overflow), 240)])
	}
	if !strings.HasSuffix(overflow, "msg=2072") {
		t.Fatalf("expected circular FIFO order ending at msg=2072, got suffix: %q", overflow[max(0, len(overflow)-80):])
	}
	if again := drainNativeLogs(); again != "" {
		t.Fatalf("expected drain to reset ring buffer, got %q", again)
	}
}

func TestNativeLogSanitizesInvalidBytesControlCharsAndFourByteUTF8(t *testing.T) {
	t.Cleanup(func() {
		setDebugLogging(false)
		_ = drainNativeLogs()
	})

	setDebugLogging(true)
	_ = drainNativeLogs()

	diagLogf("W", "dns", "raw=%s ctrl=%s emoji=%s", "\xff\xfe\x00", "\x07\x1b\r\t", "🚀")
	got := drainNativeLogs()
	if !utf8.ValidString(got) {
		t.Fatalf("expected valid UTF-8 log output, got %q", got)
	}
	if strings.ContainsRune(got, 0) || strings.Contains(got, "\xff") || strings.Contains(got, "\xfe") {
		t.Fatalf("expected raw invalid/NUL bytes to be sanitized, got %q", got)
	}
	if strings.Contains(got, "\r") || strings.Contains(got, "\t") || strings.Contains(got, "\x07") || strings.Contains(got, "\x1b") {
		t.Fatalf("expected control chars to be escaped, got %q", got)
	}
	for _, want := range []string{"raw=\uFFFD\\x00", "ctrl=\\x07\\x1b\\x0d\\x09", "emoji=🚀"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in sanitized log, got %q", want, got)
		}
	}
	if strings.Contains(got, "\n") {
		t.Fatalf("expected single-line log output, got %q", got)
	}
}

func TestEngineMetricsSnapshotRedactsSecretsAndTracksTraffic(t *testing.T) {
	t.Cleanup(func() {
		setDebugLogging(false)
		_ = drainNativeLogs()
	})

	setDebugLogging(true)
	_ = drainNativeLogs()

	lab := newNativeLab(t)
	lab.peers[0].tun.read <- ipPacket(lab.peers[0].ip, lab.peers[1].ip, 42)
	expectPacket(t, lab.hubTun.written, 42)

	snap := lab.peers[0].engine.metricsSnapshot(time.Now())
	if strings.Contains(snap, lab.hubSecret) || strings.Contains(snap, "private_key") {
		t.Fatalf("secret leaked in metrics snapshot:\n%s", snap)
	}
	for _, want := range []string{"engine local=10.77.0.2", "tun rx=", "hub tx=", "wg[hub]", "wg[lan]"} {
		if !strings.Contains(snap, want) {
			t.Fatalf("expected %q in metrics snapshot:\n%s", want, snap)
		}
	}
	if lab.peers[0].engine.metrics.tunRxPkts.Load() == 0 || lab.peers[0].engine.metrics.hubTxPkts.Load() == 0 {
		t.Fatalf("expected non-zero packet counters in snapshot:\n%s", snap)
	}

	logs := drainNativeLogs()
	if !strings.Contains(logs, "native/engine: opened local=10.77.0.2") {
		t.Fatalf("expected engine open log in drained native logs, got:\n%s", logs)
	}
}
