package main

// #include <stdint.h>
// #include <stdlib.h>
import "C"

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

// tunnelMu serializes open/close against all JNI operations and asynchronous
// diagnostic snapshots. Lock ordering is always tunnelMu -> engine locks.
var (
	tunnelMu sync.RWMutex
	tunnel   *engine
)

// createTunFromFD transfers ownership of fd to a wireguard-go tun.Device.
// On error, fd is closed only if os.NewFile has not taken ownership of it,
// preventing a double-close when the *os.File finalizer runs.
func createTunFromFD(fd int) (tun.Device, error) {
	if fd < 0 {
		return nil, errors.New("invalid tun fd")
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	dev, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return nil, err
	}
	return dev, nil
}

//export warrenKeyPair
func warrenKeyPair() *C.char {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil
	}
	return C.CString(hex.EncodeToString(key.Bytes()) + hex.EncodeToString(key.PublicKey().Bytes()))
}

// CLOCK_BOOTTIME advances during device suspend. An unavailable clock must
// leave the LAN path closed.
func elapsedRealtime() time.Duration {
	var now unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &now) != nil {
		return 0
	}
	return time.Duration(now.Nano())
}

//export warrenOpen
func warrenOpen(fd C.int, local, control C.uint32_t, port C.uint16_t) C.int {
	tunnelMu.Lock()
	defer tunnelMu.Unlock()
	if tunnel != nil {
		diagLogf("E", "bridge", "warrenOpen rejected: tunnel already open")
		if fd >= 0 {
			_ = unix.Close(int(fd))
		}
		return 0
	}
	in, err := createTunFromFD(int(fd))
	if err != nil {
		diagLogf("E", "bridge", "CreateUnmonitoredTUNFromFD(fd=%d) failed: %v", int(fd), err)
		return 0
	}
	if tunnel, err = newEngine(in, uint32(local), uint32(control), uint16(port), elapsedRealtime); err != nil {
		diagLogf("E", "bridge", "newEngine failed: %v", err)
		return 0
	}
	tunnel.work.Add(1)
	go tunnel.probeLAN()
	return 1
}

//export warrenSwapTun
func warrenSwapTun(fd C.int) C.int {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel == nil {
		diagLogf("E", "bridge", "warrenSwapTun rejected: tunnel not open")
		if fd >= 0 {
			_ = unix.Close(int(fd))
		}
		return 0
	}
	in, err := createTunFromFD(int(fd))
	if err != nil {
		diagLogf("E", "bridge", "warrenSwapTun CreateUnmonitoredTUNFromFD(fd=%d) failed: %v", int(fd), err)
		return 0
	}
	if err := tunnel.swapTun(in); err != nil {
		diagLogf("E", "bridge", "warrenSwapTun failed: %v", err)
		return 0
	}
	return 1
}

//export warrenSetForwarding
func warrenSetForwarding(enabled C.int) {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel != nil {
		tunnel.setForwarding(enabled != 0)
	}
}

//export warrenSetInteractive
func warrenSetInteractive(interactive C.int) {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel != nil {
		tunnel.setInteractive(interactive != 0)
	}
}

//export warrenSocket
func warrenSocket(mesh, ipv6 C.int) C.int {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel == nil {
		return -1
	}
	base := tunnel.hub.Bind()
	if mesh != 0 {
		base = tunnel.relay.Bind
	}
	bind := base.(conn.PeekLookAtSocketFd)
	fd, err := bind.PeekLookAtSocketFd4()
	if ipv6 != 0 {
		fd, err = bind.PeekLookAtSocketFd6()
	}
	if err != nil {
		return -1
	}
	return C.int(fd)
}

//export warrenLanPort
func warrenLanPort() C.int {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel == nil {
		return 0
	}
	if config, err := tunnel.lan.IpcGet(); err == nil {
		for line := range strings.SplitSeq(config, "\n") {
			if port, ok := strings.CutPrefix(line, "listen_port="); ok {
				n, _ := strconv.Atoi(port)
				return C.int(n)
			}
		}
	}
	return 0
}

//export warrenSetHub
func warrenSetHub(config *C.char) C.int {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel == nil {
		return 0
	}
	if err := tunnel.hub.IpcSet(C.GoString(config)); err != nil {
		diagLogf("E", "bridge", "warrenSetHub failed: %v", err)
		return 0
	}
	return 1
}

//export warrenSetLAN
func warrenSetLAN(config, ips, relay *C.char, deadline C.int64_t) C.int {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel == nil {
		return 0
	}
	if err := tunnel.configurePeers(C.GoString(config), C.GoString(ips), C.GoString(relay), time.Duration(deadline)); err != nil {
		diagLogf("E", "bridge", "warrenSetLAN failed: %v", err)
		return 0
	}
	return 1
}

//export warrenSetExit
func warrenSetExit(gw *C.char, selected C.int) C.int {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel == nil {
		return 0
	}
	gwText := strings.TrimSpace(C.GoString(gw))
	var gwIP uint32
	if gwText != "" {
		ip, err := netip.ParseAddr(gwText)
		if err != nil || !ip.Is4() {
			diagLogf("E", "bridge", "warrenSetExit invalid gw=%q", gwText)
			return 0
		}
		raw := ip.As4()
		gwIP = binary.BigEndian.Uint32(raw[:])
	}
	tunnel.setExit(gwIP, selected != 0)
	return 1
}

//export warrenSetDNS
func warrenSetDNS(config *C.char) C.int {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel == nil {
		return 0
	}
	if err := tunnel.dns.configure(C.GoString(config)); err != nil {
		diagLogf("E", "bridge", "warrenSetDNS failed: %v", err)
		return 0
	}
	return 1
}

//export warrenDNSSocket
func warrenDNSSocket(ipv6 C.int) C.int {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel == nil {
		return -1
	}
	if ipv6 != 0 {
		return C.int(tunnel.dns.v6Sock.fd())
	}
	return C.int(tunnel.dns.v4Sock.fd())
}

//export warrenDirectPaths
func warrenDirectPaths() *C.char {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	if tunnel == nil {
		return C.CString("")
	}
	return C.CString(tunnel.paths())
}

//export warrenSetDebugLogging
func warrenSetDebugLogging(enabled C.int) {
	setDebugLogging(enabled != 0)
}

//export warrenDrainLogs
func warrenDrainLogs() *C.char {
	return C.CString(drainNativeLogs())
}

//export warrenMetricsSnapshot
func warrenMetricsSnapshot() *C.char {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	return C.CString(tunnel.metricsSnapshot(time.Now()))
}

//export warrenClose
func warrenClose() {
	tunnelMu.Lock()
	defer tunnelMu.Unlock()
	if tunnel != nil {
		tunnel.close()
		tunnel = nil
	}
}
