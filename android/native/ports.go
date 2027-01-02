package main

import (
	"encoding/binary"
	"net"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	mtu           = 1376
	packetBufSize = mtu + 64
)

var packetBufPool = sync.Pool{
	New: func() any {
		return new([packetBufSize]byte)
	},
}

func borrowPacketBuf() *[packetBufSize]byte {
	return packetBufPool.Get().(*[packetBufSize]byte)
}

func releasePacketBuf(buf *[packetBufSize]byte) {
	if buf != nil {
		packetBufPool.Put(buf)
	}
}

type queuedPacket struct {
	data []byte
	buf  *[packetBufSize]byte // non-nil only when borrowed from packetBufPool
}

type txVerdict uint8

const (
	txDrop txVerdict = iota
	txSend
	txRequeued
)

type packetPort struct {
	write        func([][]byte, int) (int, error)
	incoming     chan queuedPacket
	done         chan struct{}
	events       chan tun.Event
	once         sync.Once
	fromPeer     func([]byte) bool
	toPeer       func([]byte) bool
	toPeerPacket func(queuedPacket) txVerdict
	onDrop       func()
	onTxErr      func(error)
}

func newPort(input tun.Device) *packetPort {
	return newPortWriter(input.Write)
}

func newPortWriter(write func([][]byte, int) (int, error)) *packetPort {
	return &packetPort{write: write, incoming: make(chan queuedPacket, 256), done: make(chan struct{}), events: make(chan tun.Event)}
}

func (p *packetPort) File() *os.File           { return nil }
func (p *packetPort) MTU() (int, error)        { return mtu, nil }
func (p *packetPort) Name() (string, error)    { return "warren", nil }
func (p *packetPort) BatchSize() int           { return 1 }
func (p *packetPort) Events() <-chan tun.Event { return p.events }
func (p *packetPort) Close() error {
	p.once.Do(func() {
		close(p.done)
		close(p.events)
		p.drain()
	})
	return nil
}

func (p *packetPort) drain() {
	for {
		select {
		case qp := <-p.incoming:
			releasePacketBuf(qp.buf)
		default:
			return
		}
	}
}

// WireGuard runs a separate reader for each logical device.
func (p *packetPort) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		select {
		case <-p.done:
			return 0, net.ErrClosed
		case qp := <-p.incoming:
			if p.toPeerPacket != nil {
				switch p.toPeerPacket(qp) {
				case txSend:
				case txRequeued:
					continue
				default:
					releasePacketBuf(qp.buf)
					continue
				}
			} else if p.toPeer != nil && !p.toPeer(qp.data) {
				releasePacketBuf(qp.buf)
				continue
			}
			sizes[0] = copy(bufs[0][offset:], qp.data)
			releasePacketBuf(qp.buf)
			return 1, nil
		}
	}
}

func (p *packetPort) Write(bufs [][]byte, offset int) (int, error) {
	for i, buf := range bufs {
		if p.fromPeer(buf[offset:]) {
			if _, err := p.write(bufs[i:i+1], offset); err != nil {
				if p.onTxErr != nil {
					p.onTxErr(err)
				}
				return i, err
			}
		}
	}
	return len(bufs), nil
}

func (p *packetPort) enqueue(packet []byte) {
	p.enqueuePacket(queuedPacket{data: packet})
}

func (p *packetPort) enqueueCopy(raw []byte) {
	if len(raw) <= packetBufSize {
		pooled := borrowPacketBuf()
		n := copy(pooled[:], raw)
		p.enqueuePacket(queuedPacket{data: pooled[:n], buf: pooled})
		return
	}
	p.enqueuePacket(queuedPacket{data: append([]byte(nil), raw...)})
}

func (p *packetPort) enqueuePacket(qp queuedPacket) {
	select {
	case <-p.done:
		releasePacketBuf(qp.buf)
		return
	default:
	}
	select {
	case p.incoming <- qp:
	default:
		// Never let backpressure from one path stop the other.
		releasePacketBuf(qp.buf)
		if p.onDrop != nil {
			p.onDrop()
		}
	}
}

func ipv4(packet []byte, start int) uint32 {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(packet[start : start+4])
}

func rfc1071(sum uint32, data []byte) uint16 {
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
