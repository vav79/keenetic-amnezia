// A WireGuard IP relay in one process. No /dev/net/tun, host routing, NAT,
// forwarding sysctls, netfilter, Docker mutations or access to host TCP sockets.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

type relay struct {
	segment byte
	events  chan tun.Event
	frames  chan []byte
	done    chan struct{}
	once    sync.Once
}

func loop(n int) *relay {
	return &relay{byte(n), make(chan tun.Event), make(chan []byte, 128), make(chan struct{}), sync.Once{}}
}
func (r *relay) Name() (string, error)    { return "domset", nil }
func (r *relay) File() *os.File           { return nil }
func (r *relay) Events() <-chan tun.Event { return r.events }
func (r *relay) MTU() (int, error)        { return 1420, nil }
func (r *relay) BatchSize() int           { return 1 }
func (r *relay) Close() error             { r.once.Do(func() { close(r.done); close(r.events) }); return nil }
func (r *relay) Read(frames [][]byte, sizes []int, off int) (int, error) {
	select {
	case <-r.done:
		return 0, os.ErrClosed
	case p := <-r.frames:
		if len(frames[0])-off < len(p) {
			return 0, io.ErrShortBuffer
		}
		sizes[0] = copy(frames[0][off:], p)
		return 1, nil
	}
}

// WireGuard also checks the authenticated peer's precise source /32.
// Restrict the inner packets even when a client ignores its AllowedIPs.
func (r *relay) allow(p []byte) bool {
	if len(p) < 40 || len(p) > 1420 || p[0] != 0x45 || p[9] != 6 || binary.BigEndian.Uint16(p[6:])&0xbfff != 0 ||
		int(binary.BigEndian.Uint16(p[2:])) != len(p) || p[32]>>4 < 5 || 20+4*int(p[32]>>4) > len(p) {
		return false
	}
	for _, i := range []int{12, 16} {
		if p[i] != 10 || p[i+1] != 176 || p[i+2] != r.segment {
			return false
		}
	}
	src, dst := p[15], p[19]
	sport, dport := binary.BigEndian.Uint16(p[20:]), binary.BigEndian.Uint16(p[22:])
	return src >= 3 && src <= 254 && dst == 2 && sport >= 1024 && dport == 443 ||
		src == 2 && dst >= 3 && dst <= 254 && sport == 443 && dport >= 1024 && p[33]&0x14 != 0
}
func (r *relay) Write(frames [][]byte, off int) (int, error) {
	for _, frame := range frames {
		if len(frame) < off || !r.allow(frame[off:]) {
			continue
		}
		select {
		case <-r.done:
			return 0, os.ErrClosed
		case r.frames <- append([]byte(nil), frame[off:]...):
		default:
		}
	}
	return len(frames), nil
}
func peerSettings(l layout, p peer) string {
	return fmt.Sprintf("public_key=%x\npreshared_key=%x\nallowed_ip=%s/32\n", p.Public, p.PSK, l.ip(p.ID))
}
func startRelay(l layout, bind conn.Bind) (*device.Device, error) {
	if !l.valid() {
		return nil, invalid
	}
	d := device.NewDevice(loop(l.Segment), bind, device.NewLogger(device.LogLevelSilent, ""))
	settings := fmt.Sprintf("private_key=%x\nlisten_port=%d\n", l.Key, l.Port) + l.vpnOptions()
	for _, p := range l.Peers {
		settings += peerSettings(l, p)
	}
	if d.IpcSet(settings) != nil || d.Up() != nil {
		d.Close()
		return nil, conflict
	}
	return d, nil
}
