package main

import (
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"net"
	"net/netip"
	"sync"
)

// The VPS owns this IPv4. A wildcard socket can reply from a different
// address when an existing tunnel delivers packets through a Docker bridge.
type endpointBind struct {
	ip     netip.Addr
	mu     sync.Mutex
	socket *net.UDPConn
}

var _ conn.Bind = (*endpointBind)(nil)

func (b *endpointBind) BatchSize() int { return 1 }
func (b *endpointBind) SetMark(m uint32) error {
	if m != 0 {
		return invalid
	}
	return nil
}
func (b *endpointBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ep, e := netip.ParseAddrPort(s)
	if e != nil || !ep.Addr().Is4() || ep.Port() == 0 {
		return nil, invalid
	}
	return &conn.StdNetEndpoint{AddrPort: ep}, nil
}
func (b *endpointBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if !b.ip.Is4() || b.ip.IsUnspecified() {
		return nil, 0, invalid
	}
	u, e := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b.ip, port)))
	if e != nil {
		return nil, 0, e
	}
	b.socket = u
	read := func(p [][]byte, n []int, eps []conn.Endpoint) (int, error) {
		num, src, e := u.ReadFromUDPAddrPort(p[0])
		if e != nil {
			return 0, e
		}
		n[0] = num
		eps[0] = &conn.StdNetEndpoint{AddrPort: src}
		return 1, nil
	}
	return []conn.ReceiveFunc{read}, u.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}
func (b *endpointBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	u := b.socket
	b.socket = nil
	return u.Close()
}
func (b *endpointBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	dst, ok := ep.(*conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	u := b.socket
	b.mu.Unlock()
	if u == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		if _, e := u.WriteToUDPAddrPort(buf, dst.AddrPort); e != nil {
			return e
		}
	}
	return nil
}
