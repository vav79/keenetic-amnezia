package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func fixture() Profile {
	return Profile{Client: "10.243.1.8", Router: "10.243.1.4", Host: "lab.example.org", Endpoint: "203.0.113.1:51820", PrivateKey: bytes.Repeat([]byte{1}, 32), PeerKey: bytes.Repeat([]byte{2}, 32), PSK: bytes.Repeat([]byte{3}, 32), TLSPin: []byte{1}, Options: map[string]string{"h1": "100-200"}}
}
func TestRestricted(t *testing.T) {
	p := fixture()
	c, e := p.setup()
	if e != nil || !strings.HasSuffix(c, "allowed_ip=10.243.1.4/32\n") || strings.Count(c, "allowed_ip=") != 1 {
		t.Fatal("destination")
	}
	for _, edit := range []func(*Profile){
		func(p *Profile) { p.Router = "10.243.1.4/24" },
		func(p *Profile) { p.Router = "8.8.8.8" },
		func(p *Profile) { p.Client = p.Router },
		func(p *Profile) { p.Host = "a.example@b.example" },
		func(p *Profile) { p.Options["allowed_ip"] = "0.0.0.0/0" },
		func(p *Profile) { p.Options["h2"] = "34\nallowed_ip=0.0.0.0/0" },
		func(p *Profile) { p.PrivateKey = nil },
		func(p *Profile) { p.PSK = make([]byte, 32) },
	} {
		p = fixture()
		edit(&p)
		if _, e = p.setup(); e == nil {
			t.Fatal("invalid option accepted")
		}
	}
	for _, q := range []Request{{Method: "GET", Path: "/rci/show/running-config"}, {Method: "POST", Path: "/rci/show/version"}, {Method: "GET", Path: "/rci/show/system?debug=1"}, {Method: "GET", Path: "//elsewhere"}, {Method: "PUT", Path: "/auth"}} {
		if q.valid() {
			t.Fatal("forbidden request")
		}
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestRedirect(t *testing.T) {
	calls := 0
	c := &http.Client{Transport: transport(func(q *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://example.net"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r := Request{Method: "GET", Path: "/rci/show/version"}.send(c, "lab.example.org")
	if r.Failure != "redirect" || calls != 1 {
		t.Fatal("redirect followed")
	}
}
func TestTrustAndPin(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec, _ := k.PublicKey.ECDH()
	p := fixture()
	p.TLSPin = ec.Bytes()
	cert := &x509.Certificate{PublicKey: &k.PublicKey}
	s := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	if p.verify(s) == nil {
		t.Fatal("untrusted")
	}
	s.VerifiedChains = [][]*x509.Certificate{{cert}}
	if p.verify(s) != nil {
		t.Fatal("trusted")
	}
	p.TLSPin[1] ^= 1
	if p.verify(s) == nil {
		t.Fatal("pin mismatch")
	}
}

func TestIsolatedStack(t *testing.T) {
	// Both sides use private in-memory IP stacks, local UDP only.
	serverKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	clientKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	p := fixture()
	p.PrivateKey = clientKey.Bytes()
	p.PeerKey = serverKey.PublicKey().Bytes()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := sock.LocalAddr().(*net.UDPAddr).Port
	sock.Close()
	up := func(addr string, cfg string) *netstack.Net {
		tun, stack, e := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(addr)}, nil, 1280)
		if e != nil {
			t.Fatal(e)
		}
		d := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(d.Close)
		if d.IpcSet(cfg) != nil || d.Up() != nil {
			t.Fatal("device setup")
		}
		return stack
	}
	server := up(p.Router, fmt.Sprintf("private_key=%x\nlisten_port=%d\nh1=100-200\npublic_key=%x\npreshared_key=%x\nallowed_ip=%s/32\n", serverKey.Bytes(), port, clientKey.PublicKey().Bytes(), p.PSK, p.Client))
	listener, e := server.ListenTCPAddrPort(netip.MustParseAddrPort(p.Router + ":443"))
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	go func() {
		c, e := listener.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("UnitA"))
	}()
	cfg, e := p.setup()
	if e != nil {
		t.Fatal(e)
	}
	cfg = strings.ReplaceAll(cfg, p.Endpoint, fmt.Sprintf("127.0.0.1:%d", port))
	client := up(p.Client, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	c, err := client.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(p.Router+":443"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 5)
	if _, err = io.ReadFull(c, buf); err != nil || string(buf) != "UnitA" {
		t.Fatal("tunnel read")
	}
}
