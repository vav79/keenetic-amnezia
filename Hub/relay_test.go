package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ac "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	ad "github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func udpPort(t *testing.T) int {
	s, e := net.ListenPacket("udp4", "127.0.0.1:0")
	must(t, e)
	defer s.Close()
	return s.LocalAddr().(*net.UDPAddr).Port
}
func key(t *testing.T) *ecdh.PrivateKey {
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, e)
	return k
}
func labDevice(t *testing.T, ip, settings string) *netstack.Net {
	dev, ns, e := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(ip)}, nil, 1280)
	must(t, e)
	wg := ad.NewDevice(dev, ac.NewDefaultBind(), ad.NewLogger(ad.LogLevelSilent, ""))
	t.Cleanup(wg.Close)
	if wg.IpcSet(settings) != nil {
		t.Fatal("lab peer config")
	}
	must(t, wg.Up())
	return ns
}
func syntheticHTTPS(t *testing.T, ns *netstack.Net, ip, id string) func(*netstack.Net, time.Duration) bool {
	target := netip.MustParseAddrPort(ip + ":443")
	listen, e := ns.ListenTCPAddrPort(target)
	must(t, e)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, id) }))
	srv.Listener.Close()
	srv.Listener = listen
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return func(from *netstack.Net, wait time.Duration) bool {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.DisableKeepAlives = true
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return from.DialContextTCPAddrPort(ctx, target)
		}
		defer tr.CloseIdleConnections()
		c := http.Client{Transport: tr, Timeout: wait}
		resp, e := c.Get("https://127.0.0.1/auth")
		if e != nil {
			return false
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(resp.Body)
		return e == nil && string(b) == id
	}
}
func privateKey(t *testing.T, dir, name string) []byte {
	data, e := os.ReadFile(filepath.Join(dir, name+".conf"))
	must(t, e)
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "PrivateKey = "); ok {
			raw, e := base64.StdEncoding.DecodeString(v)
			must(t, e)
			return raw
		}
	}
	t.Fatal("missing test key")
	return nil
}
func TestCoexistence(t *testing.T) {
	t.Run("WireGuard", func(t *testing.T) { testCoexistence(t, false) })
	t.Run("AmneziaWG", func(t *testing.T) { testCoexistence(t, true) })
}
func testCoexistence(t *testing.T, awg bool) {
	a, b := key(t), key(t)
	port := udpPort(t)
	// An independent AmneziaWG pair with its own keys and non-default parameters.
	const tune = "jc=4\njmin=40\njmax=80\ns1=52\ns2=64\nh1=131000011\nh2=231000011\nh3=331000011\nh4=431000011\n"
	oldServer := labDevice(t, "10.176.201.2", fmt.Sprintf("private_key=%x\nlisten_port=%d\n%spublic_key=%x\nallowed_ip=10.176.201.3/32\n", a.Bytes(), port, tune, b.PublicKey().Bytes()))
	oldClient := labDevice(t, "10.176.201.3", fmt.Sprintf("private_key=%x\n%spublic_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=10.176.201.2/32\n", b.Bytes(), tune, a.PublicKey().Bytes(), port))
	oldGet := syntheticHTTPS(t, oldServer, "10.176.201.2", "existing-awg")
	check := func(stage string) {
		t.Helper()
		if !oldGet(oldClient, 15*time.Second) {
			t.Fatal(stage, "old AWG stopped")
		}
		t.Log("AWG HTTPS OK", stage)
	}
	check("before")
	dir := filepath.Join(t.TempDir(), "one")
	l := layout{Amnezia: awg, Server: "8.8.8.8", Port: udpPort(t), Segment: 201}
	must(t, prepare(dir, l, false))
	l, e := load(dir)
	must(t, e)
	blocked := l
	blocked.Port = port
	if d, e := startRelay(blocked, &endpointBind{ip: netip.MustParseAddr("127.0.0.1")}); e == nil {
		d.Close()
		t.Fatal("reused occupied port")
	}
	check("after refused port collision")
	hub, e := startRelay(l, &endpointBind{ip: netip.MustParseAddr("127.0.0.1")})
	must(t, e)
	defer hub.Close()
	server, e := ecdh.X25519().NewPrivateKey(l.Key)
	must(t, e)
	attach := func(l layout, name string) *netstack.Net {
		peer := l.Peers[name]
		route := l.ip(2) + "/32"
		if name == "router" {
			route = l.ip(0) + "/24"
		}
		return labDevice(t, l.ip(peer.ID), fmt.Sprintf(l.vpnOptions()+"private_key=%x\npublic_key=%x\npreshared_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=%s\npersistent_keepalive_interval=25\n", privateKey(t, dir, name), server.PublicKey().Bytes(), peer.PSK, l.Port, route))
	}
	router := attach(l, "router")
	pc := attach(l, "client")
	get := syntheticHTTPS(t, router, l.ip(2), "domset")
	time.Sleep(250 * time.Millisecond)
	if !get(pc, 12*time.Second) {
		t.Fatal("new management HTTPS")
	}
	check("during")
	must(t, change(dir, "tablet", true))
	n, e := load(dir)
	must(t, e)
	must(t, update(hub, l, n))
	extra := attach(n, "tablet")
	if !get(extra, 15*time.Second) {
		t.Fatal("guest HTTPS")
	}
	must(t, change(dir, "tablet", false))
	r, e := load(dir)
	must(t, e)
	must(t, update(hub, n, r))
	if get(extra, 600*time.Millisecond) || !get(pc, 15*time.Second) {
		t.Fatal("selective revoke")
	}
	check("after access changes")
	hub.Close()
	check("after stop")
}
