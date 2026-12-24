package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	ac "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	ad "github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	awgtest "github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	wc "golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	wd "golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

// Only memory queues. Nothing binds a kernel socket.
type end = bindtest.ChannelEndpoint
type msg struct {
	src  end
	data []byte
}
type queues map[end]chan msg
type mem struct {
	all    queues
	id     end
	closed chan struct{}
}

func (m *mem) BatchSize() int       { return 1 }
func (m *mem) SetMark(uint32) error { return nil }
func (m *mem) Close() error {
	if m.closed != nil {
		close(m.closed)
		m.closed = nil
	}
	return nil
}
func (m *mem) ParseEndpoint(s string) (wc.Endpoint, error) {
	a, e := netip.ParseAddrPort(s)
	return end(a.Port()), e
}
func (m *mem) Open(p uint16) ([]wc.ReceiveFunc, uint16, error) {
	done := make(chan struct{})
	m.closed = done
	return []wc.ReceiveFunc{func(b [][]byte, s []int, ep []wc.Endpoint) (int, error) {
		select {
		case <-done:
			return 0, net.ErrClosed
		case v := <-m.all[m.id]:
			s[0] = copy(b[0], v.data)
			ep[0] = v.src
			return 1, nil
		}
	}}, uint16(m.id), nil
}
func (m *mem) Send(bs [][]byte, ep wc.Endpoint) error {
	for _, b := range bs {
		select {
		case m.all[ep.(end)] <- msg{m.id, append([]byte(nil), b...)}:
		default:
			return fmt.Errorf("unknown or busy endpoint")
		}
	}
	return nil
}

type appBind struct{ *mem }

func (a appBind) ParseEndpoint(s string) (ac.Endpoint, error) { return a.mem.ParseEndpoint(s) }
func (a appBind) Send(b [][]byte, e ac.Endpoint) error        { return a.mem.Send(b, e) }
func (a appBind) Open(p uint16) ([]ac.ReceiveFunc, uint16, error) {
	f, n, e := a.mem.Open(p)
	return []ac.ReceiveFunc{func(b [][]byte, s []int, ep []ac.Endpoint) (int, error) {
		var tmp [1]wc.Endpoint
		count, err := f[0](b, s, tmp[:])
		ep[0] = tmp[0]
		return count, err
	}}, n, e
}

// Both hubs, the panel and all link endpoints are in memory.
func TestManagement(t *testing.T) {
	t.Run("WireGuard", func(t *testing.T) { management(t, false) })
	t.Run("AmneziaWG", func(t *testing.T) { management(t, true) })
}

type testDevice interface {
	IpcSet(string) error
	Up() error
	Close()
}

func management(t *testing.T, awg bool) {
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	key := func() *ecdh.PrivateKey {
		k, e := ecdh.X25519().GenerateKey(rand.Reader)
		check(e)
		return k
	}
	hub, mac, rtr := key(), key(), key()
	p := fixture()
	p.Client = "10.244.47.10"
	p.Router = "10.244.47.2"
	p.Options = nil
	p.PrivateKey = mac.Bytes()
	p.PeerKey = hub.PublicKey().Bytes()
	k1 := make([]byte, 32)
	rand.Read(k1)

	p.PSK = k1
	q := queues{51820: make(chan msg, 128), 2: make(chan msg, 128), 3: make(chan msg, 128)}
	var in <-chan []byte
	var out chan<- []byte
	var h testDevice
	var tuning string
	if awg {
		ht := awgtest.NewChannelTUN()
		in, out = ht.Inbound, ht.Outbound
		h = ad.NewDevice(ht.TUN(), appBind{&mem{q, 51820, nil}}, ad.NewLogger(ad.LogLevelSilent, ""))
		p.Options = map[string]string{"jc": "4", "jmin": "40", "jmax": "80", "s1": "52", "s2": "64", "h1": "131000011", "h2": "231000011", "h3": "331000011", "h4": "431000011"}
		for k, v := range p.Options {
			tuning += fmt.Sprintf("%s=%s\n", k, v)
		}
	} else {
		ht := tuntest.NewChannelTUN()
		in, out = ht.Inbound, ht.Outbound
		h = wd.NewDevice(ht.TUN(), &mem{q, 51820, nil}, wd.NewLogger(wd.LogLevelSilent, ""))
	}
	defer h.Close()
	// The router uses its own key pair with no preshared key.
	check(h.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=51820\n%spublic_key=%x\npreshared_key=%x\nallowed_ip=%s/32\npublic_key=%x\nallowed_ip=%s/32\n", hub.Bytes(), tuning, mac.PublicKey().Bytes(), k1, p.Client, rtr.PublicKey().Bytes(), p.Router)))
	check(h.Up())
	cl, rt := netip.MustParseAddr(p.Client), netip.MustParseAddr(p.Router)
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	var fwd, reply, blocked, reverse atomic.Int32
	// Model the policy only for the test flows below, not a production firewall.
	forwarderDone := make(chan struct{})
	go func() {
		defer close(forwarderDone)
		var port uint16
		for {
			select {
			case <-ctx.Done():
				return
			case b, ok := <-in:
				if !ok {
					return
				}
				if len(b) < 40 || b[0] != 0x45 || b[9] != 6 {
					continue
				}
				src, _ := netip.AddrFromSlice(b[12:16])
				dst, _ := netip.AddrFromSlice(b[16:20])
				sp, dp := binary.BigEndian.Uint16(b[20:]), binary.BigEndian.Uint16(b[22:])
				switch {
				case src == cl && dst == rt && dp == 443:
					port = sp
					fwd.Add(1)
				case src == rt && dst == cl && sp == 443 && dp == port && port != 0 && b[33]&16 != 0:
					reply.Add(1)
				case src == rt && dst == cl && dp == 443:
					reverse.Add(1)
					continue
				case src == cl && dst == rt && dp == 80:
					blocked.Add(1)
					continue
				default:
					continue
				}
				select {
				case out <- b:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	rtun, rs, e := netstack.CreateNetTUN([]netip.Addr{rt}, nil, 1280)
	check(e)
	r := ad.NewDevice(rtun, appBind{&mem{q, 2, nil}}, ad.NewLogger(ad.LogLevelSilent, ""))
	defer r.Close()
	check(r.IpcSet(fmt.Sprintf("private_key=%x\n%spublic_key=%x\nendpoint=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=25\n", rtr.Bytes(), tuning, hub.PublicKey().Bytes(), p.Endpoint, p.Client)))
	check(r.Up())
	ct, cs, e := netstack.CreateNetTUN([]netip.Addr{cl}, nil, 1280)
	check(e)
	c := ad.NewDevice(ct, appBind{&mem{q, 3, nil}}, ad.NewLogger(ad.LogLevelSilent, ""))
	defer c.Close()
	// Stop packet delivery before closing either simulated network stack.
	defer func() { cancel(); <-forwarderDone }()
	// A synthetic HTTPS challenge. Never use a router credential here.
	sk, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(e)
	pub, e := sk.PublicKey.ECDH()
	check(e)
	p.TLSPin = pub.Bytes()
	crt := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{p.Host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, crt, crt, &sk.PublicKey, sk)
	check(e)
	ce, e := x509.ParseCertificate(der)
	check(e)
	pool := x509.NewCertPool()
	pool.AddCert(ce)
	cfg, e := p.setup()
	check(e)
	check(c.IpcSet(cfg))
	check(c.Up())

	target := netip.AddrPortFrom(rt, 443)
	l, e := rs.ListenTCPAddrPort(target)
	check(e)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Host != p.Host {
			http.Error(w, "bad", 400)
			return
		}
		// No real credentials. Only the sequence and session cookie are exercised.
		if q.URL.Path != "/auth" || q.Method != "GET" {
			c, err := q.Cookie("test")
			if err != nil {
				http.Error(w, "no session", 401)
				return
			}
			if q.URL.Path == "/auth" && q.Method == "POST" && c.Value == "challenge" {
				http.SetCookie(w, &http.Cookie{Name: "test", Value: "active", Path: "/", Secure: true, HttpOnly: true})
				w.WriteHeader(204)
				return
			}
			if q.Method == "GET" && c.Value == "active" {
				fmt.Fprint(w, "{}")
				return
			}
			http.Error(w, "denied", 403)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "test", Value: "challenge", Path: "/", Secure: true, HttpOnly: true})
		w.Header().Set("X-NDM-Realm", "fixture")
		w.Header().Set("X-NDM-Challenge", "example")
		w.WriteHeader(401)
	})}
	go srv.Serve(tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: sk}}}))
	defer srv.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: p.Host, MinVersion: tls.VersionTLS12, RootCAs: pool, VerifyConnection: p.verify}, DialContext: func(ctx context.Context, n, s string) (net.Conn, error) {
		if s != p.Host+":443" {
			return nil, fmt.Errorf("unexpected dest")
		}
		return cs.DialContextTCPAddrPort(ctx, target)
	}}
	defer tr.CloseIdleConnections()
	jar, err := cookiejar.New(nil)
	check(err)
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second, Jar: jar}
	result := Request{Method: "GET", Path: "/auth"}.send(client, p.Host)
	t.Logf("test HTTPS via hub: status=%d challenge=%t error=%s allowed=%d replies=%d", result.Status, result.Challenge == "example", result.Failure, fwd.Load(), reply.Load())
	if result.Status != 401 || result.Realm != "fixture" || result.Challenge != "example" || fwd.Load() == 0 || reply.Load() == 0 {
		t.Fatal("no challenge")
	}
	login := Request{Method: "POST", Path: "/auth", Body: []byte("{}")}.send(client, p.Host)
	if !result.Cookie || login.Status != 204 {
		t.Fatal("test session failed")
	}
	for _, path := range []string{"version", "system", "interface", "ip/hotspot", "internet/status", "ipv6/prefixes", "ipv6/route", "ipv6/subnets"} {
		r := Request{Method: "GET", Path: "/rci/show/" + path}.send(client, p.Host)
		if r.Status != 200 || string(r.Data) != "{}" {
			t.Fatal("fixture read failed", path)
		}
	}
	t.Log("Synthetic session and eight reads OK")
	// Finish HTTPS while both devices and the hub are alive. Closing the
	// listener during device teardown used to race the final TCP reply.
	tr.CloseIdleConnections()
	check(srv.Shutdown(ctx))
	deny := func(from *netstack.Net, to netip.AddrPort, count *atomic.Int32) {
		ctx2, stop := context.WithTimeout(ctx, 350*time.Millisecond)
		defer stop()
		con, e := from.DialContextTCPAddrPort(ctx2, to)
		if e == nil {
			con.Close()
			t.Fatal("unexpected success")
		}
		if count.Load() == 0 {
			t.Fatal("no policy drop observed")
		}
	}
	deny(cs, netip.AddrPortFrom(rt, 80), &blocked)
	deny(rs, netip.AddrPortFrom(cl, 443), &reverse)
	t.Logf("simulated drops: client->HTTP=%d router->client new=%d", blocked.Load(), reverse.Load())
}
