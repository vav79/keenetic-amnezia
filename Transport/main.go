// User-mode, single-destination AmneziaWG transport for DomSet.
// The parent passes one private profile, then a short list of RCI requests
// over anonymous pipes. No proxy listener, route changes or resolver calls.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

type Profile struct {
	Client, Router, Endpoint, Host   string
	PrivateKey, PeerKey, PSK, TLSPin []byte
	Options                          map[string]string
}
type Request struct {
	Method, Path, Token string
	Body                []byte
}
type Reply struct {
	NDW4, NDW2       bool
	AuthData         string `json:",omitempty"`
	Status           int
	Realm, Challenge string
	Cookie           bool
	Data             []byte
	Failure          string
	Handshake        bool
	ConnectTimeout   bool
	TCPReady         bool
	TLSReady         bool
}

var param = regexp.MustCompile("^(jc|jmin|jmax|s[1-4]|h[1-4]|rekey_after_time|rekey_timeout|reject_after_time|keepalive_timeout|max_handshake_attempts|content_padding_addition)$")
var val = regexp.MustCompile("^[0-9]{1,10}(-[0-9]{1,10})?$")
var hostPattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.-]{1,251}[A-Za-z0-9]$")

func (p *Profile) setup() (string, error) {
	if len(p.TLSPin) == 0 {
		return "", pinError
	}
	return p.vpnSettings()
}

// TLS credentials are checked by the HTTPS client, separately from tunnel setup.
func (p *Profile) vpnSettings() (string, error) {
	endpoint, e := netip.ParseAddrPort(p.Endpoint)
	c, ce := netip.ParseAddr(p.Client)
	r, re := netip.ParseAddr(p.Router)
	fail := errors.New("invalid profile")
	if e != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().IsPrivate() || endpoint.Port() == 0 || ce != nil || re != nil || !c.Is4() || !r.Is4() || !c.IsPrivate() || !r.IsPrivate() || r == c || !hostPattern.MatchString(p.Host) || !strings.Contains(p.Host, ".") {
		return "", fail
	}
	for _, k := range [][]byte{p.PrivateKey, p.PeerKey, p.PSK} {
		if len(k) != 32 || bytes.Equal(k, make([]byte, 32)) {
			return "", fail
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(p.PrivateKey))
	for k, v := range p.Options {
		valid := param.MatchString(k) && val.MatchString(v)
		switch k {
		case "header_protection_key":
			key, err := hex.DecodeString(v)
			valid = err == nil && len(key) == 32
		case "random_trailers", "disable_cookies":
			valid = v == "true" || v == "false"
		}
		if !valid {
			return "", fail
		}
		fmt.Fprintf(&b, "%s=%s\n", k, v)
	}
	fmt.Fprintf(&b, "public_key=%s\npreshared_key=%s\nendpoint=%s\nallowed_ip=%s/32\n", hex.EncodeToString(p.PeerKey), hex.EncodeToString(p.PSK), endpoint, r)
	return b.String(), nil
}

var pinError = errors.New("TLS key mismatch")

func verifiedPanelKey(s tls.ConnectionState) ([]byte, error) {
	if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
		return nil, pinError
	}
	var data []byte
	switch k := s.PeerCertificates[0].PublicKey.(type) {
	case *rsa.PublicKey:
		data = x509.MarshalPKCS1PublicKey(k)
	case *ecdsa.PublicKey:
		k2, e := k.ECDH()
		if e != nil {
			return nil, pinError
		}
		data = k2.Bytes()
	default:
		return nil, pinError
	}
	return data, nil
}

func (p *Profile) verify(s tls.ConnectionState) error {
	data, err := verifiedPanelKey(s)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, p.TLSPin) {
		return pinError
	}
	return nil
}
func (q Request) valid() bool {
	if len(q.Token) > 4096 || strings.ContainsAny(q.Token, "\r\n") || len(q.Body) > 8192 {
		return false
	}
	if auditPath(q.Path) {
		return q.Method == "GET" && len(q.Body) == 0
	}
	switch q.Path {
	case "/auth":
		return q.Token == "" && ((q.Method == "POST" && len(q.Body) > 0) || (q.Method == "GET" && len(q.Body) == 0))
	case "/rci/show/version", "/rci/show/interface", "/rci/show/system", "/rci/show/ip/hotspot", "/rci/show/internet/status", "/rci/show/ipv6/prefixes", "/rci/show/ipv6/route", "/rci/show/ipv6/subnets":
		return q.Method == "GET" && len(q.Body) == 0
	}
	return false
}
func (q Request) send(c *http.Client, host string) Reply {
	if !q.valid() {
		return Reply{Failure: "invalid"}
	}
	req, err := http.NewRequest(q.Method, "https://"+host+q.Path, bytes.NewReader(q.Body))
	if err != nil {
		return Reply{Failure: "invalid"}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if q.Method == "POST" {
		req.Header.Set("Content-Type", "application/json")
	}
	if q.Token != "" {
		req.Header.Set("X-NDMA-TKN", q.Token)
	}
	if auditPath(q.Path) || strings.HasPrefix(q.Path, "/rci/show/ipv6/") {
		ctx, cancel := context.WithTimeout(req.Context(), sectionTimeout(q.Path))
		defer cancel()
		req = req.WithContext(ctx)
	}
	// No headers, addresses, payloads or credentials in connection diagnostics.
	var connected, secure atomic.Bool
	trace := httptrace.ClientTrace{
		TLSHandshakeStart: func() { connected.Store(true) },
		GotConn:           func(httptrace.GotConnInfo) { connected.Store(true); secure.Store(true) },
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &trace))
	resp, err := c.Do(req)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.Is(err, pinError) || errors.As(err, &certErr) {
			return Reply{Failure: "tls"}
		}
		return Reply{Failure: "transport", TCPReady: connected.Load(), TLSReady: secure.Load(), ConnectTimeout: errors.Is(err, context.DeadlineExceeded) && !connected.Load()}
	}
	defer resp.Body.Close()
	r := Reply{Status: resp.StatusCode, Realm: resp.Header.Get("X-NDM-Realm"), Challenge: resp.Header.Get("X-NDM-Challenge"), Cookie: resp.Header.Get("Set-Cookie") != "" && len(resp.Cookies()) > 0}
	if q.Path == "/auth" {
		if q.Method == "GET" {
			var err error
			r.NDW4, err = advertised(resp.Header)
			r.NDW2 = offersNDW2(resp.Header)
			if err != nil {
				return Reply{Failure: "auth-scheme"}
			}
		} else {
			r.AuthData = resp.Header.Get("X-NDM-Data")
			if len(r.AuthData) > 8192 {
				return Reply{Failure: "auth-scheme"}
			}
		}
	}
	if r.Status >= 300 && r.Status < 400 {
		return Reply{Failure: "redirect"}
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 8000001))
	if err != nil || len(payload) > 8000000 {
		return Reply{Failure: "invalid"}
	}
	if r.Status == 200 && q.Path != "/auth" {
		if auditPath(q.Path) {
			r.Data, _ = json.Marshal(projectAudit(q.Path, payload))
		} else {
			r.Data = payload
		}
	}
	return r
}
func handshook(dev *device.Device) bool {
	status, _ := dev.IpcGet()
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, "last_handshake_time_sec=") && line != "last_handshake_time_sec=0" {
			return true
		}
	}
	return false
}

// First enrollment has no saved panel key. Only the authenticated VPN peer
// and the TLS hostname anchored in the existing profile may be used. This
// process never accepts a request, credentials or a destination from the UI.
type panelProbe struct {
	Failure   string
	Status    int
	Handshake bool
	PublicKey []byte
}

func probeVPNPanel(c *http.Client, host string) panelProbe {
	req, err := http.NewRequest(http.MethodGet, "https://"+host+"/auth", nil)
	if err != nil {
		return panelProbe{Failure: "invalid"}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	client := *c
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.Is(err, pinError) || errors.As(err, &certErr) {
			return panelProbe{Failure: "tls"}
		}
		return panelProbe{Failure: "transport"}
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return panelProbe{Failure: "redirect"}
	}
	if res.StatusCode != http.StatusUnauthorized {
		return panelProbe{Status: res.StatusCode}
	}
	if res.TLS == nil {
		return panelProbe{Failure: "tls"}
	}
	key, err := verifiedPanelKey(*res.TLS)
	if err != nil {
		return panelProbe{Failure: "tls"}
	}
	return panelProbe{Status: res.StatusCode, PublicKey: key}
}

func main() {
	time.AfterFunc(100*time.Second, func() { os.Exit(1) })
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 32768), 131072)
	out := json.NewEncoder(os.Stdout)
	var p Profile
	if !in.Scan() || json.Unmarshal(in.Bytes(), &p) != nil {
		return
	}
	probeOnly := len(os.Args) == 2 && os.Args[1] == "--probe-vpn-panel"
	var ipc string
	var err error
	if probeOnly {
		if len(p.TLSPin) != 0 {
			return
		}
		ipc, err = p.vpnSettings()
	} else {
		ipc, err = p.setup()
	}
	if err != nil {
		out.Encode(Reply{Failure: "bad-profile"})
		return
	}
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(p.Client)}, nil, 1280)
	if err != nil {
		out.Encode(Reply{Failure: "stack"})
		return
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if dev.IpcSet(ipc) != nil || dev.Up() != nil {
		out.Encode(Reply{Failure: "device"})
		return
	}
	target := netip.AddrPortFrom(netip.MustParseAddr(p.Router), 443)
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: p.Host, MinVersion: tls.VersionTLS12, VerifyConnection: p.verify},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != p.Host+":443" {
				return nil, errors.New("target")
			}
			return stack.DialContextTCPAddrPort(ctx, target)
		}, MaxConnsPerHost: 1, MaxResponseHeaderBytes: 32768, DisableCompression: true}
	defer tr.CloseIdleConnections()
	if probeOnly {
		// Standard CA, expiry and ServerName checks still run before this callback.
		tr.TLSClientConfig.VerifyConnection = func(s tls.ConnectionState) error {
			_, err := verifiedPanelKey(s)
			return err
		}
		result := probeVPNPanel(&http.Client{Transport: tr, Timeout: 12 * time.Second}, p.Host)
		result.Handshake = handshook(dev)
		out.Encode(result)
		return
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: tr, Timeout: 12 * time.Second, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Up to four account exchanges, five base reads and optional IPv6 and security reads.
	for i := 0; i < 12+len(auditPaths) && in.Scan(); i++ {
		var q Request
		if json.Unmarshal(in.Bytes(), &q) != nil {
			return
		}
		r := q.send(c, p.Host)
		if r.Failure == "transport" {
			r.Handshake = handshook(dev)
		}
		if out.Encode(r) != nil || r.Failure != "" {
			return
		}
	}
}
