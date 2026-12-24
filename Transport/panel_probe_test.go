package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type panelTransport func(*http.Request) (*http.Response, error)

func (f panelTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestVPNPanelProbe(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	cert := srv.Certificate()
	for _, tc := range []struct {
		code     int
		verified bool
		failure  string
		hasKey   bool
	}{
		{401, true, "", true}, {401, false, "tls", false}, {403, true, "", false}, {429, true, "", false}, {302, true, "redirect", false}, {200, true, "", false},
	} {
		calls := 0
		client := &http.Client{Transport: panelTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Method != "GET" || req.URL.String() != "https://test.example.org/auth" || req.Body != nil || len(req.Header) != 2 || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" || req.Header.Get("X-NDMA-TKN") != "" {
				t.Fatal("unexpected request")
			}
			s := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
			if tc.verified {
				s.VerifiedChains = [][]*x509.Certificate{{cert}}
			}
			return &http.Response{TLS: s, StatusCode: tc.code, Body: io.NopCloser(strings.NewReader("never returned")), Header: http.Header{"Location": []string{"https://example.net"}}}, nil
		})}
		r := probeVPNPanel(client, "test.example.org")
		if calls != 1 || r.Failure != tc.failure || (len(r.PublicKey) > 0) != tc.hasKey {
			t.Fatal(tc.code, tc.verified, r.Failure)
		}
		if tc.hasKey {
			profile := fixture()
			profile.TLSPin = r.PublicKey
			if profile.verify(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}) != nil {
				t.Fatal("key format")
			}
			if bytes.Contains(r.PublicKey, []byte("never returned")) {
				t.Fatal("body leaked")
			}
		}
	}
	p := fixture()
	p.TLSPin = nil
	if _, err := p.setup(); err == nil {
		t.Fatal("unpinned session accepted")
	}
}
