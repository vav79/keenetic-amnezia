package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPanelProbeBeforeEnrollment(t *testing.T) {
	for _, status := range []int{401, 403, 429, 302, 200, 503} {
		var hits atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.Method != "GET" || r.URL.RequestURI() != "/auth" || r.ContentLength != 0 || r.Header.Get("Authorization") != "" || r.Header.Get("X-NDMA-TKN") != "" || r.Header.Get("Cookie") != "" {
				t.Error("credential-bearing or unexpected probe")
			}
			w.WriteHeader(status)
		}))
		a := &routerAPI{hc: server.Client(), host: server.Listener.Addr().String()}
		result, e := a.probePanel()
		if hits.Load() != 1 || (status == 401) != (e == nil) || (status == 401) != (result.Pin != "") || result.Enrollment != "" {
			t.Fatalf("unexpected result for HTTP %d", status)
		}
		server.Close()
	}
}
func TestPanelProbeRejectsMixedInput(t *testing.T) {
	for _, q := range []command{{User: "example"}, {Token: "example"}, {Confirm: true}, {ExplicitNDW2: true}, {Profile: &Profile{}}, {V4Key: "x"}, {Digest: "x"}, {Realm: "x"}, {NewPassword: []byte("x")}} {
		q.Op = "probePanel"
		if _, err := execute(q); !errors.Is(err, blocked) {
			t.Fatal("unexpected credential-bearing request", err)
		}
	}
	if _, err := execute(command{Op: "probePanel"}); !errors.Is(err, missingManagement) {
		t.Fatal("implicit local route")
	}
	if _, err := execute(command{Op: "probePanel", PrivateRead: true, Management: "fake"}); !errors.Is(err, blocked) {
		t.Fatal("mixed LAN and VPN")
	}
	if _, err := execute(command{Op: "probePanel", PrivateRead: true, Host: "example.org", Router: "203.0.113.1"}); err == nil {
		t.Fatal("public route")
	}
	if _, err := execute(command{Op: "probePanel", Management: managementFixture(), Host: "lab.invalid", Router: "10.77.1.3"}); err == nil {
		t.Fatal("wrong /32 accepted")
	}
}
func TestSeparateAWGSlot(t *testing.T) {
	file := managementFixture()
	a, e := inspectManagement(file, "")
	if e != nil || !a.Amnezia {
		t.Fatal("not identified", e)
	}
	plain := file[:strings.Index(file, "Jc=")] + file[strings.Index(file, "[Peer]"):]
	m, e := inspectManagement(plain, "")
	if e != nil || m.Amnezia || a.Router != m.Router {
		t.Fatal("WG recognition", e)
	}
}
