package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAvailabilityRetries(t *testing.T) {
	for _, c := range []struct {
		op                string
		err               error
		uncertain, always bool
		attempts          int
	}{
		{"read", transient, false, false, 2}, {"control", transient, false, true, 2},
		{"read", transient, true, false, 1}, {"read", limited, false, false, 1},
		{"read", panelStatus(401, true), false, false, 1}, {"read", panelStatus(403, false), false, false, 1},
		{"read", pinError, false, false, 1}, {"read", blocked, false, false, 1},
		{"probeAccount", transient, false, false, 1}, {"start", transient, false, false, 1},
		{"assign", transient, false, false, 1}, {"blockInternet", transient, false, false, 1},
		{"retire", transient, false, false, 1}, {"create", transient, false, false, 1},
	} {
		t.Run(c.op+"-"+c.err.Error(), func(t *testing.T) {
			q := command{Op: c.op, Pin: "pin-for-lab", Management: "mock", Router: "10.1.1.2", Token: "not-in-history"}
			calls, pauses := 0, 0
			r := monitored(q, func(next command) (report, error) {
				if next.Pin != q.Pin || next.Management != q.Management || next.Router != q.Router {
					t.Fatal("route changed")
				}
				calls++
				if next.trace != nil {
					next.trace.handshake = true
					next.trace.timeout = true
					next.trace.authUncertain = c.uncertain
				}
				if calls == 1 || c.always {
					return report{Pin: "never-echo-pin", Snapshot: "never-cache"}, c.err
				}
				return report{Model: "Lab"}, nil
			}, func(d time.Duration) {
				if d < time.Second {
					t.Fatal("no backoff")
				}
				pauses++
			})
			if calls != c.attempts || pauses != c.attempts-1 {
				t.Fatal("wrong attempts", calls, pauses)
			}
			b, _ := json.Marshal(r)
			for _, bad := range []string{"not-in-history", "never-echo-pin", "never-cache", "10.1.1.2"} {
				if strings.Contains(string(b), bad) {
					t.Fatal("unexpected data")
				}
			}
			if c.op != "read" && c.op != "control" {
				if r.Check != nil {
					t.Fatal("recorded non-poll")
				}
				return
			}
			if r.Check == nil || r.Check.Attempts != calls || r.Check.OK != (calls == 2 && !c.always) {
				t.Fatal("status mismatch")
			}
			if calls == 2 && !strings.Contains(r.Check.First, "тайм-аут TCP") {
				t.Fatal("missing first timeout")
			}
		})
	}
}
func TestAvailabilityPath(t *testing.T) {
	for _, row := range []struct {
		p                pollTrace
		include, exclude string
	}{
		{pollTrace{vpn: true, timeout: true}, "обмен не подтверждён", "VPN на связи"},
		{pollTrace{vpn: true, handshake: true, timeout: true}, "тайм-аут TCP", "вход подтвержден"},
		{pollTrace{vpn: true, connected: true}, "TLS не подтверждён", "тайм-аут TCP"},
		{pollTrace{vpn: true, verified: true}, "TLS установлен", "вход подтвержден"},
		{pollTrace{vpn: true, replied: true}, "HTTPS отвечает", "тайм-аут TCP"},
		{pollTrace{timeout: true}, "Частная сеть", "VPS"},
	} {
		value := row.p.path(false)
		if !strings.Contains(value, row.include) || strings.Contains(value, row.exclude) {
			t.Fatal(value)
		}
	}
}

type deadlineTransport struct{}

func (deadlineTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, context.DeadlineExceeded
}
func TestReadTimeoutTrace(t *testing.T) {
	for _, post := range []bool{false, true} {
		a := routerAPI{hc: &http.Client{Transport: deadlineTransport{}}, trace: &pollTrace{vpn: true}, handshake: func() bool { return true }, host: "panel.invalid"}
		var body any
		if post {
			body = object{"login": "lab"}
		}
		_, _, err := a.sendOnce("/auth", body)
		if !errors.Is(err, transient) || a.trace.authUncertain != post || !a.trace.timeout || !a.trace.handshake || a.trace.connected {
			t.Fatal("invalid timeout stage")
		}
	}
}
func TestCounterChanges(t *testing.T) {
	sample := func(value any, name string, n int) object {
		peers := []any{}
		for i := 0; i < n; i++ {
			peers = append(peers, object{"public-key": "secret-peer-identity", "rxbytes": value, "txbytes": 1024})
		}
		return object{"Wireguard3": object{"state": "up", "description": name, "wireguard": object{"peer": peers}}}
	}
	prev := pollTrace{}
	prev.compare(sample("12000000001", "test-name", 1), 500)
	if prev.notice != "" || strings.Contains(prev.counters, "test-name") || strings.Contains(prev.counters, "secret-peer-identity") {
		t.Fatal("invalid baseline")
	}
	for _, row := range []struct {
		value     any
		name      string
		n, uptime int
		contains  string
	}{
		{"100", "test-name", 1, 600, "Wireguard3"}, {"13000000000", "test-name", 1, 600, ""},
		{nil, "test-name", 1, 600, ""}, {"invalid", "test-name", 1, 600, ""}, {-1, "test-name", 1, 600, ""},
		{"12", "new", 1, 600, ""}, {"12", "test-name", 2, 600, ""}, {"12", "test-name", 1, 120, "перезагрузка"},
	} {
		tr := pollTrace{previous: prev.counters}
		tr.compare(sample(row.value, row.name, row.n), row.uptime)
		if row.contains == "" && tr.notice != "" || !strings.Contains(tr.notice, row.contains) {
			t.Fatal(row, tr.notice)
		}
	}
}

func TestReadOnlyAuditChallenge(t *testing.T) {
	for _, test := range []struct {
		op    string
		first int
		want  int
	}{{"securityAudit", 504, 2}, {"securityAudit", 403, 1}, {"securityAudit", 429, 1}, {"applySecurity", 504, 1}, {"control", 504, 1}} {
		attempts := 0
		a := routerAPI{host: "panel.invalid", hc: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" || r.URL.Path != "/auth" {
				t.Fatal("unexpected credential submission")
			}
			attempts++
			return &http.Response{StatusCode: test.first, Body: http.NoBody, Header: make(http.Header)}, nil
		})}}
		err := a.signIn(command{Op: test.op, Profile: &Profile{}, User: "test", V4Key: "unused"})
		if attempts != test.want || err == nil {
			t.Errorf("%s %d: attempts=%d", test.op, test.first, attempts)
		}
	}
}
