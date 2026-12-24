package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const firstAP = "WifiMaster0/AccessPoint0"
const secondAP = "WifiMaster1/AccessPoint0"

type securityFixture struct {
	data                            auditData
	model, os, pin, mgmt            string
	count, sessions, read, mappings int
	running, saved                  securityFlags
	fail                            string
	writes                          [][]string
}

func fixtureSecurity() (*securityFixture, command) {
	f := &securityFixture{
		model: "Router", os: "5.2.2", pin: "pinned", mgmt: "10.1.1.1",
		data: auditData{
			"/rci/service":        {"http": true, "telnet": true, "upnp": true},
			"/rci/ip/http":        {"security-level": object{"private": true}, "ssl": object{"enable": true}, "lockout-policy": object{"enable": true}, "webdav": object{"security-level": object{"public": true}}},
			"/rci/ip/telnet":      {"security-level": object{"private": true}},
			"/rci/ip/ssh":         {"security-level": object{"private": true}},
			"/rci/cloud/control2": {"security-level": object{"public": true}},
			"/rci/interface": {
				firstAP:  object{"wps": object{"enabled": true}, "encryption": object{"enable": true}},
				secondAP: object{"wps": object{"enabled": true}, "encryption": object{"enable": true}},
			}}}
	q := command{Op: "securityAudit", Pin: f.pin, Model: f.model, Router: f.mgmt, Host: "router.test", Management: "fixture", User: "tester"}
	return f, q
}
func (f *securityFixture) get(path string) (object, error) {
	switch path {
	case "version":
		return object{"model": f.model, "title": f.os}, nil
	case "interface":
		return object{firstAP: object{"state": "up"}, secondAP: object{"state": "up"}, "Wireguard3": object{"address": f.mgmt, "state": "up"}}, nil
	}
	return nil, blocked
}
func (f *securityFixture) auditSections(status map[string]int) auditData {
	f.read++
	data := auditData{}
	for k, v := range f.data {
		status[k] = 200
		b, _ := json.Marshal(v)
		data[k] = projectAudit(k, b)
	}
	return data
}
func (f *securityFixture) mappingCount() int { return f.mappings }
func (f *securityFixture) securityFlags(startup bool) securityFlags {
	if startup && f.saved != nil {
		return f.saved
	}
	if !startup && f.running != nil {
		return f.running
	}
	return securityFlags{firstAP: false, secondAP: false, telnetID: false, upnpID: false}
}
func (f *securityFixture) tokenCount() int     { return f.count }
func (f *securityFixture) verifiedPin() string { return f.pin }
func (f *securityFixture) reconnect() error {
	f.sessions++
	if f.fail == "reopen" {
		return transient
	}
	if f.fail == "pin" {
		f.pin = "new"
	}
	if f.fail == "other" {
		f.data["/rci/service"]["telnet"] = false
	}
	return nil
}
func (f *securityFixture) apply(lines []string) error {
	f.writes = append(f.writes, lines)
	for i, line := range lines {
		switch line {
		case "system configuration save":
			if f.fail == "save" {
				return transient
			}
			if f.fail == "post" {
				f.mgmt = "changed"
			}
		case "no service telnet", "no service upnp":
			if f.fail != "unchanged" {
				delete(f.data["/rci/service"], strings.Fields(line)[2])
			}
		case "interface " + firstAP + " no wps", "interface " + secondAP + " no wps":
			if f.fail == "omitted" {
				delete(at(f.data["/rci/interface"], strings.Fields(line)[1]), "wps")
				continue
			}
			if f.fail == "write" {
				return transient
			}
			if f.fail != "partial" || i == 0 {
				at(f.data["/rci/interface"], strings.Fields(line)[1], "wps")["enabled"] = false
			}
		default:
			return blocked
		}
	}
	return nil
}
func selectedSecurity(r report, q command, ids ...string) command {
	q.Op = "applySecurity"
	q.Selected = ids
	q.Issued = r.Hardening.Issued
	q.Revision = r.Revision
	q.Confirm = true
	return q
}
func TestSecurityApplyAndRefresh(t *testing.T) {
	f, q := fixtureSecurity()
	r, err := runSecurity(f, q)
	if err != nil || !r.Writable || len(f.writes) != 0 || !reflect.DeepEqual(r.Hardening.Actions, []string{firstAP, secondAP, telnetID, upnpID}) || len(r.Hardening.Advice) != 4 {
		t.Fatalf("plan %+v %v", r.Hardening, err)
	}
	job := selectedSecurity(r, q, secondAP)
	next, err := runSecurity(f, job)
	if err != nil || f.sessions != 2 || f.read != 4 || !reflect.DeepEqual(f.writes, [][]string{{"interface " + secondAP + " no wps"}, {"system configuration save"}}) || !reflect.DeepEqual(next.Hardening.Actions, []string{firstAP, telnetID, upnpID}) || next.Revision == r.Revision {
		t.Fatalf("refresh %+v %v", next.Hardening, err)
	}
	if _, err = runSecurity(f, job); err == nil || len(f.writes) != 2 {
		t.Fatal("replay")
	}
	done, err := runSecurity(f, selectedSecurity(next, q, firstAP))
	if err != nil || !done.Writable || len(done.Hardening.Actions) != 2 || f.sessions != 4 {
		t.Fatal("last AP")
	}
}
func TestSecurityRefusesUnsafePlan(t *testing.T) {
	tests := map[string]func(*securityFixture, *command){
		"no confirmation":       func(_ *securityFixture, q *command) { q.Confirm = false },
		"missing":               func(_ *securityFixture, q *command) { q.Selected = nil },
		"duplicate":             func(_ *securityFixture, q *command) { q.Selected = []string{firstAP, firstAP} },
		"foreign":               func(_ *securityFixture, q *command) { q.Host = "different.test" },
		"user":                  func(_ *securityFixture, q *command) { q.User = "other" },
		"changed management":    func(f *securityFixture, _ *command) { f.mgmt = "another" },
		"different certificate": func(f *securityFixture, _ *command) { f.pin = "changed" },
		"model":                 func(f *securityFixture, _ *command) { f.model = "other" },
		"older OS":              func(f *securityFixture, _ *command) { f.os = "4.3" },
		"service drift":         func(f *securityFixture, _ *command) { f.data["/rci/service"]["ftp"] = true },
		"no ssl":                func(f *securityFixture, _ *command) { at(f.data["/rci/ip/http"], "ssl")["enable"] = false },
		"incomplete":            func(f *securityFixture, _ *command) { delete(f.data, "/rci/interface") },
		"no tokens":             func(f *securityFixture, _ *command) { f.count = -1 },
		"expired":               func(_ *securityFixture, q *command) { q.Issued = time.Now().Unix() - 301 },
		"future":                func(_ *securityFixture, q *command) { q.Issued = time.Now().Unix() + 301 },
		"local":                 func(_ *securityFixture, q *command) { q.PrivateRead = true; q.Management = "" },
		"inactive":              func(_ *securityFixture, q *command) { q.Selected = []string{"WifiMaster0/AccessPoint3"} },
		"wrong interface":       func(_ *securityFixture, q *command) { q.Selected = []string{"Wireguard3"} },
		"malformed":             func(_ *securityFixture, q *command) { q.Selected = []string{firstAP + "\nother"} },
		"untrusted preview":     func(_ *securityFixture, q *command) { q.Op = "securityAudit" },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			f, q := fixtureSecurity()
			r, err := runSecurity(f, q)
			if err != nil {
				t.Fatal(err)
			}
			job := selectedSecurity(r, q, firstAP)
			change(f, &job)
			if _, err := runSecurity(f, job); err == nil || len(f.writes) != 0 {
				t.Fatal("unexpected write")
			}
		})
	}
}
func TestSecurityAmbiguousNeverReplays(t *testing.T) {
	for _, fail := range []string{"write", "partial", "reopen", "pin", "other", "save", "post"} {
		t.Run(fail, func(t *testing.T) {
			f, q := fixtureSecurity()
			r, _ := runSecurity(f, q)
			f.fail = fail
			want := 1
			if fail == "save" || fail == "post" {
				want = 2
			}
			job := selectedSecurity(r, q, firstAP, secondAP)
			result := monitored(job, func(job command) (report, error) { return runSecurity(f, job) }, func(time.Duration) { t.Fatal("retry") })
			if !strings.Contains(result.Error, "не подтверждён") || len(f.writes) != want || result.Hardening != nil {
				t.Fatalf("%v %v", result.Error, f.writes)
			}
		})
	}
}
func TestSecurityTokenProjectionAndLimits(t *testing.T) {
	for raw, want := range map[string]int{"{}": 0, "null": -1, "[]": -1, "": -1, "{\"error\":1}": -1, "{\"1\":{}}": -1, "{\"4\":{\"id\":4,\"user-data\":\"private-label\"}}": 1} {
		if countTokens([]byte(raw)) != want {
			t.Fatal(raw)
		}
	}
	for _, reason := range []string{"private", "incomplete", "unconfirmed", "unsupported", "unencrypted", "tokens"} {
		f, q := fixtureSecurity()
		switch reason {
		case "private":
			q.PrivateRead = true
			q.Management = ""
		case "incomplete":
			delete(f.data, "/rci/ip/http")
		case "unconfirmed":
			f.mgmt = "another"
		case "unsupported":
			f.os = "4.4"
		case "unencrypted":
			for _, v := range f.data["/rci/interface"] {
				at(v.(object), "encryption")["enable"] = false
			}
		case "tokens":
			f.count = -1
		}
		r, e := runSecurity(f, q)
		if reason == "unencrypted" && e == nil && reflect.DeepEqual(r.Hardening.Actions, []string{telnetID, upnpID}) {
			continue
		}
		if e != nil || r.Writable || r.Hardening.Limit == "" || len(r.Hardening.Actions) > 0 {
			t.Fatalf("unsafe %s", reason)
		}
	}
}
func TestSecurityTLSReadOnly(t *testing.T) {
	f, q := fixtureSecurity()
	f.data["/rci/interface"][firstAP].(object)["ssid"] = "hidden-network"
	var mu sync.Mutex
	calls := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		path := r.URL.Path
		calls[path]++
		if r.Method != "GET" || r.URL.RawQuery != "" {
			t.Error("unexpected request")
		}
		switch path {
		case "/rci/show/versions":
			t.Error("unexpected endpoint")
		case "/rci/show/interface", "/rci/show/version":
			m, _ := f.get(strings.TrimPrefix(path, "/rci/show/"))
			json.NewEncoder(w).Encode(m)
		case "/rci/show/upnp/redirect":
			fmt.Fprint(w, "{}")
		case "/rci/show/authentication/token":
			fmt.Fprint(w, "{\"8\":{\"id\":8,\"user-data\":\"secret-name\",\"fingerprint\":\"secret-fingerprint\",\"truncated-value\":\"secret-token\"}}")
		default:
			if !auditPath(path) {
				t.Error("unapproved request")
			}
			json.NewEncoder(w).Encode(f.data[path])
		}
	}))
	defer srv.Close()
	a := &routerAPI{hc: srv.Client(), host: strings.TrimPrefix(srv.URL, "https://"), pin: f.pin}
	r, e := runSecurity(a, q)
	b, _ := json.Marshal(r)
	mu.Lock()
	defer mu.Unlock()
	if e != nil || len(calls) != 10 || !strings.Contains(r.Hardening.Tokens, "· 1") || strings.Contains(string(b), "secret-") || strings.Contains(string(b), "hidden-network") {
		t.Fatal("untrusted response or sensitive fields", e)
	}
	for path, n := range calls {
		if n != 1 {
			t.Error(path)
		}
	}
}

func TestSecuritySectionAvailability(t *testing.T) {
	for _, tc := range []struct {
		name, path    string
		code          int
		active, allow bool
	}{
		{"unlisted ssh", "/rci/ip/ssh", 404, false, true},
		{"enabled ssh", "/rci/ip/ssh", 404, true, false},
		{"access denied", "/rci/ip/ssh", 403, false, false},
		{"timeout", "/rci/ip/ssh", 0, false, false},
		{"malformed", "/rci/ip/ssh", 200, false, false},
		{"cloud", "/rci/cloud/control2", 404, false, false},
		{"inventory", "/rci/service", 404, false, false},
		{"settings", "/rci/ip/http", 404, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, q := fixtureSecurity()
			if tc.active {
				f.data["/rci/service"]["ssh"] = true
			}
			state, err := inspectSecurity(f, q)
			if err != nil {
				t.Fatal(err)
			}
			full := state.revision(q, 1)
			delete(state.data, tc.path)
			state.status[tc.path] = tc.code
			r := state.plan(q, 1)
			if r.Revision == full || r.Writable != tc.allow || r.Security.Partial == tc.allow {
				t.Fatal(r.Hardening.Limit, r.Security.Summary)
			}
			if tc.allow {
				if !strings.Contains(r.Security.Detail, "HTTP 404") || len(r.Hardening.Actions) != 4 {
					t.Fatal("missing disclosure")
				}
			} else if strings.Contains(r.Hardening.Limit, "HTTPS") || len(r.Hardening.Actions) > 0 {
				t.Fatal("misleading reason or unsafe action")
			}
		})
	}
}

// Exercise the real RCI transport against a local TLS fixture, including
// the response shape seen on a router. No router, credentials or profile.
func TestSecurityTLSOmittedWPSReadback(t *testing.T) {
	f, q := fixtureSecurity()
	var mu sync.Mutex
	changed, saved := false, false
	var commands []string
	config := func(off bool) string {
		raw := "interface Wireguard3\n    up\n!\nservice http\nservice telnet\nservice upnp\n"
		for _, id := range []string{firstAP, secondAP} {
			raw += "interface " + id + "\n    ssid test-private\n    encryption wpa2\n"
			if !off {
				raw += "    wps\n"
			}
			raw += "    up\n!\n"
		}
		return raw
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		enc := json.NewEncoder(w)
		path := r.URL.Path
		if r.Method == "POST" && path == "/rci/" {
			var items []map[string]string
			if json.NewDecoder(r.Body).Decode(&items) != nil {
				t.Error("parse failed")
				w.WriteHeader(400)
				return
			}
			var replies []object
			for _, cmd := range items {
				line := cmd["parse"]
				commands = append(commands, line)
				resp := object{}
				switch line {
				case "interface " + firstAP + " no wps", "interface " + secondAP + " no wps":
					if saved {
						t.Error("replayed write")
					}
					delete(at(f.data["/rci/interface"], strings.Fields(line)[1]), "wps")
					changed = true
				case "show running-config":
					resp["output"] = config(changed)
				case "system configuration save":
					if !changed || saved {
						t.Error("unexpected save")
					}
					saved = true
				default:
					t.Error("unexpected write")
				}
				replies = append(replies, resp)
			}
			enc.Encode(replies)
			return
		}
		if r.Method != "GET" {
			t.Error("unexpected method")
			w.WriteHeader(400)
			return
		}
		switch path {
		case "/rci/show/version", "/rci/show/interface":
			data, _ := f.get(strings.TrimPrefix(path, "/rci/show/"))
			enc.Encode(data)
		case "/rci/show/authentication/token":
			enc.Encode(object{})
		case "/rci/show/upnp/redirect":
			enc.Encode([]object{{"description": "private-port"}})
		case "/ci/startup-config.txt":
			fmt.Fprint(w, config(saved))
		default:
			if !auditPath(path) {
				t.Error("unexpected path")
			}
			enc.Encode(f.data[path])
		}
	}))
	defer server.Close()
	fresh := func(pin string) (*routerAPI, error) {
		return &routerAPI{hc: server.Client(), host: strings.TrimPrefix(server.URL, "https://"), pin: pin, close: func() {}}, nil
	}
	a, _ := fresh(f.pin)
	a.reopen = fresh
	initial, err := runSecurity(a, q)
	if err != nil || !reflect.DeepEqual(initial.Hardening.Actions, []string{firstAP, secondAP, telnetID}) {
		t.Fatal(err)
	}
	done, err := runSecurity(a, selectedSecurity(initial, q, firstAP, secondAP))
	if err != nil || a.retries != 2 || !reflect.DeepEqual(done.Hardening.Actions, []string{telnetID}) {
		t.Fatal(err)
	}
	again, err := runSecurity(a, q)
	if err != nil || again.Hardening.Storage == "" || again.Hardening.Storage != done.Hardening.Storage {
		t.Fatal(err)
	}
	b, _ := json.Marshal(again)
	if strings.Contains(string(b), "test-private") || strings.Contains(string(b), "private-port") {
		t.Fatal("sensitive data in report")
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(commands, []string{"interface " + firstAP + " no wps", "interface " + secondAP + " no wps", "show running-config", "system configuration save", "show running-config", "show running-config"}) {
		t.Fatal("unexpected command sequence")
	}
}
