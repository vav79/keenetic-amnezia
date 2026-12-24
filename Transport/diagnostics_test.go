package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strings"
	"testing"
)

type deadlineStage bool

func (connected deadlineStage) RoundTrip(req *http.Request) (*http.Response, error) {
	if connected {
		httptrace.ContextClientTrace(req.Context()).TLSHandshakeStart()
	}
	return nil, context.DeadlineExceeded
}
func TestPanelTimeout(t *testing.T) {
	for _, connected := range []bool{false, true} {
		r := (Request{Method: "GET", Path: "/auth"}).send(&http.Client{Transport: deadlineStage(connected)}, "unit.invalid")
		if r.Failure != "transport" || r.ConnectTimeout == connected {
			t.Errorf("phase mismatch for connected=%t", connected)
		}
	}
}
func TestAuditReadScope(t *testing.T) {
	for _, p := range auditPaths {
		if !(Request{Method: "GET", Path: p}).valid() || (Request{Method: "POST", Path: p}).valid() || (Request{Method: "GET", Path: p, Body: []byte("x")}).valid() || (Request{Method: "GET", Path: p + "/users"}).valid() {
			t.Fatal(p)
		}
	}
	for _, p := range []string{"/rci/user", "/rci/show/running-config", "/rci/interface/", "/rci/ip/http/../user", "/rci/ip/telnet?x"} {
		if (Request{Method: "GET", Path: p}).valid() {
			t.Fatalf("unexpected path %q", p)
		}
	}
}
func TestAuditFailureIsolation(t *testing.T) {
	for _, status := range []int{401, 403, 429, 503} {
		calls := 0
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || !auditPath(r.URL.Path) {
				t.Error("unexpected request")
			}
			calls++
			if calls == 2 {
				w.WriteHeader(status)
				return
			}
			w.Write([]byte("{\"http\":true,\"password\":\"not-for-ui\"}"))
		}))
		a := &routerAPI{hc: server.Client(), host: strings.TrimPrefix(server.URL, "https://")}
		data := a.readAudit()
		server.Close()
		if data["/rci/service"]["http"] != true || !data.summarize(nil, false).Partial || (status == 403 && calls != 6) || (status != 403 && calls != 2) {
			t.Fatalf("status %d calls %d", status, calls)
		}
	}
}
func TestAuditShared(t *testing.T) {
	var examples []object
	for _, sample := range []struct{ ip, kind string }{
		{"8.8.8.8", "Публичный («белый»)"}, {"10.0.0.1", "Частный"}, {"172.16.0.0", "Частный"}, {"172.31.255.255", "Частный"}, {"172.32.0.0", "Публичный («белый»)"}, {"192.168.10.1", "Частный"},
		{"100.63.255.255", "Публичный («белый»)"}, {"100.64.0.0", "Диапазон CGNAT"}, {"100.127.255.255", "Диапазон CGNAT"}, {"100.128.0.0", "Публичный («белый»)"},
		{"0.0.0.0", "Нет данных"}, {"10.010.0.1", "Нет данных"}, {"fd00::1", "Нет данных"}, {"1.2.3.4:80", "Нет данных"}, {"", "Нет данных"},
		{"169.254.1.1", "Служебный"}, {"192.0.0.1", "Служебный"}, {"192.0.0.9", "Публичный («белый»)"}, {"192.0.0.10", "Публичный («белый»)"}, {"192.0.2.1", "Служебный"}, {"192.88.99.7", "Служебный"},
		{"127.0.0.1", "Служебный"}, {"198.51.100.1", "Служебный"}, {"203.0.113.1", "Служебный"}, {"198.19.1.2", "Служебный"}, {"224.0.0.1", "Служебный"}, {"255.255.255.255", "Служебный"},
	} {
		if _, v := address4(sample.ip); v != sample.kind {
			t.Errorf("%s got %s", sample.ip, v)
		}
		examples = append(examples, object{"ip": sample.ip, "kind": sample.kind})
	}
	const ap = "WifiMaster0/AccessPoint0"
	link := func(ip string) object {
		return object{"type": "Vlan", "defaultgw": true, "connected": "yes", "state": "up", "address": ip}
	}
	links := object{"GigabitEthernet0/Vlan4": link("8.8.8.8"), "PPPoE0": link("100.64.1.1"), "Wireguard1": link("10.0.0.1"), "Bridge0": link("192.168.1.1"), "GigabitEthernet0/Vlan3": link("10.2.3.4"), "GigabitEthernet0/Vlan2": link("10.4.3.2"), ap: object{"state": "up"}, "WifiMaster1/AccessPoint0": object{"state": "down"}}
	at(links, "GigabitEthernet0/Vlan3")["state"] = "down"
	at(links, "GigabitEthernet0/Vlan2")["security-level"] = "private"
	raw := auditData{
		"/rci/service":        {"http": true, "telnet": true, "upnp": true},
		"/rci/ip/http":        {"ssl": object{"enable": true}, "lockout-policy": object{"enable": true}, "security-level": object{"private": true}, "webdav": object{"security-level": object{"public": true}}},
		"/rci/ip/telnet":      {"security-level": object{"private": true}},
		"/rci/ip/ssh":         {"security-level": object{"private": true}},
		"/rci/cloud/control2": {"security-level": object{"public": true}},
		"/rci/interface":      {ap: object{"wps": object{"enabled": true}, "encryption": object{"enable": true}, "ssid": "top-secret", "authentication": object{"key": "top-secret"}}, "WifiMaster1/AccessPoint0": object{"wps": object{"enabled": true}}},
	}
	var cases []object
	for i := 0; i < 7; i++ {
		switch i {
		case 1:
			delete(raw, "/rci/interface")
			delete(links, "PPPoE0")
		case 2:
			raw = auditData{}
			delete(links, "GigabitEthernet0/Vlan4")
		case 3:
			raw = auditData{"/rci/ip/http": {"security-level": object{"public": true}, "ssl": object{"enable": false}, "lockout-policy": object{"enable": false}}, "/rci/interface": {ap: object{"wps": object{"enabled": false}, "encryption": object{"enable": false}}}}
			links["ISP"] = object{"connected": true, "global": true, "security-level": "public", "address": "172.16.0.4"}
		case 4:
			links = object{}
			raw = auditData{"/rci/service": {"http": true}}
		case 5:
			links = object{ap: object{"state": "up"}}
			raw = auditData{"/rci/service": {"http": true}, "/rci/interface": {ap: object{"encryption": object{"enable": true}}}}
		case 6:
			raw["/rci/interface"][ap].(object)["wps"] = object{"enabled": false}
			raw["/rci/service"]["upnp"] = false
			raw["/rci/service"]["telnet"] = false
		}
		safe := auditData{}
		for k, o := range raw {
			b, _ := json.Marshal(o)
			safe[k] = projectAudit(k, b)
		}
		active, coverage := activeAPs(links)
		security := safe.summarize(active, coverage)
		wan := wan4(links)
		if len(wan.Rows) != []int{2, 1, 0, 1, 0, 0, 0}[i] || security.Findings != []int{5, 4, 0, 4, 0, 0, 0}[i] || security.Partial != (i != 0) {
			t.Fatalf("case %d: %+v %+v", i, wan, security)
		}
		if b, _ := json.Marshal(safe); strings.Contains(string(b), "top-secret") {
			t.Fatal("key exposure")
		}
		b, _ := json.Marshal(object{"interfaces": links, "audit": raw, "wan": wan, "security": security})
		var saved object
		if e := json.Unmarshal(b, &saved); e != nil {
			t.Fatal(e)
		}
		cases = append(cases, saved)
	}
	if file := os.Getenv("DOMSET_TEST_DIAGNOSTICS"); file != "" {
		data, e := json.Marshal(object{"addresses": examples, "cases": cases})
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(file, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
