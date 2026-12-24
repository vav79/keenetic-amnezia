package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
)

type mapLab struct {
	*lab
	internet object
}

func (m mapLab) get(path string) (object, error) {
	if path == "internet/status" && m.internet != nil {
		return m.internet, nil
	}
	return m.lab.get(path)
}

func TestSiteMapReadOnly(t *testing.T) {
	m := mapLab{mock(), object{"internet": true}}
	m.links["Wireguard0"].(object)["wireguard"] = object{"peer": []any{object{"online": true}}}
	m.links["Wireguard2"].(object)["connected"] = true
	check := func() *siteOverview {
		t.Helper()
		r, err := operate(m, command{Op: "read", Router: "10.90.1.2", Management: "test"})
		if err != nil || r.Overview == nil || m.reads != 0 || len(m.commands) > 0 || r.Writable || r.Revision != "" {
			t.Fatal("map must not read configuration, write or authorize changes", err)
		}
		checkClean(t, r)
		return r.Overview
	}
	o := check()
	if o.Attention || o.VPNUp != 2 || o.VPNTotal != 3 || o.ClientsUp != 1 || o.ClientsTotal != 2 ||
		!strings.Contains(o.VPN, "Выключено 1") || o.Internet != "Интернет · на связи" {
		t.Fatalf("unexpected overview: %+v", o)
	}
	m.links["Wireguard2"].(object)["wireguard"] = object{"peer": []any{object{"online": false}}}
	if o = check(); !o.Attention || o.VPNUp != 1 || !strings.Contains(o.VPN, "Без обмена 1") {
		t.Fatal(o)
	}
	m.links["Wireguard2"].(object)["wireguard"] = object{"peer": []any{object{}}}
	m.internet = nil
	if o = check(); o.Attention || o.Internet != "Интернет · нет данных" || !strings.Contains(o.VPN, "Нет данных 1") {
		t.Fatal(o)
	}
	m.internet = object{"connected": false}
	m.links, m.rows = object{}, nil
	if o = check(); !o.Attention || o.Internet != "Интернет · проверка не пройдена" || o.VPNTotal != 0 || o.ClientsTotal != 0 {
		t.Fatal(o)
	}
}

func TestSiteMapUnknownExchange(t *testing.T) {
	m := mock()
	m.links["Wireguard0"].(object)["connected"] = true
	m.links["Wireguard2"].(object)["link"] = "up"
	r, err := operate(m, command{Op: "control", Router: "10.90.1.2", Management: "test"})
	if err != nil || r.Overview == nil || r.Overview.Attention ||
		!strings.Contains(snapshotText(r), "Uplink (Wireguard2) · нет данных") {
		t.Fatal("missing exchange status must not trigger warning in control view or history")
	}
	m.links["Wireguard2"].(object)["connected"] = false
	r, err = operate(m, command{Op: "read", Router: "10.90.1.2", Management: "test"})
	if err != nil || !r.Overview.Attention || !strings.Contains(snapshotText(r), "Uplink (Wireguard2) · нет обмена") {
		t.Fatal("explicit disconnect should be visible in map and history")
	}
}

func TestRouterNumericCounters(t *testing.T) {
	var v object
	if e := json.Unmarshal([]byte("{\"last-handshake\":2147483647,\"rxbytes\":10500000,\"txbytes\":12582912}"), &v); e != nil {
		t.Fatal(e)
	}
	if num(v, "last-handshake") != 2147483647 || num(v, "rxbytes") != 10500000 ||
		!strings.Contains(peerText([]object{v}), "Нет обмена") || dataVolume(v["txbytes"]) != "12.0 МБ" {
		t.Fatal("numeric counters")
	}
}
func TestClientRouteScope(t *testing.T) {
	q := command{Op: "route", Host: "lab.example.org", Router: "10.77.1.2", Model: "Lab", Policy: "Policy3",
		ExpectedIP: "192.168.10.2", Mac: phone, Pin: testKey(51), Management: strings.NewReplacer(
			"vpn.example.org", "203.0.113.1", "0.0.0.0/0", "10.77.1.2/32").Replace(testConf())}
	if !routeAllowed(q) {
		t.Fatal("Windows / Android route")
	}
	if _, e := profileOf(q); e != nil {
		t.Fatal(e)
	}
	if r, e := observeRoute(&natLab{}, q); e != nil || r.Route == nil || r.Route.Total != 4 || r.Route.Unknown != 1 {
		t.Fatal("route response", e)
	}
	dual := q
	dual.Management = strings.Replace(dual.Management, "10.77.1.2/32", "10.77.1.2/32, ::/0", 1)
	if _, e := profileOf(dual); e == nil {
		t.Error("management must never claim v6 default")
	}
	for _, change := range []func(*command){
		func(c *command) { c.Management = "" }, func(c *command) { c.Confirm = true }, func(c *command) { c.Pin = "wrong" },
		func(c *command) { c.Pin = "" }, func(c *command) { c.Model = "" }, func(c *command) { c.ExpectedIP = "9.9.9.9" },
		func(c *command) { c.ExpectedIP = c.Router }, func(c *command) { c.Mac = "" }, func(c *command) { c.Profile = &Profile{TLSPin: []byte{1}} },
	} {
		c := q
		change(&c)
		if routeAllowed(c) {
			t.Fatal("route missing prerequisites")
		}
	}
	q.Profile = &Profile{TLSPin: make([]byte, 65)}
	q.Management = ""
	q.Pin = ""
	if !routeAllowed(q) {
		t.Fatal("Mac pin regression")
	}
	q.Profile.TLSPin = nil
	if routeAllowed(q) {
		t.Fatal("empty Mac key")
	}
}
func TestClientSummary(t *testing.T) {
	m := policyRouter()
	m.blocks["Wireguard3"] = strings.Replace(m.blocks["Wireguard3"], "test.example.org", "9.9.9.9", 1)
	peer := object{"rxbytes": "2048", "txbytes": 1024, "last-handshake": 121, "online": true}
	m.links["Wireguard3"].(object)["wireguard"] = object{"peer": []any{peer}}
	m.rows[0].(object)["mode"] = "ac"
	m.rows[0].(object)["rssi"] = -43
	q := command{Op: "control", Router: "10.90.1.2", Management: "test"}
	r, e := readState(m, q)
	if e != nil {
		t.Fatal(e)
	}
	c := r.client(phone)
	l := r.lookup("Wireguard3")
	if !c.CanInspect || !strings.Contains(c.Connection, "-43") || !l.CanCreatePolicy || l.ServerIPv4 != "9.9.9.9" ||
		!strings.Contains(l.Detailed, "2 мин 1 с") || !strings.Contains(l.Detailed, "2.0 КБ") {
		t.Fatal("client display")
	}
	for _, endpoint := range []string{"test.example.org:51234", "10.243.0.1:51820", "9.9.9.9:0", "9.9.9.9:65536", "100.64.0.1:55", "9.9.9.9/path:1234"} {
		v := *l
		v.Endpoint = endpoint
		if publicPeer(v) != "" {
			t.Error("non-public server accepted")
		}
	}
	for _, field := range []string{"Protected", "Active", "Enabled", "ID"} {
		v := *l
		switch field {
		case "Protected":
			v.Protected = true
		case "Active":
			v.Active = false
		case "Enabled":
			v.Enabled = false
		case "ID":
			v.ID = "ISP"
		}
		if publicPeer(v) != "" {
			t.Error(field)
		}
	}
	r.Pin = testKey(33)
	snapshot := snapshotText(r.report)
	checkClean(t, snapshot)
	if strings.Contains(snapshot, r.Revision) || strings.Contains(snapshot, "9.9.9.9") || !strings.Contains(snapshot, "Phone") {
		t.Fatal("snapshot contents")
	}
	peer["rxbytes"] = 3456
	next, e := readState(m, q)
	if e != nil || r.Revision != next.Revision {
		t.Fatal("transient counters invalidate policy changes")
	}
	q.Op = "read"
	q.Management = ""
	local, e := readState(m, q)
	if e != nil || local.Writable || local.client(phone).CanInspect || local.lookup("Wireguard3").CanCreatePolicy {
		t.Fatal("local privileges")
	}
	if s := healthText(object{"uptime": 90000, "memory": "32/64", "cpuload": 17}); !strings.Contains(s, "50%") || !strings.Contains(s, "17%") {
		t.Fatal(s)
	}
}
func TestEnrollmentWithoutSecretOnProbe(t *testing.T) {
	for _, q := range []command{{Op: "probeAccount", Token: "invalid"}, {Op: "probeAccount", Digest: "invalid"}, {Op: "probeAccount", Confirm: true}} {
		if _, e := execute(q); e != blocked {
			t.Fatal("probe must not take credentials")
		}
	}
	const digest = "cf372de0adf6162e2bbf487c08e5035a"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth" || r.Header.Get("X-NDMA-TKN") != "" {
			t.Error("unexpected request")
			w.WriteHeader(403)
			return
		}
		if r.Method == "GET" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "lab", Secure: true})
			w.Header().Set("X-NDM-Realm", "local")
			w.Header().Set("X-NDM-Challenge", "challenge")
			w.WriteHeader(401)
			return
		}
		var obj map[string]string
		_, err := r.Cookie("sid")
		if err != nil || r.Method != "POST" || json.NewDecoder(r.Body).Decode(&obj) != nil || len(obj) != 2 || obj["login"] != "test" ||
			obj["password"] != fmt.Sprintf("%x", sha256.Sum256([]byte("challenge"+digest))) {
			t.Error("bad login request")
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	makeClient := func() *routerAPI {
		client := *server.Client()
		client.Jar, _ = cookiejar.New(nil)
		return &routerAPI{hc: &client, host: server.Listener.Addr().String(), pin: testKey(33)}
	}
	a := makeClient()
	r, e := a.accountRealm()
	if e != nil || r.Realm != "local" || r.Pin != a.pin {
		t.Fatal("enrollment")
	}
	q := command{User: "test", Realm: r.Realm, Digest: digest}
	if e = makeClient().signIn(q); e != nil {
		t.Fatal(e)
	}
	q.Realm = "changed"
	if e = makeClient().signIn(q); e != noAuth {
		t.Fatal("realm changed")
	}
}

func TestMapDiagnostics15(t *testing.T) {
	for _, op := range []string{"read", "probeAccount", "control", "previewManagement"} {
		if _, err := execute(command{Op: op, Router: "10.10.1.2"}); err != missingManagement {
			t.Fatal("missing profile before network", op, err)
		}
	}
	for _, q := range []command{{Op: "read", PrivateRead: true, Management: "profile"}, {Op: "start", PrivateRead: true}} {
		if _, err := execute(q); err != blocked {
			t.Fatal("unsafe local mode", err)
		}
	}
	links := []link{{Name: "Lab\nVPN", Status: "Нет обмена"}, {Name: "Off", Status: "Выключен"}, {Name: "Other", Status: "Нет данных"}}
	o := summarizeSite(links, nil, false)
	if !o.Attention || !strings.Contains(o.Diagnosis, "не подтвердила доступ") ||
		!strings.Contains(o.Diagnosis, "Без обмена · Lab VPN") || strings.Contains(o.Diagnosis, "Off") {
		t.Fatal(o)
	}
	if tunnelStatus(link{Active: true}, object{"state": "down"}, nil) != "Выключен" ||
		tunnelStatus(link{Active: true, Enabled: true}, object{"state": "up", "connected": true}, []object{{"enabled": true}}) != "Нет данных" {
		t.Fatal("stale and incomplete exchange indicators")
	}
	for _, code := range []int{401, 403, 429, 404} {
		hits := 0
		client := &routerAPI{host: "test.example.org", hc: &http.Client{Transport: scriptedHTTP(func(req *http.Request) (*http.Response, error) {
			hits++
			return &http.Response{StatusCode: code, Body: http.NoBody}, nil
		})}}
		_, err := client.get("version")
		if err == nil || !strings.Contains(err.Error(), fmt.Sprint(code)) || hits != 1 {
			t.Fatal("status mapping", code, hits, err)
		}
	}
}
