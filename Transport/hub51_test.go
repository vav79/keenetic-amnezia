package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func hub51Fixture() string {
	return strings.NewReplacer("10.77.1.30/32", "10.176.201.3/32", "10.77.1.2/32", "10.176.201.2/32",
		"203.0.113.1:51234", "8.8.8.8:51323", "DNS = 10.77.1.1\n", "", testKey(21), testKey(62), testKey(22), testKey(63), testKey(23), testKey(64)).Replace(managementFixture())
}
func TestHub51Inspect(t *testing.T) {
	file := hub51Fixture()
	q := command{Op: "inspectHub", File: file, Management: managementFixture()}
	r, e := execute(q)
	if e != nil || r.Setup == nil || !r.Setup.Amnezia || r.Setup.Client != "10.176.201.3" || r.Setup.Router != "10.176.201.2" || r.Imported != nil {
		t.Fatal("valid Hub profile not recognized", e)
	}
	b, _ := json.Marshal(r)
	for _, n := range []byte{21, 22, 23, 62, 63, 64} {
		if strings.Contains(string(b), testKey(n)) {
			t.Fatal("secret in response")
		}
	}
	mac, e := execute(command{Op: "importLocalProfile", File: file, Onboard: &onboarding{Mode: "domset"}})
	if e != nil || mac.Imported == nil || mac.Imported.Router != r.Setup.Router {
		t.Fatal("Mac parsing mismatch")
	}
	for _, pair := range [][2]string{{"10.176.201.3/32", "10.176.201.2/32"}, {"10.176.201.3/32", "10.176.201.255/32"}, {"10.176.201.2/32", "10.176.2.2/32"}, {"10.176.201.2/32", "0.0.0.0/0"}, {"8.8.8.8", "127.0.0.1"}, {"51323", "443"}, {"[Peer]", "DNS=1.1.1.1\n[Peer]"}, {testKey(62), testKey(21)}, {testKey(63), testKey(22)}, {testKey(64), testKey(23)}} {
		trial := q
		trial.File = strings.Replace(file, pair[0], pair[1], 1)
		if _, e := execute(trial); e == nil {
			t.Fatal("unsafe or reused profile")
		}
	}
}
func TestHub51Recovery(t *testing.T) {
	base := command{Op: "read", Host: "router.example.org", Router: "10.176.201.2", Management: hub51Fixture(), Pin: "p", Model: "demo", User: "test", Digest: "test", Realm: "test", ExplicitNDW2: true, Standby: &reserveProfile{Router: "10.77.1.2", Config: managementFixture()}}
	for _, kind := range []string{"offline", "restored", "token", "ndw4", "denied", "tls", "first", "partial", "post", "changed", "unknown", "write", "local"} {
		t.Run(kind, func(t *testing.T) {
			q := base
			switch kind {
			case "first":
				q.FirstLogin = true
			case "ndw4":
				q.ExplicitNDW2 = false
				q.Digest, q.Realm, q.V4Key = "", "", "ndw4"
			case "token":
				q.ExplicitNDW2 = false
				q.User = ""
				q.Digest = ""
				q.Realm = ""
				q.Token = "example"
			case "write":
				q.Op = "blockInternet"
				q.Confirm = true
			case "local":
				q.PrivateRead = true
			}
			tries := 0
			fallback := false
			run := func(x command) (report, error) {
				tries++
				if x.Pin != q.Pin || x.Host != q.Host || x.Model != q.Model || x.ExplicitNDW2 != q.ExplicitNDW2 || x.V4Key != q.V4Key || x.Digest != q.Digest || x.Token != q.Token {
					t.Fatal("identity changed")
				}
				if x.Management == base.Standby.Config {
					fallback = true
					if x.Router != base.Standby.Router || tries != 2 {
						t.Fatal("wrong reserve")
					}
					if kind == "changed" {
						return report{Pin: "x", Model: x.Model}, nil
					}
					if kind == "unknown" {
						return report{Pin: x.Pin, Model: "other"}, nil
					}
					return report{Pin: q.Pin, Model: q.Model, Writable: true, Revision: "do-not-use"}, nil
				}
				if x.Router != base.Router || x.Management != base.Management {
					t.Fatal("wrong primary")
				}
				switch kind {
				case "restored":
					return report{Pin: x.Pin, Model: x.Model}, nil
				case "write", "first", "local":
					return report{}, transient
				case "denied":
					return report{}, noAuth
				case "tls":
					x.trace.connected = true
				case "partial":
					x.trace.replied = true
				case "post":
					x.trace.authUncertain = true
				}
				return report{}, requestTimedOut
			}
			r := monitored(q, run, func(time.Duration) {})
			expected := kind == "offline" || kind == "token" || kind == "ndw4"
			if r.ReserveUsed != expected || tries > 2 || expected && (r.Error != "" || r.Writable || r.Revision != "") {
				t.Fatal("invalid fallback result")
			}
			if !expected && kind != "changed" && kind != "unknown" && fallback {
				t.Fatal("unexpected fallback")
			}
			if (kind == "changed" || kind == "unknown") && r.Error == "" {
				t.Fatal("wrong identity accepted")
			}
			if kind == "restored" && (tries != 1 || r.Error != "") {
				t.Fatal("primary not restored")
			}
			if kind == "write" && tries != 1 {
				t.Fatal("operation repeated")
			}
			if q.Router != base.Router || q.Management != base.Management {
				t.Fatal("mutated profile")
			}
		})
	}
}
