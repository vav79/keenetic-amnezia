package main

import (
	"strings"
	"testing"
	"time"
)

func TestSetupPlans(t *testing.T) {
	for _, mode := range []string{"lan", "vpn", "awg", "hub", "vps"} {
		p := onboarding{mode, "8.8.8.8", "51871", "19"}
		q := command{Op: "onboard", Onboard: &p}
		r, e := execute(q)
		if e != nil || r.Message == "" || r.Writable || r.Imported != nil {
			t.Fatal(mode)
		}
		if mode == "hub" || mode == "vps" {
			if !strings.Contains(r.Message, "10.176.19.2") || !strings.Contains(r.Message, "10.176.19.3") {
				t.Fatal("plan")
			}
			for _, ip := range []string{"100.64.10.3", "10.0.0.1", "127.0.0.1", "169.254.1.1", "198.51.100.1", "8.8.8.8\n", "2001:db8::1", "8.8.8.8:443"} {
				p.Server = ip
				if _, e = execute(q); e == nil {
					t.Fatal(ip)
				}
			}
			p.Server = "8.8.8.8"
			for _, port := range []string{"0", "-1", "01", "443", "65536", "1;2"} {
				p.Port = port
				if _, e = execute(q); e == nil {
					t.Fatal(port)
				}
			}
			p.Port = "51871"
			for _, s := range []string{"255", "1;2", "", "0", "01"} {
				p.Segment = s
				if _, e = execute(q); e == nil {
					t.Fatal(s)
				}
			}
		}
		q.Confirm = true
		if _, e = execute(q); e == nil {
			t.Fatal("confirm")
		}
	}
}
func TestLocalImport(t *testing.T) {
	q := command{Op: "importLocalProfile", Onboard: &onboarding{Mode: "awg"}, File: managementFixture()}
	r, e := execute(q)
	if e != nil || r.Imported == nil || r.Imported.Router != "10.77.1.2" || len(r.Imported.Options) == 0 || r.Writable || r.Message != "" {
		t.Fatal("import")
	}
	for _, file := range []string{"", testConf(), managementFixture() + "\nPostUp = bad\n"} {
		q.File = file
		if r, e = execute(q); e == nil || r.Imported != nil {
			t.Fatal("bad profile")
		}
	}
}
func TestReserveReads(t *testing.T) {
	file := managementFixture()
	other := strings.Replace(strings.Replace(file, testKey(21), testKey(55), 1), "10.77.1.2/32", "10.88.2.2/32", 1)
	alt := &reserveProfile{"10.88.2.2", other}
	q := command{Op: "read", Host: "test.example.org", Management: file, Router: "10.77.1.2", Standby: alt, Pin: "p", Model: "m", Token: "lab"}
	for _, kind := range []string{"offline", "login", "tls", "auth", "first", "control", "mismatch", "no-reserve", "same-key", "lan", "no-model", "no-pin", "write", "ok"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			trial := q
			switch kind {
			case "first":
				trial.FirstLogin = true
			case "control":
				trial.Op = "control"
			case "no-reserve":
				trial.Standby = nil
			case "same-key":
				trial.Standby = &reserveProfile{q.Router, file + "\n"}
			case "lan":
				trial.PrivateRead = true
			case "no-model":
				trial.Model = ""
			case "no-pin":
				trial.Pin = ""
			case "write":
				trial.Op = "applySecurity"
				trial.Confirm = true
			}
			run := func(x command) (report, error) {
				calls++
				if calls > 2 {
					t.Fatal("retry budget")
				}
				if x.Management == other && (kind != "offline" && kind != "mismatch") {
					t.Fatal("unexpected fallback")
				}
				if calls == 1 {
					if kind == "auth" {
						return report{}, noAuth
					}
					if kind == "login" {
						x.trace.authUncertain = true
					}
					if kind == "tls" {
						x.trace.connected = true
					}
					if kind != "ok" {
						return report{}, transient
					}
				}
				if kind == "mismatch" {
					return report{Pin: "wrong", Model: "m"}, nil
				}
				if kind == "offline" && (x.Management != other || x.Router != alt.Router) {
					t.Fatal("wrong reserve")
				}
				return report{Pin: "p", Model: "m"}, nil
			}
			r := monitored(trial, run, func(time.Duration) {})
			if kind == "offline" && (!r.ReserveUsed || r.Error != "" || r.Check.Attempts != 2) {
				t.Fatal("expected reserve")
			}
			if kind == "mismatch" && r.Error == "" {
				t.Fatal("changed pin accepted")
			}
			if kind != "offline" && r.ReserveUsed {
				t.Fatal("reserve")
			}
			if trial.Management != file || trial.Router != q.Router {
				t.Fatal("primary changed")
			}
		})
	}
}
