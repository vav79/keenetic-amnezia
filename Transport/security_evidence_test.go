package main

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestSecurityFlags(t *testing.T) {
	const base = "interface Wireguard2\n    up\n!\nservice http\nservice upnp\n"
	const block = "interface " + firstAP + "\n    ssid test\n    encryption wpa2\n    up\n!\n"
	text := base + block + strings.Replace(strings.Replace(block, firstAP, secondAP, 1), "    up", "    wps\n    up", 1)
	if flags := parseSecurityFlags(text); !reflect.DeepEqual(flags, securityFlags{telnetID: false, upnpID: true, firstAP: false, secondAP: true}) {
		t.Fatal(flags)
	}
	for _, sample := range []string{block, base, base + block + block, base + strings.Replace(block, "    up", "    down", 1), base + strings.Replace(block, "    ssid test", "", 1), base + strings.Replace(block, "    up", "    wps future\n    up", 1), base + strings.TrimSuffix(block, "!\n"), base + strings.Replace(block, "encryption", "other", 1), base + block + "\x00"} {
		if _, ok := parseSecurityFlags(sample)[firstAP]; ok {
			t.Fatal("unverified AP accepted")
		}
	}
}

func TestSecurityOmittedWPSAndSaved(t *testing.T) {
	f, q := fixtureSecurity()
	plan, _ := runSecurity(f, q)
	f.fail = "omitted"
	result, err := runSecurity(f, selectedSecurity(plan, q, firstAP, secondAP))
	if err != nil || len(f.writes) != 2 || f.sessions != 2 || !strings.Contains(result.Hardening.Checks, "WPS выключен на 2 из 2") || !strings.Contains(result.Hardening.Storage, "подтверждено") {
		t.Fatal(err)
	}
	again, err := runSecurity(f, q)
	if err != nil || len(f.writes) != 2 || again.Hardening.Checks != result.Hardening.Checks || !slices.Equal(again.Hardening.Actions, []string{telnetID, upnpID}) {
		t.Fatal("refresh")
	}
	for _, mode := range []string{"missing", "malformed", "not saved", "unreadable", "wrong AP", "still enabled"} {
		f, q := fixtureSecurity()
		delete(at(f.data["/rci/interface"], firstAP), "wps")
		switch mode {
		case "missing":
			delete(f.data["/rci/interface"], firstAP)
		case "malformed":
			at(f.data["/rci/interface"], firstAP)["wps"] = object{"enabled": "??"}
		case "not saved":
			f.saved = securityFlags{firstAP: true}
		case "unreadable":
			f.saved = securityFlags{}
		case "wrong AP":
			f.running = securityFlags{secondAP: false}
		case "still enabled":
			f.running = securityFlags{firstAP: true}
		}
		r, e := runSecurity(f, q)
		if e != nil || r.Writable || !r.Security.Partial || len(f.writes) != 0 {
			t.Fatal(mode, e)
		}
	}
}
func TestSecurityServiceChanges(t *testing.T) {
	for _, id := range []string{telnetID, upnpID} {
		f, q := fixtureSecurity()
		r, _ := runSecurity(f, q)
		if !slices.Contains(r.Hardening.Actions, id) || r.Hardening.Effects[id] == "" || r.Hardening.Labels[id] == "" {
			t.Fatal(id)
		}
		next, err := runSecurity(f, selectedSecurity(r, q, id))
		if err != nil || f.sessions != 2 || !reflect.DeepEqual(f.writes, [][]string{{"no service " + id}, {"system configuration save"}}) || slices.Contains(next.Hardening.Actions, id) || !strings.Contains(next.Hardening.Checks, "выкл.") {
			t.Fatal(id, err)
		}
		again, _ := runSecurity(f, q)
		if slices.Contains(again.Hardening.Actions, id) || len(f.writes) != 2 {
			t.Fatal("reappeared")
		}
	}
}
func TestSecurityNoUnconfirmedServiceChanges(t *testing.T) {
	for _, id := range []string{"http", "ssh", "ftp", "upnp\nno service http", "telnet ", "service telnet", "no service upnp", "wireguard"} {
		f, q := fixtureSecurity()
		r, _ := runSecurity(f, q)
		if _, e := runSecurity(f, selectedSecurity(r, q, firstAP, id)); e == nil || len(f.writes) != 0 {
			t.Fatal("unexpected service")
		}
	}
	for _, reason := range []string{"unchanged", "no evidence", "malformed", "saved mismatch", "saved data missing", "reopen"} {
		f, q := fixtureSecurity()
		r, _ := runSecurity(f, q)
		want := 1
		switch reason {
		case "unchanged", "reopen":
			f.fail = reason
		case "no evidence":
			f.running = securityFlags{}
		case "malformed":
			f.data["/rci/service"][telnetID] = object{"status": "unrecognized"}
			want = 0
		case "saved mismatch":
			f.saved = securityFlags{telnetID: true}
			want = 2
		case "saved data missing":
			f.saved = securityFlags{}
			want = 2
		}
		if _, e := runSecurity(f, selectedSecurity(r, q, telnetID)); e == nil || len(f.writes) != want {
			t.Fatal(reason, e)
		}
	}
}
func TestSecurityMappings(t *testing.T) {
	for raw, want := range map[string]int{"{}": 0, "[]": 0, "null": -1, "": -1, "[1]": -1, "[{}]": -1,
		"{\"error\":1}": -1, "{\"error\":{}}": -1, "{\"status\":\"failed\"}": -1,
		"{\"redirect\":[]}": 0, "{\"redirect\":{}}": 0, "{\"redirect\":[{\"port\":1}]}": 1,
		"{\"redirect\":null}": -1, "[{\"device\":\"private-device\"}]": 1} {
		if got := countMappings([]byte(raw)); got != want {
			t.Fatal(raw, got)
		}
	}
	for _, n := range []int{-1, 1, 3} {
		f, q := fixtureSecurity()
		original, _ := runSecurity(f, q)
		f.mappings = n
		if _, e := runSecurity(f, selectedSecurity(original, q, upnpID)); e == nil || len(f.writes) != 0 {
			t.Fatal("stale empty table")
		}
		r, e := runSecurity(f, q)
		if e != nil || slices.Contains(r.Hardening.Actions, upnpID) || !slices.Contains(r.Hardening.Actions, telnetID) || !slices.Contains(r.Hardening.Actions, firstAP) {
			t.Fatal(n, e)
		}
		if _, e := runSecurity(f, selectedSecurity(r, q, upnpID)); e == nil || len(f.writes) != 0 {
			t.Fatal("active/unknown")
		}
		b, _ := json.Marshal(r)
		if strings.Contains(string(b), "private-device") {
			t.Fatal("mapping disclosure")
		}
	}
}
