package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestIPv6SharedCases(t *testing.T) {
	var rows []struct {
		Name, Scope                           string
		Interfaces, Prefixes, Routes, Subnets object
		Expect                                *struct {
			Interfaces, Nat, Local, Routes   []string
			Read, Segments, Wan, VPN, Public bool
			Evidence                         string
		}
		Hosts []object
		Read  bool
	}
	raw, e := os.ReadFile("../Tests/ipv6-cases.txt")
	if e != nil || json.Unmarshal(raw, &rows) != nil || len(rows) < 33 {
		t.Fatal("missing shared IPv6 cases", e)
	}
	var reports []*ipv6Info
	for _, sample := range rows {
		t.Run(sample.Name, func(t *testing.T) {
			r := report{IPv6: detect6(sample.Interfaces, sample.Hosts), Overview: &siteOverview{Diagnosis: "other"}}
			r.finish6(ipv6Tables{prefixes: sample.Prefixes, routes: sample.Routes, subnets: sample.Subnets})
			info := r.IPv6
			reports = append(reports, info)
			risk := sample.Scope != "unknown" && sample.Scope != "local"
			if x := sample.Expect; x != nil {
				f := info.Facts
				risk = risk || x.Wan
				if !slices.Equal(f.GlobalInterfaces, x.Interfaces) ||
					!slices.Equal(f.NATCandidates, x.Nat) ||
					!slices.Equal(f.LocalNetworks, x.Local) ||
					!slices.Equal(f.DefaultRoutes, x.Routes) ||
					f.RoutesRead != x.Read || f.SegmentsRead != x.Segments || f.OutsideVPN != x.Wan || f.VPN != x.VPN ||
					f.PublicLAN != x.Public || x.Evidence != "" && info.Evidence != x.Evidence {
					t.Fatalf("facts %+v vs %+v, evidence %s", f, x, info.Evidence)
				}
				if !strings.Contains(snapshotText(r), info.BlockRisk) || !strings.Contains(snapshotText(r), info.VPNRisk) || strings.Contains(info.NAT66, "Возможен") != (len(x.Nat) > 0) {
					t.Fatal("missing or wrong report", info)
				}
			}
			if info.Scope != sample.Scope || info.PrefixesRead != sample.Read || info.Risk != risk || r.Overview.Attention != risk || !strings.HasPrefix(r.Overview.Diagnosis, "other") || strings.Contains(r.Overview.Diagnosis, "обход") != risk || strings.Contains(info.Warning, "обход") != risk {
				t.Fatal(info, r.Overview)
			}
			if b, _ := json.Marshal(info); strings.Contains(string(b), "::") || strings.Contains(snapshotText(r), "::") {
				t.Fatal("leaked raw address")
			}
		})
	}
	// Only synthetic cases, for the optional cross-platform UI check.
	if out := os.Getenv("DOMSET_TEST_IPV6_OUTPUT"); out != "" {
		f, e := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if err := json.NewEncoder(f).Encode(reports); err != nil {
			t.Fatal(err)
		}
	}
}
func TestIPv6OptionalRead(t *testing.T) {
	for _, code := range []int{200, 403, 404, 429, 503} {
		n := 0
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n++
			if n > 3 || r.Method != "GET" || r.URL.RequestURI() != []string{"/rci/show/ipv6/prefixes", "/rci/show/ipv6/route", "/rci/show/ipv6/subnets"}[n-1] {
				t.Error("unexpected request")
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte("{\"prefix\":[\"2a02::/64\"]}"))
		}))
		a := &routerAPI{hc: server.Client(), host: strings.TrimPrefix(server.URL, "https://")}
		v := report{IPv6: detect6(nil, nil), Overview: &siteOverview{}, Revision: "original", Message: "saved"}
		v.finish6(a.readIPv6())
		server.Close()
		expected := 3
		if code == 429 || code == 503 {
			expected = 1
		}
		if n != expected || v.IPv6.Risk != (code == 200) || v.IPv6.PrefixesRead != (code == 200) || v.Revision != "original" || v.Message != "saved" || v.Error != "" {
			t.Fatal("optional GET affected result", code, v)
		}
	}
}
func TestIPv6NoChangeToPermissions(t *testing.T) {
	m, q := newAccessLab("permit", "Policy1")
	q = accessRequest(t, m, q, "blockInternet")
	m.rows[0].(object)["ipv6"] = []any{"2a02:abcd::7"}
	r, err := operate(m, q)
	if err != nil || !r.IPv6.Risk || !r.Clients[0].IPv6Global || r.Clients[0].AccessOp != "restoreInternet" || m.mode != "deny" || m.saves != 1 {
		t.Fatal(err, r.IPv6)
	}
	q = accessRequest(t, m, q, "restoreInternet")
	r, err = operate(m, q)
	if err != nil || !r.IPv6.Risk || m.mode != "permit" || m.policy != "Policy1" || m.saves != 2 {
		t.Fatal(err, m.commands)
	}
}
