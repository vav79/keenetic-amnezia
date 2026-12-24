package main

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHomeIsolated(t *testing.T) {
	for _, scenario := range []string{"normal", "redirect", "untrusted", "stale", "moved", "lost", "forbidden", "foreign", "login", "deny"} {
		t.Run(scenario, func(t *testing.T) {
			var posts, reads, redirect atomic.Int32
			const token = "test-only-token-00000000000"
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("wrong credential")
					w.WriteHeader(401)
					return
				}
				switch r.URL.Path {
				case "/api/states":
					if scenario == "redirect" {
						http.Redirect(w, r, "/other", 302)
						return
					}
					if scenario == "login" {
						w.WriteHeader(401)
						return
					}
					fmt.Fprint(w, `[{"entity_id":"light.desk","state":"off","last_changed":"t1","attributes":{"friendly_name":"Desk"}},{"entity_id":"lock.front","state":"locked"},{"entity_id":"fan.test","state":"unavailable"}]`)
				case "/api/states/light.desk":
					reads.Add(1)
					if posts.Load() > 0 {
						fmt.Fprint(w, `{"entity_id":"light.desk","state":"on","last_changed":"t2"}`)
						return
					}
					if scenario == "moved" {
						fmt.Fprint(w, `{"entity_id":"light.desk","state":"off","last_changed":"changed"}`)
						return
					}
					fmt.Fprint(w, `{"entity_id":"light.desk","state":"off","last_changed":"t1","attributes":{"friendly_name":"Desk"}}`)
				case "/api/services/light/turn_on":
					posts.Add(1)
					var body map[string]string
					if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body["entity_id"] != "light.desk" {
						t.Error("wrong single-device request")
					}
					if scenario == "lost" {
						w.WriteHeader(503)
						return
					}
					if scenario == "deny" {
						w.WriteHeader(403)
						return
					}
					fmt.Fprint(w, "[]")
				default:
					redirect.Add(1)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			pool := x509.NewCertPool()
			if scenario != "untrusted" {
				pool.AddCert(srv.Certificate())
			}
			q := command{Op: "homeRead", Home: &homeInput{Site: "site-1", Origin: srv.URL, Secret: token}}
			r, e := homeWithRoots(q, pool)
			if scenario == "untrusted" || scenario == "redirect" || scenario == "login" {
				if e == nil || redirect.Load() != 0 || posts.Load() != 0 {
					t.Fatal("untrusted response")
				}
				return
			}
			if e != nil || len(r.Home) != 2 || r.Home[0].Proof != "" || r.Home[1].ID != "light.desk" {
				t.Fatalf("inventory %v", e)
			}
			item := r.Home[1]
			q.Op = "homeSwitch"
			q.Confirm = true
			q.Home.ID = item.ID
			q.Home.At = item.At
			q.Home.Proof = item.Proof
			q.Home.Desired = "on"
			switch scenario {
			case "moved":
			case "foreign":
				q.Home.Site = "site-2"
			case "forbidden":
				q.Home.ID = "lock.front"
			case "stale":
				q.Home.At -= 130
			}
			r, e = homeWithRoots(q, pool)
			switch scenario {
			case "normal":
				if e != nil || len(r.Home) != 1 || r.Home[0].Value != "on" || posts.Load() != 1 || reads.Load() != 2 {
					t.Fatalf("switch %v", e)
				}
			case "lost", "deny":
				if e == nil || posts.Load() != 1 {
					t.Fatal("ambiguous response replayed")
				}
			default:
				if e == nil || posts.Load() != 0 {
					t.Fatal("unexpected write")
				}
			}
			data, _ := json.Marshal(r)
			if strings.Contains(string(data), token) {
				t.Fatal("secret in report")
			}
		})
	}
}
func TestHomeRejectsMixed(t *testing.T) {
	for _, url := range []string{"http://home.invalid", "https://user@home.invalid", "https://home.invalid/?key=xx", "https://home.invalid/other", "https://home.invalid#bad"} {
		if _, e := execute(command{Op: "homeRead", Home: &homeInput{Origin: url, Site: "test", Secret: "example-test-0000000"}}); e == nil {
			t.Fatal("invalid origin")
		}
	}
	if _, e := execute(command{Op: "homeRead", Host: "router.invalid", Home: &homeInput{Site: "test"}}); e == nil {
		t.Fatal("mixed credentials")
	}
}
func TestSavedServiceScope(t *testing.T) {
	for _, id := range []string{privateDAV, privateCloud} {
		f, q := fixtureSecurity()
		for _, ap := range []string{firstAP, secondAP} {
			at(f.data["/rci/interface"], ap, "wps")["enabled"] = false
		}
		for _, evidence := range []bool{false, true} {
			f.saved = securityFlags{firstAP: false, secondAP: false, id + "-public": evidence}
			plan, e := runSecurity(f, q)
			if e != nil || slices.Contains(plan.Hardening.Actions, id) != evidence {
				t.Fatalf("scope %s %v %v", id, evidence, e)
			}
			token := q
			token.Token = "dummy"
			token.User = ""
			r, _ := runSecurity(f, token)
			if r.Hardening != nil && slices.Contains(r.Hardening.Actions, id) {
				t.Fatal("token scope")
			}
		}
	}
}

const secondPhone = "02:03:04:05:06:77"

type groupLab struct {
	*lab
	mode   string
	writes int
}

func (g *groupLab) config() (string, error) {
	cfg, e := g.lab.config()
	cfg += "ip hotspot\n"
	for _, row := range g.rows {
		c := row.(object)
		mac := txt(c, "mac")
		cfg += " host " + mac + " permit\n"
		if p := txt(c, "policy"); p != "" {
			cfg += " host " + mac + " policy " + p + "\n"
		}
	}
	return cfg + "!\n", e
}
func (g *groupLab) apply(lines []string) error {
	if slices.Equal(lines, []string{"system configuration save"}) {
		g.saves++
		return nil
	}
	g.writes++
	if !slices.Equal(lines, []string{bind(phone, "Policy1"), bind(secondPhone, "Policy1")}) {
		return blocked
	}
	for _, row := range g.rows {
		c := row.(object)
		if txt(c, "mac") == mesh {
			continue
		}
		c["policy"] = "Policy1"
		if g.mode == "partial" {
			return transient
		}
	}
	if g.mode == "lost" {
		return transient
	}
	return nil
}
func TestGroupPolicy29(t *testing.T) {
	for _, mode := range []string{"ok", "lost", "duplicate", "protected", "partial", "stale", "self", "down", "offline"} {
		t.Run(mode, func(t *testing.T) {
			m, q := newAccessLab("permit", "")
			g := &groupLab{lab: m.lab, mode: mode}
			g.links["Wireguard1"].(object)["state"] = "up"
			g.links["Wireguard1"].(object)["connected"] = mode != "down"
			g.blocks["Wireguard1"] = strings.Replace(g.blocks["Wireguard1"], "\ndown\n", "\nup\n", 1)
			g.rows = append(g.rows, object{"mac": secondPhone, "active": true, "registered": true, "name": "Desk", "ip": "192.168.10.77", "policy": ""})
			g.extra += "known host \"Desk\" " + secondPhone + "\n"
			plan, e := operate(g, q)
			if e != nil || !plan.Writable {
				t.Fatal("plan", e)
			}
			q.Op = "assignGroup"
			q.Model = plan.Model
			q.Confirm = true
			q.Revision = plan.Revision
			q.Policy = "Policy1"
			q.Selected = []string{phone, secondPhone}
			switch mode {
			case "protected":
				q.Selected[1] = mesh
			case "duplicate":
				q.Selected[1] = phone
			case "stale":
				q.Revision = "old"
			case "self":
				q.DeviceIPs = []string{"192.168.10.77"}
			case "offline":
				g.rows[2].(object)["active"] = false
			}
			_, err := operate(g, q)
			switch mode {
			case "ok", "lost":
				if err != nil || g.writes != 1 || g.saves != 1 {
					t.Fatalf("group %v writes %d saves %d", err, g.writes, g.saves)
				}
			case "partial":
				if err == nil || g.writes != 1 || g.saves != 0 {
					t.Fatal("partial result saved or repeated")
				}
			default:
				if err == nil || g.writes != 0 || g.saves != 0 {
					t.Fatal("unexpected write")
				}
			}
		})
	}
}
