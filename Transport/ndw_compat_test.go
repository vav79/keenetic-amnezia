package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestExplicitAccountSelection(t *testing.T) {
	const digest = "cf372de0adf6162e2bbf487c08e5035a"
	for _, mode := range []string{"auto-empty", "explicit", "v4-only", "withdrawn", "no-cookie", "inconsistent-realm", "denied"} {
		t.Run(mode, func(t *testing.T) {
			var gets, posts atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/auth" || r.Header.Get("X-NDMA-TKN") != "" {
					t.Error("wrong request")
					w.WriteHeader(403)
					return
				}
				if r.Method == "GET" {
					n := gets.Add(1)
					if mode != "no-cookie" {
						http.SetCookie(w, &http.Cookie{Name: "sid", Value: "lab", Secure: true, Path: "/"})
					}
					realm := "office"
					if mode == "inconsistent-realm" && n > 1 {
						realm = "another"
					}
					w.Header().Set("X-NDM-Realm", realm)
					w.Header().Set("X-NDM-Challenge", "challenge")
					if mode != "v4-only" && !(mode == "withdrawn" && n > 1) {
						w.Header().Add("WWW-Authenticate", `x-ndw2-interactive realm="office" challenge="challenge"`)
					}
					w.Header().Add("WWW-Authenticate", `x-ndw4-interactive endpoint="/auth" data="e30="`)
					w.WriteHeader(401)
					return
				}
				posts.Add(1)
				var body map[string]string
				if _, e := r.Cookie("sid"); e != nil || r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || body["login"] != "test" || len(body) != 2 {
					t.Error("invalid login session")
					w.WriteHeader(403)
					return
				}
				if mode == "auto-empty" {
					if body["nonce"] == "" || body["password"] != "" || body["proof"] != "" {
						t.Error("unexpected second method")
					}
					w.WriteHeader(401)
					return
				}
				if body["password"] != fmt.Sprintf("%x", sha256.Sum256([]byte("challenge"+digest))) {
					t.Error("unexpected method")
				}
				if mode == "denied" {
					w.WriteHeader(401)
					return
				}
				w.WriteHeader(200)
			}))
			defer s.Close()
			fresh := func() *routerAPI {
				c := *s.Client()
				c.Jar, _ = cookiejar.New(nil)
				return &routerAPI{hc: &c, host: s.Listener.Addr().String(), pin: testKey(25)}
			}
			explicit := mode != "auto-empty"
			offer, e := fresh().selectAccountScheme(explicit)
			if mode == "v4-only" || mode == "no-cookie" {
				if e == nil || posts.Load() != 0 {
					t.Fatal("unconfirmed NDW2")
				}
				return
			}
			if e != nil || offer.Pin == "" {
				t.Fatal("realm", e)
			}
			if !explicit {
				if offer.Scheme != "NDW4" {
					t.Fatal("unexpected downgrade")
				}
				q := command{Op: "read", User: "test", NewPassword: []byte("example"), Pin: offer.Pin}
				result := monitored(q, func(v command) (report, error) { a := fresh(); a.trace = v.trace; return report{}, a.signIn(v) }, func(time.Duration) { t.Fatal("retry") })
				if posts.Load() != 1 || result.AuthIssue != "ndw4-no-challenge" || result.Error != missingStartV4.Error() || result.Enrollment != "" || result.Check.Attempts != 1 {
					t.Fatal("unexpected automatic retry or missing diagnostic")
				}
				return
			}
			if offer.Scheme != "NDW2" || offer.Realm != "office" {
				t.Fatal("wrong protocol")
			}
			q := command{Op: "read", User: "test", ExplicitNDW2: true, Realm: offer.Realm, Digest: digest, Pin: offer.Pin}
			e = fresh().signIn(q)
			switch mode {
			case "withdrawn", "inconsistent-realm":
				if e == nil || posts.Load() != 0 {
					t.Fatal("changed offer")
				}
			case "denied":
				if e == nil || posts.Load() != 1 || !strings.Contains(e.Error(), "401") {
					t.Fatal("denial retried")
				}
			case "explicit":
				if e != nil || posts.Load() != 1 {
					t.Fatal("explicit login", e)
				}
				if e = fresh().signIn(q); e != nil || posts.Load() != 2 {
					t.Fatal("saved login", e)
				}
			}
		})
	}
}
func TestNDWChoiceGuards(t *testing.T) {
	h := http.Header{}
	h.Set("X-NDM-Realm", "lab")
	h.Set("X-NDM-Challenge", "one")
	for _, m := range []string{`x-ndw4-interactive realm="name, x-ndw2-interactive foo" endpoint="/auth"`, `x-ndw2-interactive-bad`, "", "Basic"} {
		h.Set("WWW-Authenticate", m)
		if offersNDW2(h) {
			t.Fatal("invalid offer accepted")
		}
	}
	h.Set("WWW-Authenticate", menu)
	if !offersNDW2(h) {
		t.Fatal("combined announcement not detected")
	}
	h.Del("X-NDM-Challenge")
	if offersNDW2(h) {
		t.Fatal("missing challenge")
	}
	for _, q := range []command{{Op: "read", NewPassword: []byte("example")}, {Op: "probeAccount", Token: "invalid"}, {Op: "probeAccount", V4Key: "invalid"}, {Op: "read", Profile: &Profile{}}} {
		q.ExplicitNDW2 = true
		if _, e := execute(q); !errors.Is(e, blocked) {
			t.Fatal("credential mix")
		}
	}
}
func TestFirstLoginSingleAttempt(t *testing.T) {
	calls := 0
	r := monitored(command{Op: "read", Pin: "test", FirstLogin: true}, func(q command) (report, error) {
		calls++
		return report{}, transient
	}, func(time.Duration) { t.Error("repeated initial login") })
	if calls != 1 || r.Check.Attempts != 1 || r.Error == "" {
		t.Fatal("unconfirmed enrollment")
	}
}
