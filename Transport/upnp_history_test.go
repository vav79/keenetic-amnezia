package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var portNow = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

const fakeAck = "Dec 22 17:05:00 dhcpd: sending ACK of 192.168.3.8 to 02:00:00:02:ff:ee."
const fakeAdd = "Dec 22 17:05:10 ndm: UPnP::Service: \"local-test\": redirect rule added: udp ISP/Vlan2:50000 -> 192.168.3.8:7000."

func fixtureHosts() object {
	return object{"host": []any{object{"name": "Лаборатория", "mac": "02:00:00:02:ff:ee", "ip": "0.0.0.0", "active": false}, object{"name": "Other", "mac": "02:00:00:02:ff:dd", "ip": "192.168.3.8", "active": true}}}
}
func TestPortHistoryEvidence(t *testing.T) {
	raw := []any{object{"output": fakeAdd + "\n" + fakeAck + "\n" + fakeAdd + "\nDec 22 17:06:00 ndm: UPnP::Service: redirect and forward rules deleted: udp 50000.\nDec 22 17:07:00 credentials-private"}}
	h := buildPortHistory(raw, fixtureHosts(), nil, portNow)
	if !h.Updated || len(h.Events) != 1 {
		t.Fatal(h.Notice)
	}
	e := h.Events[0]
	if !e.Identified || !strings.Contains(e.Device, "Лаборатория") || !strings.HasPrefix(e.When, "22.12.2026 17:05:10") || !strings.Contains(e.When, "оценочный") || e.Mapping != "UDP 50000 → 192.168.3.8:7000" {
		t.Fatal(e)
	}
	b, _ := json.Marshal(h)
	for _, secret := range []string{"credentials-private", "ISP/Vlan2", "local-test", "02:00:00:02", "dhcpd", "Other", "UPnP::Service"} {
		if strings.Contains(string(b), secret) {
			t.Fatal("sensitive source field returned")
		}
	}
	repeated := buildPortHistory(fakeAdd, nil, h.Events, portNow)
	if !strings.Contains(repeated.Notice, "Новых событий · 0") || repeated.Events[0] != e {
		t.Fatal("duplicate refresh")
	}
	stale := buildPortHistory(nil, nil, h.Events, portNow)
	if stale.Updated || len(stale.Events) != 1 || stale.Events[0] != e {
		t.Fatal("lost cache")
	}
	if len(buildPortHistory(nil, nil, nil, portNow).Events) > 0 {
		t.Fatal("cross site")
	}
}
func TestPortHistoryRefusesCurrentIPGuess(t *testing.T) {
	for _, ack := range []string{"", strings.Replace(fakeAck, "17:05:00", "17:06:00", 1), strings.Replace(fakeAck, "17:05:00", "16:55:00", 1), fakeAck + "\n" + strings.Replace(fakeAck, "ff:ee", "ff:dd", 1)} {
		h := buildPortHistory(ack+"\n"+fakeAdd, fixtureHosts(), nil, portNow)
		if len(h.Events) != 1 || h.Events[0].Identified || strings.Contains(h.Events[0].Device, "Other") {
			t.Fatal("guessed a device")
		}
	}
	// A later lease must not rename an old rule.
	h := buildPortHistory(fakeAck+"\n"+fakeAdd+"\n"+strings.NewReplacer("17:05:00", "17:05:20", "ff:ee", "ff:dd").Replace(fakeAck)+"\n"+strings.Replace(fakeAdd, "17:05:10", "17:05:30", 1), fixtureHosts(), nil, portNow)
	if len(h.Events) != 2 || !strings.HasPrefix(h.Events[0].Device, "Other") || !strings.HasPrefix(h.Events[1].Device, "Лаборатория") {
		t.Fatal("lease reuse")
	}
}
func TestPortHistoryFormatsAndBounds(t *testing.T) {
	structured := []any{object{"timestamp": "2026-12-22T13:14:15+05:00", "ident": "ndm", "message": "UPnP::Manager: redirect rule added: tcp WAN:80 -> 10.1.1.88:8080."}}
	h := buildPortHistory(structured, nil, nil, portNow)
	if !h.Updated || len(h.Events) != 1 || h.Events[0].When != "22.12.2026 13:14:15" {
		t.Fatal(h.Notice)
	}
	for _, bad := range []string{strings.Replace(fakeAdd, "50000", "65536", 1), strings.Replace(fakeAdd, "7000", "0", 1), strings.Replace(fakeAdd, "192.168.3.8", "8.8.8.8", 1), strings.Replace(fakeAdd, "Dec", "Bad", 1), strings.Replace(fakeAdd, "udp", "invalid", 1), fakeAdd + " leak"} {
		if len(buildPortHistory(bad, nil, nil, portNow).Events) > 0 {
			t.Fatal("invalid event")
		}
	}
	var lines []any
	for i := 0; i < 110; i++ {
		lines = append(lines, strings.Replace(fakeAdd, "50000", fmt.Sprint(1000+i), 1))
	}
	first := buildPortHistory(lines, nil, nil, portNow)
	twice := buildPortHistory(lines, nil, first.Events, portNow)
	if len(first.Events) != 100 || !strings.Contains(twice.Notice, "Новых событий · 0") {
		t.Fatal(twice.Notice)
	}
	if got := portTime("Dec 31 23:55:20", time.Date(2027, 1, 1, 5, 0, 0, 0, time.UTC)); got.Year() != 2026 {
		t.Fatal("new year")
	}
}
func TestPortHistoryReadOnly(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 429, 503} {
		var calls []string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rci/show/ip/hotspot" && r.Method == "GET" {
				calls = append(calls, "hosts")
				json.NewEncoder(w).Encode(fixtureHosts())
				return
			}
			var q []map[string]string
			if r.URL.Path != "/rci/" || r.Method != "POST" || json.NewDecoder(r.Body).Decode(&q) != nil || len(q) != 1 || len(q[0]) != 1 {
				t.Error("wrong endpoint")
				w.WriteHeader(403)
				return
			}
			cmd := q[0]["parse"]
			if cmd != "show log 3000 once" && cmd != "show log 500 once" {
				t.Error("unapproved command")
			}
			calls = append(calls, cmd)
			if len(calls) == 1 && status != 200 {
				w.WriteHeader(status)
				return
			}
			json.NewEncoder(w).Encode([]any{object{"output": fakeAck + "\n" + fakeAdd}})
		}))
		a := &routerAPI{hc: srv.Client(), host: strings.TrimPrefix(srv.URL, "https://")}
		h := a.portHistory(nil, 0)
		srv.Close()
		if status == 200 || status == 400 {
			if len(h.Events) != 1 || !h.Events[0].Identified || len(calls) != (map[int]int{200: 2, 400: 3})[status] {
				t.Fatal(status, calls)
			}
		} else if h.Updated || len(calls) != 1 {
			t.Fatal("unauthorized replay")
		}
	}
}

func TestPortHistoryNestedRCI(t *testing.T) {
	// In the live RCI log ident and timestamp belong to the parent
	// record. Only the direct message object holds the actual text.
	entry := func(stamp, ident, text string) object {
		return object{"timestamp": stamp, "ident": ident,
			"message": object{"level": "Info", "message": text}}
	}
	add := strings.TrimPrefix(fakeAdd, "Dec 22 17:05:10 ndm: ")
	ack := strings.TrimPrefix(fakeAck, "Dec 22 17:05:00 dhcpd: ")
	raw := []any{object{"show": object{"log": object{
		"1": entry("Dec  9 10:11:10", "dhcpd", ack),
		"2": entry("Dec  9 10:11:12", "ndm", add),
		"3": entry("Dec  9 10:11:12", "ndm", add),
		"4": entry("", "ndm", strings.Replace(add, "50000", "55555", 1)),
	}}}}
	h := buildPortHistory(raw, fixtureHosts(), nil, portNow)
	if !h.Updated || len(h.Events) != 1 || !h.Events[0].Identified || !strings.HasPrefix(h.Events[0].Device, "Лаборатория") || !strings.HasPrefix(h.Events[0].When, "09.12.2026 10:11:12") {
		t.Fatal(h.Notice)
	}
	again := buildPortHistory(raw, nil, h.Events, portNow)
	if !again.Updated || len(again.Events) != 1 || again.Events[0] != h.Events[0] || !strings.Contains(again.Notice, "Новых событий · 0") {
		t.Fatal(again.Notice)
	}
	none := buildPortHistory(entry("Dec 22 18:30:25", "ndm", "normal event"), nil, nil, portNow)
	if !none.Updated || len(none.Events) != 0 {
		t.Fatal(none.Notice)
	}
	for _, bad := range []object{
		entry("not a time", "ndm", add),
		{"timestamp": "Dec 22 18:30:25", "message": []any{object{"message": add}}},
		{"timestamp": "Dec 22 18:30:25", "message": object{"message": add, "timestamp": "invalid"}},
		{"timestamp": "Dec 22 18:30:25", "message": object{"message": add + "\n" + add}},
	} {
		if h := buildPortHistory(bad, nil, nil, portNow); len(h.Events) != 0 {
			t.Fatal("borrowed time from another entry")
		}
	}
}

type slowPortLog struct{}

func (slowPortLog) Read([]byte) (int, error) { return 0, context.DeadlineExceeded }
func (slowPortLog) Close() error             { return nil }

func TestPortHistorySlowVPN(t *testing.T) {
	for _, test := range []string{"deadline", "body", "both", "denied"} {
		t.Run(test, func(t *testing.T) {
			n := 0
			a := routerAPI{host: "panel.invalid", hc: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
				n++
				res := &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody}
				if r.Method == "GET" && r.URL.Path == "/rci/show/ip/hotspot" && n == 3 {
					return res, nil
				}
				var q []map[string]string
				if n > 2 || r.Method != "POST" || r.URL.Path != "/rci/" || json.NewDecoder(r.Body).Decode(&q) != nil || len(q) != 1 || len(q[0]) != 1 || q[0]["parse"] != []string{"show log 3000 once", "show log 500 once"}[n-1] {
					t.Fatal("unexpected request")
				}
				if test == "both" || n == 1 && test == "deadline" {
					return nil, context.DeadlineExceeded
				}
				if n == 1 {
					if test == "denied" {
						res.StatusCode = 403
					}
					res.Body = slowPortLog{}
					return res, nil
				}
				b, _ := json.Marshal([]object{{"output": fakeAck + "\n" + fakeAdd}})
				res.Body = io.NopCloser(strings.NewReader(string(b)))
				return res, nil
			})}}
			prev := buildPortHistory(fakeAdd, nil, nil, time.Now()).Events
			h := a.portHistory(prev, 0)
			if len(h.Events) != 1 {
				t.Fatal("lost history")
			}
			if test == "both" || test == "denied" {
				if h.Updated || n != map[string]int{"both": 2, "denied": 1}[test] || h.Events[0] != prev[0] {
					t.Fatal("unexpected retry or stale data reported fresh")
				}
			} else if !h.Updated || !strings.Contains(h.Notice, "500") || n != 3 {
				t.Fatal(h.Notice, n)
			}
		})
	}
}

func TestPortHistoryShortSample(t *testing.T) {
	for _, test := range []struct {
		mode                string
		wantLimit, requests int
		updated             bool
	}{
		{"merge", 0, 3, true}, {"timeout", 100, 3, true}, {"forbidden", 100, 2, true},
		{"auth", 0, 1, false}, {"invalid", 100, 2, true}, {"empty", 100, 2, true},
		{"unsupported", 0, 3, true}, {"unavailable", 0, 3, false},
	} {
		t.Run(test.mode, func(t *testing.T) {
			calls := 0
			a := routerAPI{host: "fixture.invalid", hc: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
				calls++
				res := &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody}
				if r.Method == "GET" && r.URL.Path == "/rci/show/ip/hotspot" && calls == 3 {
					b, _ := json.Marshal(fixtureHosts())
					res.Body = io.NopCloser(strings.NewReader(string(b)))
					return res, nil
				}
				var q []map[string]string
				if r.Method != "POST" || r.URL.Path != "/rci/" || calls > 3 || json.NewDecoder(r.Body).Decode(&q) != nil || len(q) != 1 || len(q[0]) != 1 || q[0]["parse"] != []string{"show log 100 once", "show log 3000 once", "show log 500 once"}[calls-1] {
					t.Fatal("unexpected request")
				}
				if test.mode == "unavailable" {
					return nil, context.DeadlineExceeded
				}
				line := fakeAck + "\n" + fakeAdd
				if calls == 1 {
					switch test.mode {
					case "auth":
						res.StatusCode = 401
						return res, nil
					case "unsupported":
						res.StatusCode = 400
						return res, nil
					case "merge":
						line = fakeAdd
					case "empty":
						line = "Dec 22 17:05:00 ndm: ordinary event"
					}
				} else {
					switch test.mode {
					case "timeout", "empty":
						return nil, context.DeadlineExceeded
					case "forbidden":
						res.StatusCode = 403
						return res, nil
					case "invalid":
						line = "no timestamp"
					}
				}
				b, _ := json.Marshal([]object{{"output": line}})
				res.Body = io.NopCloser(strings.NewReader(string(b)))
				return res, nil
			})}}
			h := a.portHistory(nil, 6*time.Second)
			if h.Updated != test.updated || h.Limit != test.wantLimit || calls != test.requests {
				t.Fatal(h.Notice, calls)
			}
			if test.mode == "empty" || !test.updated {
				if len(h.Events) != 0 {
					t.Fatal("spurious event")
				}
			} else if len(h.Events) != 1 || !h.Events[0].Identified || test.requests == 3 && !strings.HasPrefix(h.Events[0].Device, "Лаборатория") {
				t.Fatal("missing lease or duplicate")
			}
		})
	}
}
