package main

import (
	"encoding/json"
	"strings"
	"testing"
)

type natLab struct {
	client, iface int
	mode          string
}

func (m *natLab) get(path string) (object, error) {
	switch path {
	case "version":
		return object{"model": "Lab"}, nil
	case "ip/hotspot":
		m.client++
		row := object{"policy": "Policy3", "mac": phone, "ip": "192.168.10.2", "active": true}
		if m.client == 2 && m.mode == "changed" {
			row["policy"] = ""
		}
		return object{"host": []any{row}}, nil
	case "interface":
		m.iface++
		all := object{"Wireguard4": object{"state": "up", "description": "Example", "address": "10.12.0.2"}, "ISP": object{"state": "up", "address": "172.16.0.9"}}
		if m.mode == "overlap" || (m.mode == "stale" && m.iface == 2) {
			all["Wireguard1"] = object{"connected": true, "address": "10.12.0.2"}
		}
		return all, nil
	}
	return nil, blocked
}
func (m *natLab) natRows() (any, error) {
	row := func(src, dst, out string, count int) object {
		return object{"src": src, "dst": dst, "src-out": dst, "dst-out": out, "packets": "2", "packets-out": count, "dport": 443}
	}
	src := "192.168.10.2"
	switch m.mode {
	case "empty":
		return object{"connection": []any{}}, nil
	case "bad":
		return object{"status": "message"}, nil
	case "denied":
		return nil, natMissing
	}
	return object{"connection": []any{row(src, "9.9.9.9", "10.12.0.2", 2), row(src, "9.9.9.9", "10.12.0.2", 0), row(src, "8.8.8.8", "172.16.0.9", 1), row(src, "8.8.8.8", "", 1), row(src, "192.168.10.1", "10.12.0.2", 4), row("192.168.10.3", "9.9.9.9", "10.12.0.2", 6)}}, nil
}
func TestRoute(t *testing.T) {
	for _, mode := range []string{"normal", "changed", "stale", "overlap", "bad", "denied", "empty", "wrongIP", "wrongMAC", "wrongModel"} {
		t.Run(mode, func(t *testing.T) {
			m := &natLab{mode: mode}
			q := command{Op: "route", Model: "Lab", Policy: "Policy3", ExpectedIP: "192.168.10.2", Mac: phone}
			if mode == "wrongIP" {
				q.ExpectedIP = "192.168.10.3"
			}
			if mode == "wrongMAC" {
				q.Mac = mesh
			}
			if mode == "wrongModel" {
				q.Model = "Other"
			}
			r, e := observeRoute(m, q)
			switch mode {
			case "normal":
				if e != nil || r.Route.Total != 4 || r.Route.Unknown != 1 || len(r.Route.Paths) != 2 || r.Route.Paths[1].ID != "Wireguard4" || r.Route.Paths[1].Count != 2 || r.Route.Paths[1].Replies != 1 {
					t.Fatal(mode, e)
				}
			case "overlap":
				if e != nil || r.Route.Unknown != 3 || len(r.Route.Paths) != 1 {
					t.Fatal(mode)
				}
			case "empty":
				if e != nil || r.Route.Total != 0 {
					t.Fatal(mode)
				}
			default:
				if e == nil || r.Route != nil {
					t.Fatal(mode)
				}
			}
			b, _ := json.Marshal(r)
			for _, value := range []string{"9.9.9.9", "8.8.8.8", "192.168.10.", phone, "dport"} {
				if strings.Contains(string(b), value) {
					t.Fatal("sensitive output")
				}
			}
			if _, e := execute(q); e != blocked {
				t.Fatal("management required")
			}
		})
	}
}
func TestPublicRouteDestination(t *testing.T) {
	for _, ip := range []string{"100.64.10.1", "127.0.0.1", "10.1.1.1", "169.254.1.1", "224.1.1.1", "192.0.2.1", "192.168.2.1", "::1", "garbage"} {
		if publicDestination(ip) {
			t.Error(ip)
		}
	}
}
