package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContainerGuard(t *testing.T) {
	l := layout{Server: "8.8.8.8", Port: 51871, Segment: 201}
	id := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, ports, bindings, subnet string
		ok                            bool
	}{
		{"amnezia-awg", "[{\"PublicPort\":51009,\"Type\":\"udp\"}]", "{\"51009/udp\":[{\"HostPort\":\"51009\"}]}", "172.27.0.0/16", true},
		{"live collision", "[{\"PublicPort\":51871,\"Type\":\"udp\"}]", "{}", "172.27.0.0/16", false},
		{"published range", "[]", "{\"1194/udp\":[{\"HostPort\":\"51870-51875\"}]}", "172.27.0.0/16", false},
		{"stopped container", "[]", "{\"1111/udp\":[{\"HostPort\":\"51871\"}]}", "172.27.0.0/16", false},
		{"TCP unaffected", "[{\"PublicPort\":51871,\"Type\":\"tcp\"}]", "{}", "172.27.0.0/16", true},
		{"overlap", "[]", "{}", "10.176.0.0/16", false},
		{"malformed", "[]", "{}", "bad", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			get := func(path string, dst any) error {
				var body string
				switch path {
				case "containers/json?all=1":
					body = fmt.Sprintf(`[{"Id":"%s","Ports":%s}]`, id, tc.ports)
				case "containers/" + id + "/json":
					body = fmt.Sprintf(`{"HostConfig":{"PortBindings":%s}}`, tc.bindings)
				case "networks":
					body = fmt.Sprintf(`[{"IPAM":{"Config":[{"Subnet":"%s"}]}}]`, tc.subnet)
				default:
					t.Fatal("unexpected Docker endpoint")
				}
				return json.Unmarshal([]byte(body), dst)
			}
			v, e := audit(l, get, nil)
			if (e == nil) != tc.ok || v.matches(l) != tc.ok {
				t.Fatal("guard")
			}
			if tc.ok {
				other := l
				other.Port++
				if v.matches(other) {
					t.Fatal("wrong port")
				}
				v.At -= 31
				if v.matches(l) {
					t.Fatal("expired")
				}
				if _, e = audit(l, get, []netip.Prefix{netip.MustParsePrefix("10.176.201.0/26")}); e == nil {
					t.Fatal("overlap")
				}
			}
		})
	}
	if _, e := audit(l, func(string, any) error { return unavailable }, nil); e == nil {
		t.Fatal("missing Docker")
	}
}
func TestScope(t *testing.T) {
	r := loop(1)
	defer r.Close()
	p := make([]byte, 40)
	p[0] = 0x45
	p[3] = 40
	p[9] = 6
	p[32] = 0x50
	copy(p[12:], []byte{10, 176, 1, 3, 10, 176, 1, 2, 200, 40, 1, 187})
	if !r.allow(p) {
		t.Fatal("allow client HTTPS")
	}
	for _, i := range []int{0, 3, 6, 7, 9, 13, 14, 16, 17, 18, 19, 23, 32} {
		bad := append([]byte(nil), p...)
		if i == 32 {
			bad[i] = 0x40
		} else {
			bad[i] ^= 1
		}
		if r.allow(bad) {
			t.Fatal("out of scope", i)
		}
	}
	copy(p[12:], []byte{10, 176, 1, 2, 10, 176, 1, 3, 1, 187, 200, 40})
	p[33] = 2
	if r.allow(p) {
		t.Fatal("reverse SYN")
	}
	p[33] = 0x12
	if !r.allow(p) {
		t.Fatal("SYN ACK")
	}
}
func TestKit(t *testing.T) {
	l := layout{Server: "8.8.8.8", Port: 51871, Segment: 201}
	for _, central := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "one")
		must(t, prepare(dir, l, central))
		if prepare(dir, l, central) == nil {
			t.Fatal("overwrite")
		}
		for _, name := range []string{"client", "router"} {
			path := filepath.Join(dir, name+".conf")
			info, e := os.Stat(path)
			must(t, e)
			if info.Mode().Perm() != 0600 {
				t.Fatal("access")
			}
			data, e := os.ReadFile(path)
			must(t, e)
			if strings.Contains(string(data), "0.0.0.0/0") || name == "client" && !strings.Contains(string(data), "AllowedIPs = 10.176.201.2/32") {
				t.Fatal("route")
			}
		}
		if central {
			if _, e := os.Stat(filepath.Join(dir, "hub.conf")); e != nil {
				t.Fatal("hub")
			}
			if _, e := load(dir); e == nil {
				t.Fatal("central as VPS")
			}
			continue
		}
		if change(dir, "router", false) == nil || change(dir, "../escape", true) == nil || change(dir, "client", true) == nil {
			t.Fatal("unsafe operation")
		}
	}
}
