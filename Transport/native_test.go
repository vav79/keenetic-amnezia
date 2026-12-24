package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func v31fixture() string {
	s := strings.Replace(testConf(), "[Peer]", fmt.Sprintf("S3=11\nS4=12\nHeaderProtectionKey=%s\nRekeyAfterTime=115-118\nRekeyTimeout=3-5\nRejectAfterTime=170-180\nKeepaliveTimeout=8-10\nMaxHandshakeAttempts=15-20\nRandomTrailers=on\nDisableCookies=off\n[Peer]", testKey(50)), 1)
	s = strings.Replace(s, "AllowedIPs=0.0.0.0/0", "AllowedIPs=0.0.0.0/0, ::/0", 1)
	s = strings.Replace(s, "PersistentKeepalive=25", "PersistentKeepalive=21-27", 1)
	return s
}
func TestNativeFile(t *testing.T) {
	raw := v31fixture()
	c, e := parseConfig(raw)
	if e != nil || c.native == nil || !c.dual {
		t.Fatal(e)
	}
	copy, e := parseConfig(c.wireFile())
	if e != nil || len(copy.native) != len(c.native) {
		t.Fatal("round-trip")
	}
	for key, v := range c.native {
		if copy.native[key] != v {
			t.Fatal("omitted field", key)
		}
	}
	result, e := execute(command{Op: "preview", File: raw})
	if e != nil || strings.Contains(result.Message, testKey(50)) || !strings.Contains(result.Message, "::/0") || !strings.Contains(result.Message, "DNS") {
		t.Fatal("summary")
	}
	checkClean(t, result)
	for _, file := range []string{
		strings.Replace(raw, "=on", "=whatever", 1), strings.Replace(raw, "21-27", "34-7", 1), strings.Replace(raw, testKey(50), "bad", 1), strings.Replace(raw, "::/0", "::1/128", 1), raw + "PostUp=cmd\n"} {
		if _, e := parseConfig(file); e == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
}

type v31lab struct {
	*lab
	sc       object
	failAt   string
	imported bool
}

func (l *v31lab) get(name string) (object, error) {
	if name == "sc/interface" {
		return l.sc, nil
	}
	return l.lab.get(name)
}
func (l *v31lab) apply(lines []string) error {
	for _, line := range lines {
		if strings.HasPrefix(line, "no ip name-server ") {
			l.extra = strings.Replace(l.extra, strings.TrimPrefix(line, "no ")+"\n", "", 1)
			continue
		}
		if e := l.lab.apply([]string{line}); e != nil {
			return e
		}
	}
	return nil
}
func (l *v31lab) importNew(id, body string) error {
	l.imported = true
	if l.failAt == "reject" {
		return errors.New("rejected")
	}
	cfg, e := parseConfig(body)
	if e != nil {
		return e
	}
	it := l.links[id].(object)
	it["address"] = cfg.IP
	it["state"] = "up"
	l.blocks[id] += "ip address " + network(cfg.Prefix) + "\nwireguard asc ...\nwireguard peer " + cfg.Peer + "\nendpoint " + cfg.Endpoint + "\nallow-ips 0.0.0.0 0.0.0.0\n"
	if l.failAt != "v6" {
		l.blocks[id] += "allow-ips :: 0\n"
	}
	if l.failAt != "dns" {
		l.extra += "ip name-server 10.77.1.1 \"\" on " + id + "\n"
	}
	asc := object{"header-protection-key": testKey(50), "jc": 3, "jmin": 12, "jmax": 89, "s1": 24, "s2": 64, "s3": 11, "s4": 12, "h1": 92, "h2": 105, "h3": 185, "h4": 288,
		"rekey-after-time-start": 115, "rekey-after-time-end": 118, "rekey-timeout-start": 3, "rekey-timeout-end": 5, "reject-after-time-start": 170, "reject-after-time-end": 180, "keepalive-timeout-start": 8, "keepalive-timeout-end": 10, "max-handshake-attempts-start": 15, "max-handshake-attempts-end": 20, "random-trailers": 1, "disable-cookies": 0}
	if l.failAt == "asc" {
		delete(asc, "header-protection-key")
	}
	peer := object{"key": cfg.Peer, "keepalive-interval": object{"interval": 21, "end-interval": 27}}
	l.sc = object{id: object{"wireguard": object{"asc": asc, "peer": []any{peer}}}}
	return nil
}
func TestNativeManagement(t *testing.T) {
	for _, fail := range []string{"", "reject", "asc", "dns", "v6", "unsupported"} {
		l := &v31lab{lab: mock(), failAt: fail}
		if fail == "unsupported" {
			l.version = "5.1.8"
		}
		q := requestFor(t, l.lab, "create")
		q.File = v31fixture()
		q.Name = "Test_1"
		q.ID = ""
		r, e := operate(l, q)
		if fail == "" {
			if e != nil || len(l.links) != 4 || l.saves != 1 || l.links["Wireguard3"].(object)["state"] != "down" {
				t.Fatal("create", e)
			}
			checkClean(t, r)
		} else {
			if e == nil || l.saves != 0 || len(l.links) != 3 || strings.Contains(l.extra, "Wireguard3") {
				t.Fatal("cleanup", fail, e)
			}
			if fail == "unsupported" && (len(l.commands) > 0 || l.imported) {
				t.Fatal("unsupported firmware modified")
			}
		}
		for _, cmd := range l.commands {
			if strings.Contains(cmd, "Wireguard0") || strings.Contains(cmd, "Wireguard1") || strings.Contains(cmd, "Wireguard2") {
				t.Fatal("old interface changed")
			}
		}
	}
}
