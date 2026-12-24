package main

import (
	"strings"
	"testing"
)

type recoverLab struct {
	*accessLab
	outcome string
	checks  int
}

func (l *recoverLab) status(online bool) {
	v := l.links["Wireguard1"].(object)
	v["connected"] = online
	v["wireguard"] = object{"peer": []any{object{"online": online, "enabled": true, "txbytes": 55, "rxbytes": 0}}}
}
func (l *recoverLab) get(name string) (object, error) {
	if name == "version" {
		l.checks++
		if l.checks == 3 && l.outcome == "revived" {
			l.status(true)
		}
	}
	return l.accessLab.get(name)
}
func (l *recoverLab) apply(lines []string) error {
	if strings.Join(lines, ";") != "interface Wireguard1 down;interface Wireguard1 up" {
		panic(lines)
	}
	l.commands = append(l.commands, lines...)
	if l.outcome == "off" {
		l.links["Wireguard1"].(object)["state"] = "down"
	}
	if l.outcome == "lost" || l.outcome == "off" {
		return transient
	}
	if l.outcome == "ok" {
		l.status(true)
	}
	return nil
}
func TestRecoverVPN(t *testing.T) {
	for _, test := range []string{"ok", "idle", "lost", "off", "management", "revived", "no consent", "conflict"} {
		t.Run(test, func(t *testing.T) {
			a, q := newAccessLab("permit", "Policy1")
			m := &recoverLab{accessLab: a, outcome: test}
			m.links["Wireguard1"].(object)["state"] = "up"
			m.blocks["Wireguard1"] = strings.Replace(m.blocks["Wireguard1"], "down\n", "up\n", 1)
			m.status(false)
			if test == "conflict" {
				m.blocks["Wireguard0"] += "ip address 10.60.1.2 255.255.255.255\n"
			}
			s, e := readState(m, q)
			if e != nil {
				t.Fatal(e)
			}
			q.Op = "recoverVPN"
			q.Confirm = test != "no consent"
			q.ID = "Wireguard1"
			q.Model = s.Model
			q.Revision = s.Revision
			if test == "management" {
				q.ID = "Wireguard0"
			}
			r, e := operate(m, q)
			if test == "ok" || test == "idle" {
				if e != nil || r.Message == "" {
					t.Fatal("not confirmed", e)
				}
			} else if e == nil {
				t.Fatal("unsafe")
			}
			expected := 0
			if test == "ok" || test == "idle" || test == "lost" || test == "off" {
				expected = 2
			}
			if len(m.commands) != expected || m.saves != 0 {
				t.Fatal(m.commands)
			}
		})
	}
}
