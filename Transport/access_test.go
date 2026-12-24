package main

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

type accessLab struct {
	*lab
	mode, policy                                             string
	dropPolicy, loseReply, noEffect, failReadback, saveFails bool
	saved                                                    string
}

func newAccessLab(mode, policy string) (*accessLab, command) {
	m := &accessLab{lab: mock(), mode: mode, policy: policy}
	m.links["Wireguard0"].(object)["connected"] = true
	m.rows[0].(object)["policy"] = policy
	m.extra += "known host \"Phone\" " + phone + "\nknown host \"Mesh\" " + mesh + "\nip hotspot\n host " + mesh + " permit\n!\n"
	q := command{Op: "control", Management: "test", Router: "10.90.1.2", Host: "test.example.org", Pin: "lab", DeviceIPs: []string{"192.168.10.8"}, AccessRecords: map[string]string{}}
	return m, q
}
func (m *accessLab) config() (string, error) {
	if m.failReadback && len(m.commands) > 0 {
		return "", transient
	}
	cfg, e := m.lab.config()
	cfg += "ip hotspot\n"
	if m.mode != "" {
		cfg += " host " + phone + " " + m.mode + "\n"
	}
	if m.policy != "" {
		cfg += " host " + phone + " policy " + m.policy + "\n"
	}
	return cfg + "!\n", e
}
func (m *accessLab) apply(lines []string) error {
	if len(lines) != 1 {
		panic("expected one command per verified change")
	}
	cmd := lines[0]
	m.commands = append(m.commands, cmd)
	if m.noEffect {
		return transient
	}
	host := "ip hotspot host " + phone + " "
	switch cmd {
	case host + "deny":
		m.mode = "deny"
		if m.dropPolicy {
			m.policy = ""
		}
	case "no " + host + "policy":
		if m.mode != "deny" {
			panic("removed route without deny")
		}
		m.policy = ""
	case host + "policy Policy1":
		if m.mode != "deny" {
			panic("restored VPN after permitting traffic")
		}
		m.policy = "Policy1"
	case host + "permit", host + "conform", "no " + host + "access":
		if m.saved == "Policy1" && m.policy != "Policy1" {
			panic("WAN leak")
		}
		m.mode = strings.TrimPrefix(cmd, host)
		if strings.HasPrefix(cmd, "no ") {
			m.mode = ""
		}
	case "system configuration save":
		m.saves++
		if m.saveFails {
			return transient
		}
		return nil
	default:
		panic(cmd)
	}
	m.rows[0].(object)["policy"] = m.policy
	if m.loseReply {
		return transient
	}
	return nil
}
func accessRequest(t *testing.T, m *accessLab, q command, op string) command {
	t.Helper()
	q.Op = "control"
	s, e := readState(m, q)
	if e != nil {
		t.Fatal(e)
	}
	c := s.client(phone)
	if c == nil || c.AccessOp != op || c.AccessReceipt == "" {
		t.Fatalf("unavailable %#v", c)
	}
	q.Op = op
	q.Confirm = true
	q.Model = s.Model
	q.Mac = phone
	q.ExpectedIP = c.IP
	q.Revision = s.Revision
	if op == "blockInternet" {
		q.AccessRecords[phone] = c.AccessReceipt
	}
	return q
}
func TestInternetRoundTrip(t *testing.T) {
	for _, mode := range []string{"", "permit", "conform"} {
		for _, policy := range []string{"", "Policy1"} {
			for _, drop := range []bool{false, true} {
				m, q := newAccessLab(mode, policy)
				m.saved = policy
				m.dropPolicy = drop
				m.loseReply = true
				q = accessRequest(t, m, q, "blockInternet")
				if _, err := operate(m, q); err != nil || m.mode != "deny" || m.policy != "" || m.saves != 1 {
					t.Fatal("deny", err, m.commands)
				}
				if _, err := operate(m, q); err == nil {
					t.Fatal("replayed write")
				}
				data, _ := json.Marshal(q.AccessRecords)
				if strings.Contains(string(data), "sentinel") || strings.Contains(string(data), "Phone") {
					t.Fatal("secret in record")
				}
				q.AccessRecords = nil
				if err := json.Unmarshal(data, &q.AccessRecords); err != nil {
					t.Fatal(err)
				}
				q = accessRequest(t, m, q, "restoreInternet")
				if _, err := operate(m, q); err != nil || m.mode != mode || m.policy != policy || m.saves != 2 {
					t.Fatal("restore", err, m.commands)
				}
				if slices.ContainsFunc(m.commands, func(s string) bool { return strings.Contains(s, mesh) }) {
					t.Fatal("other host")
				}
				expected := 4
				if policy != "" {
					expected++
					if !drop {
						expected++
					}
				}
				if len(m.commands) != expected {
					t.Fatal("unexpected retry", m.commands)
				}
			}
		}
	}
}
func TestInternetNoWrite(t *testing.T) {
	for _, test := range []string{"missing record", "another host", "different key", "wrong target", "self", "no local addresses", "multicast", "mesh", "duplicate", "unregistered", "changed policy", "changed identity", "edited route", "inactive", "unknown policy", "schedule", "unconfirmed", "system", "changed lease", "no hub", "own interface", "gateway", "bad OS", "local", "other router", "no pin", "repeater"} {
		t.Run(test, func(t *testing.T) {
			m, q := newAccessLab("permit", "Policy1")
			q = accessRequest(t, m, q, "blockInternet")
			row := m.rows[0].(object)
			switch test {
			case "missing record":
				q.AccessRecords = nil
			case "another host":
				q.Host = "other.example.org"
			case "different key":
				q.Pin = "other"
			case "wrong target":
				q.Mac = mesh
			case "self":
				q.DeviceIPs = []string{q.ExpectedIP}
			case "no local addresses":
				q.DeviceIPs = nil
			case "multicast":
				row["mac"] = "ff:ff:ff:ff:ff:ff"
			case "mesh":
				row["mesh"] = true
			case "duplicate":
				m.rows = append(m.rows, row)
			case "unregistered":
				row["registered"] = false
			case "changed policy":
				m.policy = ""
				row["policy"] = ""
			case "changed identity":
				row["name"] = "Other"
			case "edited route":
				m.extra = strings.Replace(m.extra, "Family", "New", 1)
			case "inactive":
				row["active"] = false
			case "unknown policy":
				delete(row, "policy")
			case "schedule":
				m.extra += "ip hotspot host " + phone + " schedule School\n"
			case "unconfirmed":
				q.Confirm = false
			case "system":
				row["system"] = true
			case "changed lease":
				row["ip"] = "192.168.10.42"
			case "no hub":
				m.links["Wireguard0"].(object)["connected"] = false
			case "own interface":
				m.links["ISP"] = object{"address": q.ExpectedIP}
			case "gateway":
				row["gateway"] = true
			case "bad OS":
				m.version = "4.3"
			case "local":
				q.Management = ""
			case "other router":
				q.Router = "10.91.1.2"
			case "no pin":
				q.Pin = ""
			case "repeater":
				row["repeater"] = true
			}
			if _, e := operate(m, q); e == nil || len(m.commands) != 0 {
				t.Fatal(test, e, m.commands)
			}
		})
	}
}
func TestInternetConflict(t *testing.T) {
	for _, test := range []string{"new client", "removed exit", "changed endpoint", "changed assignment", "foreign block", "removed policy", "changed default", "manual permit"} {
		m, q := newAccessLab("permit", "Policy1")
		if test == "changed default" {
			m, q = newAccessLab("", "")
		}
		q = accessRequest(t, m, q, "blockInternet")
		if _, e := operate(m, q); e != nil {
			t.Fatal(e)
		}
		q = accessRequest(t, m, q, "restoreInternet")
		n := len(m.commands)
		switch test {
		case "new client":
			m.extra = strings.Replace(m.extra, "Phone", "Other", 1)
		case "removed exit":
			m.extra = strings.Replace(m.extra, "permit global Wireguard1", "no permit", 1)
		case "changed endpoint":
			m.blocks["Wireguard1"] = strings.Replace(m.blocks["Wireguard1"], "51999", "52000", 1)
		case "changed assignment":
			m.policy = "Policy2"
			m.rows[0].(object)["policy"] = m.policy
		case "foreign block":
			q.AccessRecords = nil
		case "removed policy":
			m.extra = strings.Replace(m.extra, "Policy1", "Policy3", 1)
		case "changed default":
			m.extra += "ip hotspot default-policy deny\n"
		case "manual permit":
			m.mode = "permit"
		}
		if _, e := operate(m, q); e == nil || len(m.commands) != n {
			t.Fatal(test, e, m.commands)
		}
	}
}
func TestInternetUncertain(t *testing.T) {
	for _, test := range []string{"lost", "no change", "save"} {
		m, q := newAccessLab("permit", "Policy1")
		q = accessRequest(t, m, q, "blockInternet")
		m.failReadback = test == "lost"
		m.noEffect = test == "no change"
		m.saveFails = test == "save"
		_, e := operate(m, q)
		if e == nil || (test != "save" && (!errors.Is(e, accessUnknown) || len(m.commands) != 1)) || m.saves > 1 {
			t.Fatal(test, e, m.commands)
		}
	}
}

func TestInternetOfflineRestoreAndRetirement(t *testing.T) {
	m, q := newAccessLab("permit", "Policy1")
	q = accessRequest(t, m, q, "blockInternet")
	if _, e := operate(m, q); e != nil {
		t.Fatal(e)
	}
	m.rows[0].(object)["active"] = false
	m.rows[0].(object)["ip"] = "0.0.0.0"
	q.Op = "control"
	state, e := readState(m, q)
	if e != nil {
		t.Fatal(e)
	}
	if _, reason := state.planRemoval(*state.lookup("Wireguard1")); !strings.Contains(reason, "восстановите доступ") {
		t.Fatal("removed VPN while a blocked client needs it")
	}
	q = accessRequest(t, m, q, "restoreInternet")
	if _, e := operate(m, q); e != nil || m.policy != "Policy1" || m.mode != "permit" {
		t.Fatal(e, m.commands)
	}
}

func TestInternetContradictoryStatus(t *testing.T) {
	m, q := newAccessLab("permit", "")
	m.rows[0].(object)["access"] = "permit"
	q = accessRequest(t, m, q, "blockInternet")
	if _, e := operate(m, q); e != accessUnknown || m.saves != 0 {
		t.Fatal("conflicting status", e, m.commands)
	}
}
func TestInternetHotspotSyntax(t *testing.T) {
	rules := parseHostRules("known host \"One phone\" " + phone + "\nip hotspot host " + phone + " permit\nip hotspot host " + phone + " policy Policy1\nip hotspot\n host " + mesh + " deny\n!\n")
	rule := rules.rule(phone)
	if rule.invalid || rule.identity == "" || rule.mode != "permit" || rule.policy != "Policy1" || rules.rule(mesh).mode != "deny" {
		t.Fatal("host parse", rule)
	}
	for _, suffix := range []string{"deny\n host " + phone + " permit", "schedule evening", "policy Policy1;reboot", "bogus", "policy"} {
		if !parseHostRules("ip hotspot\n  host " + phone + " " + suffix + "\n!\n").rule(phone).invalid {
			t.Fatal(suffix)
		}
	}
}
