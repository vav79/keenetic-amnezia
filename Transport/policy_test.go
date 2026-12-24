package main

import (
	"errors"
	"strings"
	"testing"
)

type policyLab struct {
	*lab
	mode string
}

func TestDeleteDependencies(t *testing.T) {
	m := mock()
	m.links["Wireguard0"].(object)["connected"] = true
	m.rows[0].(object)["policy"] = "Policy1"
	m.rows[0].(object)["active"] = false
	m.extra += "ip hotspot\nhost " + phone + " policy Policy1\n!\n"
	q := command{Op: "control", Host: "lab.example.org", Router: "10.90.1.2", Management: "test"}
	s, err := readState(m, q)
	if err != nil {
		t.Fatal(err)
	}
	reason := s.lookup("Wireguard1").DeleteNotice
	if !strings.Contains(reason, "Family · World") || !strings.Contains(reason, "удалены пустые политики") || !strings.Contains(reason, "вне сети — 1") || s.lookup("Wireguard1").DeleteBlock != "" {
		t.Fatal(reason)
	}
	del := requestFor(t, m, "delete")
	if _, err = operate(m, del); err == nil || len(m.commands) != 0 {
		t.Fatal("legacy operation cannot authorize a transfer")
	}
	m.extra = "ip name-server 192.168.10.1 on Wireguard1\n"
	s, err = readState(m, q)
	if err != nil || !strings.Contains(s.lookup("Wireguard1").DeleteNotice, "DNS") {
		t.Fatal("DNS link lost")
	}
	m.extra = ""
	s, err = readState(m, q)
	if err != nil || s.lookup("Wireguard1").DeleteBlock != "" {
		t.Fatal("unused disabled interface blocked")
	}
}

func policyRouter() *policyLab {
	m := mock()
	m.links["Wireguard0"].(object)["connected"] = true
	m.links["Wireguard3"] = object{"state": "up", "connected": true, "description": "healthy", "address": "10.90.10.2"}
	m.blocks["Wireguard3"] = "wireguard peer " + testKey(99) + "\nendpoint test.example.org:51234\nallow-ips 0.0.0.0 0.0.0.0\nup\n"
	return &policyLab{lab: m}
}
func (m *policyLab) config() (string, error) {
	if m.mode == "driftAfterCreate" && m.reads == 3 {
		m.extra = strings.Replace(m.extra, "permit global Wireguard3", "permit global Wireguard1\npermit global Wireguard3", 1)
	}
	return m.lab.config()
}
func (m *policyLab) apply(lines []string) error {
	for _, l := range lines {
		switch l {
		case "interface Wireguard3 ip global 1":
			m.blocks["Wireguard3"] += "ip global 1\n"
			if m.mode == "changedGateway" {
				m.links["Wireguard2"].(object)["defaultgw"] = false
			}
		case "interface Wireguard3 no ip global":
			m.blocks["Wireguard3"] = strings.ReplaceAll(m.blocks["Wireguard3"], "ip global 1\n", "")
			m.links["Wireguard2"].(object)["defaultgw"] = true
		case "ip policy Policy0":
			m.extra += l + "\n"
		case "ip policy Policy0 description VPN-Wireguard3":
			m.extra += "description VPN-Wireguard3\n"
		case "ip policy Policy0 no permit":
			return errors.New("unexpected clearing of exits")
		case "ip policy Policy0 permit global Wireguard3":
			if m.mode == "otherExit" {
				m.extra += "permit global Wireguard1\n"
			}
			m.extra += "permit global Wireguard3\n!\n"
			switch m.mode {
			case "createUnconfirmed", "driftAfterCreate":
				return errors.New("lost acknowledgement")
			case "missingExit":
				m.extra = strings.Replace(m.extra, "permit global Wireguard3\n", "", 1)
				return errors.New("partial write")
			}
		case "no ip policy Policy0":
			m.extra = strings.Split(m.extra, "ip policy Policy0")[0]
		default:
			if e := m.lab.apply([]string{l}); e != nil {
				return e
			}
			if strings.HasPrefix(l, "ip hotspot host ") && m.mode == "bindingUnconfirmed" {
				return errors.New("lost acknowledgement")
			}
			continue
		}
		m.commands = append(m.commands, l)
	}
	return nil
}
func TestDedicatedPolicy(t *testing.T) {
	for _, mode := range []string{"success", "createUnconfirmed", "missingExit", "driftAfterCreate", "changedGateway", "otherExit", "bindingUnconfirmed", "offline", "management", "existing", "offlineHost", "stale", "reserved"} {
		t.Run(mode, func(t *testing.T) {
			m := policyRouter()
			m.mode = mode
			switch mode {
			case "offline":
				m.links["Wireguard3"].(object)["connected"] = false
			case "offlineHost":
				m.rows[0].(object)["active"] = false
			case "reserved":
				m.extra += "interface ISP\nip global 1\n!\n"
			}
			q := requestFor(t, m.lab, "assignVPN")
			q.Policy = "default"
			q.Mac = phone
			q.ID = "Wireguard3"
			if mode == "stale" {
				q.Revision = "not-current"
			}
			if mode == "management" {
				q.ID = "Wireguard0"
			}
			if mode == "existing" {
				q.ID = "Wireguard1"
			}
			r, e := operate(m, q)
			if mode == "success" || mode == "createUnconfirmed" {
				if e != nil || m.saves != 1 || m.rows[0].(object)["policy"] != "Policy0" || r.PolicyLabels["Policy0"] != "healthy" {
					t.Fatal("failed", e)
				}
				if mode == "createUnconfirmed" && (m.reads != 5 || !strings.Contains(r.Message, "двумя")) {
					t.Fatal("missing second read")
				}
			} else {
				if e == nil || m.saves > 0 || m.rows[0].(object)["policy"] != "" || strings.Contains(m.extra, "ip policy Policy0") || strings.Contains(m.blocks["Wireguard3"], "ip global") {
					t.Fatal("rollback", e)
				}
				if mode != "changedGateway" && mode != "otherExit" && mode != "bindingUnconfirmed" && mode != "driftAfterCreate" && mode != "missingExit" && len(m.commands) > 0 {
					t.Fatal("unexpected write")
				}
				if mode != "bindingUnconfirmed" && strings.Contains(strings.Join(m.commands, "\n"), "ip hotspot host ") {
					t.Fatal("unexpected binding")
				}
			}
			for _, line := range m.commands {
				if strings.Contains(line, "Wireguard0") || strings.Contains(line, "Wireguard1") || strings.Contains(line, "Wireguard2") || strings.Contains(line, mesh) {
					t.Fatal("wrong target")
				}
			}
		})
	}
}
