package main

import (
	"slices"
	"strings"
	"testing"
)

// Exercise the original policy layout before and after stale definitions
// are removed, with positive exits, exclusions and a separate management VPN.
func choiceLab() *lab {
	m := mock()
	m.links["Wireguard1"].(object)["description"] = "Profile Alpha"
	m.links["Wireguard4"] = object{"description": "Profile Beta", "state": "up", "connected": true}
	m.blocks["Wireguard4"] = "wireguard peer " + testKey(55) + "\nendpoint beta.example.org:51234\nup\n"
	m.extra = "ip policy Policy0\n description vpn1\n permit global Wireguard1\n no permit global Wireguard4\n!\n" +
		"ip policy Policy1\n description vpn2\n no permit global Wireguard1\n no permit global Wireguard4\n!\n" +
		"ip policy Policy2\n description vpn3\n no permit auto\n!\n" +
		"ip policy Policy3\n description \"VPN-Wireguard4\"\n permit global Wireguard4 order 0\n!\n"
	return m
}
func TestPolicyPicker(t *testing.T) {
	m := choiceLab()
	q := command{Op: "control", Host: "lab.example.org", Router: "10.90.1.2", Management: "test"}
	for _, removed := range []bool{false, true} {
		if removed {
			m.extra = strings.Split(m.extra, "ip policy Policy1")[0] + "ip policy Policy3" + strings.Split(m.extra, "ip policy Policy3")[1]
		}
		s, err := readState(m, q)
		if err != nil {
			t.Fatal(err)
		}
		checkClean(t, s.report)
		if !slices.Equal(s.Policies, []string{"default", "Policy0", "Policy3"}) || s.PolicyLabels["Policy0"] != "vpn1 · Profile Alpha" || s.PolicyLabels["Policy3"] != "Profile Beta" {
			t.Fatal(s.Policies, s.PolicyLabels)
		}
		if !removed && (!s.unusedPolicy("Policy1") || !s.unusedPolicy("Policy2") || s.availablePolicy() != "Policy4") {
			t.Fatal("hidden policies still reserve IDs")
		}
		if removed && s.availablePolicy() != "Policy1" {
			t.Fatal("released policy id not available")
		}
	}
}
func TestAssignmentRejectedToUnavailablePolicy(t *testing.T) {
	for _, exit := range []string{"", "no permit global Wireguard1", "permit global Wireguard0", "permit global Wireguard82", "permit global Missing", "permit global Wireguard1 invalid"} {
		m := choiceLab()
		m.extra += "ip policy Policy8\n description Closed\n " + exit + "\n!\n"
		q := requestFor(t, m, "assign")
		q.Mac = phone
		q.Policy = "Policy8"
		if _, err := operate(m, q); err == nil || len(m.commands) > 0 {
			t.Fatal("unusable policy accepted", exit)
		}
	}
}
func TestMoveAwayFromEmptyPolicy(t *testing.T) {
	m := choiceLab()
	m.rows[0].(object)["policy"] = "Policy1"
	q := requestFor(t, m, "assign")
	q.Mac = phone
	q.Policy = "default"
	r, err := operate(m, q)
	if err != nil || m.saves != 1 || r.Clients[0].Policy != "default" || slices.Contains(r.Policies, "Policy1") || !strings.Contains(r.PolicyLabels["Policy1"], "без выхода") {
		t.Fatal(err, m.commands)
	}
}
func TestPolicyLabelsAndRoutes(t *testing.T) {
	m := choiceLab()
	m.links["ISP"] = object{"description": "Provider", "state": "up"}
	m.extra += "ip policy Policy5\n description Office\n permit global Wireguard4\n permit global ISP order 2\n!\nip policy Policy6\n permit auto\n!\n"
	m.links["Wireguard4"].(object)["description"] = "Profile Alpha"
	s, err := readState(m, command{Op: "control", Router: "10.90.1.2", Management: "test"})
	if err != nil || len(s.Policies) != 5 || s.PolicyLabels["Policy6"] != "Автовыбор" || !strings.Contains(s.PolicyLabels["Policy5"], "Provider") || s.lookup("Wireguard1").ChoiceName == s.lookup("Wireguard4").ChoiceName {
		t.Fatal(s.PolicyLabels, err)
	}
}
func TestOnlyRemoveDedicatedPolicy(t *testing.T) {
	for _, row := range []struct {
		extra      string
		disposable bool
	}{
		{"", true}, {"no permit global Wireguard5\nno permit global ISP\n", true},
		{"permit auto\n", false}, {"permit global ISP order 0\n", false}, {"unrecognized option\n", false}, {"description duplicate\n", false},
	} {
		b := "ip policy Policy1\ndescription Demo\npermit global Wireguard1\n" + row.extra
		if disposablePolicy(b, "Policy1", "Wireguard1") != row.disposable || disposablePolicy(b, "Policy1", "") || disposablePolicy(b, "default", "Wireguard1") {
			t.Fatal(row.extra)
		}
	}
}
func TestStalePolicyMapping(t *testing.T) {
	m := choiceLab()
	q := requestFor(t, m, "assign")
	q.Mac = phone
	q.Policy = "Policy3"
	m.extra = strings.Replace(m.extra, "permit global Wireguard4 order 0", "no permit global Wireguard4", 1)
	if _, err := operate(m, q); err != stale || len(m.commands) != 0 {
		t.Fatal(err, m.commands)
	}
}
