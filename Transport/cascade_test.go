package main

import (
	"strings"
	"testing"
)

const relay = "8.8.4.4:35495"
const original = "vpn.example.org:51234"

func TestCascadePreview(t *testing.T) {
	for _, raw := range []string{relay, "  " + relay + " ", relay + " → " + original, relay + " -> " + original, "UDP-порт (VPN): " + relay + " → " + original} {
		r, e := execute(command{Op: "previewCascade", Cascade: &raw, Endpoint: original})
		if e != nil || !strings.Contains(r.Message, relay+" (UDP) → "+original) || r.Writable || r.Revision != "" {
			t.Fatal("preview", e)
		}
		checkClean(t, r)
	}
	for _, raw := range []string{"", "1.1.1.1", "8.8.4.4:0", "9.9.9.9:65536", "1.1.1.1:+1", "vpn.example.org:443", "https://" + relay,
		"0.0.0.0:99", "127.0.0.1:7777", "10.9.1.2:35495", "192.168.10.1:80", "100.64.1.2:53", "169.254.1.2:23", "192.88.99.1:334", "198.51.100.24:35495", "224.2.3.4:7777", "[::1]:99",
		"TCP " + relay, "TCP-порт (SSH): " + relay + " → " + original, "SSH " + relay, relay + "\nup", relay + " → 1.1.1.1:51234", relay + " → vpn.example.org:22", relay + "→" + original + "→" + original} {
		if _, e := execute(command{Op: "previewCascade", Endpoint: original, Cascade: &raw}); e == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	x := relay
	for _, q := range []command{{Op: "previewCascade", Endpoint: relay, Cascade: &x}, {Op: "previewCascade", Endpoint: original, Confirm: true, Cascade: &x}, {Op: "previewCascade", Endpoint: original, Token: "confidential-sentinel", Cascade: &x}, {Op: "inspectManagement", Cascade: &x}, {Op: "start", Cascade: &x}} {
		if _, e := execute(q); e == nil {
			t.Fatal("unsafe operation")
		}
	}
}
func TestCascadeImport(t *testing.T) {
	for _, raw := range []string{testConf(), v31fixture()} {
		m := &v31lab{lab: mock()}
		p, e := execute(command{Op: "preview", File: raw})
		if e != nil || p.CascadeFrom != original {
			t.Fatal("file preview")
		}
		q := requestFor(t, m.lab, "create")
		route := relay + " → " + original
		q.Name = "A_Test"
		q.File = raw
		q.Endpoint = p.CascadeFrom
		q.Cascade = &route
		q.ID = ""
		c, e := clientConfig(q)
		if e != nil || c.Endpoint != relay {
			t.Fatal("parse", e)
		}
		before, _ := parseConfig(raw)
		if c.native != nil && strings.Replace(c.wireFile(), relay, original, 1) != before.wireFile() {
			t.Fatal("native import changed another field")
		}
		if strings.Replace(strings.Join(setup("Wireguard3", "A_Test", c), "\n"), relay, original, 1) != strings.Join(setup("Wireguard3", "A_Test", before), "\n") {
			t.Fatal("ASC setup changed another field")
		}
		r, e := operate(m, q)
		if e != nil || r.CascadeSavedKey == "" || m.saves != 1 || m.links["Wireguard3"].(object)["state"] != "down" || !strings.Contains(m.blocks["Wireguard3"], "endpoint "+relay+"\n") {
			t.Fatal("save", e)
		}
		checkClean(t, r)
	}
	plain := strings.Split(testConf(), "Jc=")[0] + "[Peer]" + strings.Split(testConf(), "[Peer]")[1]
	raw := relay
	if _, e := clientConfig(command{File: plain, Endpoint: original, Cascade: &raw}); e == nil {
		t.Fatal("WG is not AWG")
	}
	if _, e := clientConfig(command{File: testConf(), Endpoint: "other.example.org:51234", Cascade: &raw}); e == nil {
		t.Fatal("unbound source")
	}
}
func cascadeFixture(t *testing.T) (*lab, command) {
	m := mock()
	m.blocks["Wireguard1"] = "wireguard asc 3 12 89 24 64 92 105 185 288\n" + m.blocks["Wireguard1"]
	q := requestFor(t, m, "edit")
	raw := relay
	q.MTU = 1340
	q.Endpoint = "data.example.org:51999"
	q.Cascade = &raw
	return m, q
}
func TestCascadeEditAndRestore(t *testing.T) {
	m, q := cascadeFixture(t)
	old, admin, policies := m.blocks[q.ID], m.blocks["Wireguard0"], m.extra
	r, e := operate(m, q)
	if e != nil || r.CascadeSavedKey == "" || len(m.commands) != 2 || m.saves != 1 || m.blocks[q.ID] != strings.Replace(old, q.Endpoint, relay, 1) {
		t.Fatal("edit", e)
	}
	checkClean(t, r)
	seen, e := operate(m, command{Op: "control", Host: q.Host, Router: q.Router, Management: q.Management})
	if e != nil || seen.Links[1].CascadeKey != r.CascadeSavedKey {
		t.Fatal("return binding changed")
	}
	back := requestFor(t, m, "edit")
	back.Endpoint = q.Endpoint
	back.MTU = q.MTU
	again, e := operate(m, back)
	if e != nil || again.Links[1].CascadeKey == r.CascadeSavedKey || again.CascadeSavedKey != "" || m.blocks[q.ID] != old || m.saves != 2 || m.blocks["Wireguard0"] != admin || m.extra != policies {
		t.Fatal("restore", e)
	}
}
func TestCascadeGuards(t *testing.T) {
	for _, tc := range []string{"management", "protected", "up", "active", "mtu", "empty", "wrong", "stale", "missing", "ordinary"} {
		m, q := cascadeFixture(t)
		switch tc {
		case "management":
			q.ID = "Wireguard0"
			q.MTU = 1280
			q.Endpoint = "admin.example.org:51820"
		case "protected":
			q.ID = "Wireguard2"
		case "up":
			m.links[q.ID].(object)["state"] = "up"
			q.Revision = requestFor(t, m, "edit").Revision
		case "active":
			m.links[q.ID].(object)["connected"] = true
		case "mtu":
			q.MTU++
		case "empty":
			*q.Cascade = ""
		case "wrong":
			q.Endpoint = "wrong.example.org:22"
		case "stale":
			q.Revision = "old"
		case "missing":
			q.Confirm = false
		case "ordinary":
			m.blocks[q.ID] = mock().blocks[q.ID]
		}
		if _, e := operate(m, q); e == nil || len(m.commands) != 0 {
			t.Fatal(tc)
		}
	}
	m, q := cascadeFixture(t)
	before := m.blocks[q.ID]
	m.fail = true
	if _, e := operate(m, q); e == nil || m.saves != 0 || m.blocks[q.ID] != before {
		t.Fatal("rollback")
	}
}

// Simulate a reply lost after a write, a command that never arrived and
// an unrelated change during the verification reads. Never replay a write.
type cascadeLoss struct {
	*lab
	mode   string
	writes int
}

func (m *cascadeLoss) apply(lines []string) error {
	if len(lines) == 1 && strings.Contains(lines[0], " endpoint ") {
		m.writes++
		if m.mode != "notDelivered" {
			if err := m.lab.apply(lines); err != nil {
				return err
			}
		} else {
			m.commands = append(m.commands, lines...)
		}
		if m.mode == "changed" {
			m.blocks["Wireguard0"] += "description Parallel\n"
		}
		return transient
	}
	return m.lab.apply(lines)
}

func TestCascadeLoss(t *testing.T) {
	for _, mode := range []string{"after", "notDelivered", "changed"} {
		base, q := cascadeFixture(t)
		m := &cascadeLoss{lab: base, mode: mode}
		r, err := operate(m, q)
		if m.writes != 1 {
			t.Fatal("command replay", mode)
		}
		if mode == "after" {
			if err != nil || m.saves != 1 || r.CascadeSavedKey == "" {
				t.Fatal("confirmed", err)
			}
		} else if err == nil || m.saves != 0 || r.CascadeSavedKey != "" {
			t.Fatal("uncertain write saved", mode)
		}
	}
}
func TestCascadeKeyBinding(t *testing.T) {
	m, q := cascadeFixture(t)
	state, err := readState(m, q)
	if err != nil {
		t.Fatal(err)
	}
	l := *state.lookup(q.ID)
	key := l.CascadeKey
	block := m.blocks[q.ID]
	if key == "" || key == cascadeKey(l, block, "different.example.org", q.Router) ||
		key == cascadeKey(l, block, q.Host, "10.90.1.3") ||
		key == cascadeKey(l, strings.Replace(block, testKey(33), testKey(34), 1), q.Host, q.Router) {
		t.Fatal("return address escaped its original binding")
	}
	l.Protected = true
	if cascadeKey(l, block, q.Host, q.Router) != "" {
		t.Fatal("management editable")
	}
}
