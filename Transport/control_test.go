package main

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func testKey(n byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)) }
func testConf() string {
	return fmt.Sprintf("[Interface]\nAddress = 10.77.1.30/32\nPrivateKey = %s\nDNS = 10.77.1.1\nJc=3\nJmin=12\nJmax=89\nS1=24\nS2=64\nH1=92\nH2=105\nH3=185\nH4=288\n[Peer]\nPublicKey=%s\nPresharedKey=%s\nEndpoint=vpn.example.org:51234\nAllowedIPs=0.0.0.0/0\nPersistentKeepalive=25\n", testKey(21), testKey(22), testKey(23))
}
func TestAmneziaImport(t *testing.T) {
	raw := testConf()
	inner, _ := json.Marshal(object{"config": raw})
	export, _ := json.Marshal(object{"containers": []any{object{"awg": object{"last_config": string(inner)}}}})
	var buffer bytes.Buffer
	_ = binary.Write(&buffer, binary.BigEndian, uint32(len(export)))
	z := zlib.NewWriter(&buffer)
	z.Write(export)
	z.Close()
	for _, file := range []string{raw, "\ufeff" + strings.ReplaceAll(raw, "\n", "\r\n"), string(export), "vpn://" + base64.RawURLEncoding.EncodeToString(buffer.Bytes()), string(buffer.Bytes())} {
		c, e := parseConfig(file)
		if e != nil || len(c.ASC) != 9 || c.Keep != 25 || c.MTU != 1280 || len(c.Routes) != 1 {
			t.Fatal("valid format", e)
		}
		r, e := execute(command{Op: "preview", File: file})
		if e != nil || !strings.Contains(r.Message, "AmneziaWG") {
			t.Fatal("preview", e)
		}
		checkClean(t, r)
	}
	extended := strings.Replace(raw, "H1=92", "H1=92-99\nS3=1\nS4=2\nI1=<0x4abc>", 1)
	if c, e := parseConfig(extended); e != nil || len(c.ASC) != 12 {
		t.Fatal("ASC+")
	}
	wg := strings.Split(raw, "Jc=")[0] + "[Peer]" + strings.Split(raw, "[Peer]")[1]
	if c, e := parseConfig(wg); e != nil || len(c.ASC) != 0 {
		t.Fatal("WireGuard")
	}
	multi, _ := json.Marshal(object{"configs": []string{raw, raw}})
	admin, _ := json.Marshal(object{"credentials": object{"password": "secret"}, "config": raw})
	for i, file := range []string{raw + "PostUp = x", raw + "[Peer]\n", strings.Replace(raw, "H2=105", "H2=105;system reboot", 1), strings.Replace(raw, "51234", "0", 1), strings.Replace(raw, "51234", "51234\rup", 1), strings.Replace(raw, testKey(21), testKey(22), 1), strings.Replace(raw, "0.0.0.0/0", "::/0", 1), strings.Repeat("x", maxFile+1), string(multi), string(admin), "vpn://#bad", raw + "AllowedIPs=10.1.1.1/32\n", strings.Replace(raw, "/32", "/0", 1), strings.Replace(raw, "H2=105", "Jc=50", 1), strings.Replace(raw, "[Interface]", "[Interface]\nListenPort=1000", 1)} {
		if _, e := execute(command{Op: "preview", File: file}); e == nil {
			t.Fatalf("invalid input %d accepted", i)
		} else {
			checkClean(t, e.Error())
		}
	}
}
func checkClean(t *testing.T, x any) {
	t.Helper()
	b, _ := json.Marshal(x)
	for _, key := range []string{testKey(21), testKey(22), testKey(23), testKey(33), "confidential-sentinel", "private-key", "preshared-key"} {
		if bytes.Contains(b, []byte(key)) {
			t.Fatal("unfiltered private configuration")
		}
	}
}
func TestManagementProfile(t *testing.T) {
	q := command{Router: "10.77.1.2", Host: "test.example.org", Management: strings.Replace(testConf(), "vpn.example.org", "203.0.113.1", 1)}
	if _, e := profileOf(q); e == nil {
		t.Fatal("default route accepted")
	}
	q.Management = strings.Replace(q.Management, "0.0.0.0/0", "10.77.1.2/32", 1)
	p, e := profileOf(q)
	if e != nil || p.Client != "10.77.1.30" || p.Host != q.Host {
		t.Fatal("profile")
	}
	if _, e = p.setup(); e == nil {
		t.Fatal("legacy transport allowed without a key pin")
	}
	if _, e = execute(command{Op: "delete", ID: "Wireguard0"}); e == nil {
		t.Fatal("no confirmation")
	}
	if _, e = execute(command{Op: "parse", Confirm: true, Revision: "x", Model: "x", Pin: "x"}); e != blocked {
		t.Fatal("generic command allowed")
	}
	if okRCI([]any{object{"status": []any{object{"level": "error"}}}}) {
		t.Fatal("RCI rejected command")
	}
}

const phone = "02:03:04:05:06:07"
const mesh = "02:03:04:05:06:08"

type lab struct {
	version  string
	links    object
	rows     []any
	extra    string
	blocks   map[string]string
	commands []string
	fail     bool
	saves    int
	reads    int
}

func mock() *lab {
	return &lab{version: "5.2.2", links: object{
		"Wireguard0": object{"description": "Control", "address": "10.90.1.2", "state": "up", "mtu": 1280},
		"Wireguard1": object{"description": "World", "address": "10.60.1.2", "state": "down", "mtu": 1340},
		"Wireguard2": object{"description": "Uplink", "state": "up", "defaultgw": true},
	}, rows: []any{object{"mac": phone, "name": "Phone", "policy": "", "registered": true, "ip": "192.168.10.2", "active": true}, object{"mac": mesh, "name": "Node", "policy": "", "registered": true, "mesh": true}},
		extra: "ip policy Policy1\n description Family\n permit global Wireguard1\n!\nip policy Policy2\n permit global Wireguard0 order 1\n!\n",
		blocks: map[string]string{
			"Wireguard0": "ip address 10.90.1.2 255.255.255.255\nwireguard peer " + testKey(29) + "\nendpoint admin.example.org:51820\nup\n",
			"Wireguard1": "ip address 10.60.1.2 255.255.255.255\nwireguard peer " + testKey(33) + " !sample\nendpoint data.example.org:51999\ndown\n",
			"Wireguard2": "wireguard peer " + testKey(34) + "\nendpoint uplink.example.org:51999\nup\n",
		}}
}
func (m *lab) get(name string) (object, error) {
	switch name {
	case "version":
		return object{"title": m.version, "model": "Lab"}, nil
	case "ip/hotspot":
		return object{"host": m.rows}, nil
	case "system":
		return object{"uptime": 20}, nil
	case "interface":
		return m.links, nil
	}
	return nil, noAuth
}
func (m *lab) config() (string, error) {
	m.reads++
	s := "user x password confidential-sentinel\n"
	for id, b := range m.blocks {
		s += "interface " + id + "\n" + b + "!\n"
	}
	return s + m.extra, nil
}
func (m *lab) apply(lines []string) error {
	for _, line := range lines {
		m.commands = append(m.commands, line)
		f := strings.Fields(line)
		switch {
		case line == "system configuration save":
			m.saves++
		case strings.HasPrefix(line, "ip hotspot host "+phone+" policy "):
			m.rows[0].(object)["policy"] = f[5]
		case line == "no ip hotspot host "+phone+" policy":
			m.rows[0].(object)["policy"] = ""
		case strings.HasPrefix(line, "no interface "):
			delete(m.links, f[2])
			delete(m.blocks, f[2])
		case f[0] == "interface":
			id := f[1]
			if len(f) == 2 {
				m.links[id] = object{"mtu": 1280}
				m.blocks[id] = ""
				continue
			}
			v := m.links[id].(object)
			body := strings.TrimPrefix(line, "interface "+id+" ")
			switch f[2] {
			case "up", "down":
				v["state"] = f[2]
			case "description":
				v["description"] = f[3]
			case "ip":
				if f[3] == "mtu" {
					v["mtu"] = f[4]
				} else {
					v["address"] = f[4]
				}
			case "wireguard":
				if f[3] == "peer" && len(f) > 5 {
					body = strings.Join(f[5:], " ")
					if f[5] == "endpoint" {
						// A router replaces the configured socket in place.
						old := strings.Split(m.blocks[id], "\n")
						replaced := false
						for i, line := range old {
							if strings.HasPrefix(line, "endpoint ") {
								old[i] = body
								replaced = true
							}
						}
						if replaced {
							m.blocks[id] = strings.Join(old, "\n")
							continue
						}
					}
				}
			}
			m.blocks[id] += body + "\n"
		default:
			return errors.New("unexpected command")
		}
	}
	if m.fail {
		m.fail = false
		return errors.New("lost response")
	}
	return nil
}
func requestFor(t *testing.T, m *lab, op string) command {
	t.Helper()
	q := command{Op: "control", Host: "lab.example.org", Router: "10.90.1.2", Management: "test"}
	r, e := operate(m, q)
	if e != nil {
		t.Fatal(e)
	}
	checkClean(t, r)
	q.Model = r.Model
	q.Revision = r.Revision
	q.Confirm = true
	q.Op = op
	q.ID = "Wireguard1"
	return q
}
func TestManagementGuards(t *testing.T) {
	m := mock()
	if _, e := operate(m, command{Op: "read"}); e != nil || m.reads != 0 || len(m.commands) > 0 {
		t.Fatal("snapshot must not request full config")
	}
	for n, edit := range []func(*command, *lab){
		func(q *command, m *lab) { q.ID = "Wireguard0" },
		func(q *command, m *lab) { q.ID = "Wireguard2"; q.Op = "stop" },
		func(q *command, m *lab) { q.ID = "Wireguard1\nup" },
		func(q *command, m *lab) { q.Confirm = false },
		func(q *command, m *lab) { q.Management = "" },
		func(q *command, m *lab) { q.Model = "Other" },
		func(q *command, m *lab) { q.Router = "10.1.1.1" },
		func(q *command, m *lab) { q.Revision = "old" },
		func(q *command, m *lab) { m.links[q.ID].(object)["mtu"] = 1382 },
		func(q *command, m *lab) { m.blocks[q.ID] += "wireguard peer " + testKey(40) + "\n" },
		func(q *command, m *lab) { q.Op = "assign"; q.Mac = mesh; q.Policy = "Policy1" },
		func(q *command, m *lab) { q.Op = "assign"; q.Mac = phone; q.Policy = "Policy2" },
		func(q *command, m *lab) { q.Op = "delete" },
		func(q *command, m *lab) { q.Op = "edit"; q.MTU = 1400; q.Endpoint = "host.test:80\nsystem reboot" },
		func(q *command, m *lab) { q.Op = "create"; q.Name = "A A"; q.File = testConf() },
		func(q *command, m *lab) { q.Op = "create"; q.Name = "DomSetExtra"; q.File = testConf() },
	} {
		m = mock()
		q := requestFor(t, m, "start")
		edit(&q, m)
		if _, e := operate(m, q); e == nil || len(m.commands) > 0 {
			t.Fatalf("guard %d", n)
		}
	}
	m = mock()
	m.version = "4.3"
	q := requestFor(t, m, "start")
	if _, e := operate(m, q); e == nil {
		t.Fatal("unsupported firmware")
	}
}
func TestManagementChanges(t *testing.T) {
	m := mock()
	for _, op := range []string{"create", "start", "stop", "edit", "assign", "assign", "delete"} {
		q := requestFor(t, m, op)
		q.ID = "Wireguard3"
		switch op {
		case "create":
			q.Name = "Тест_1"
			q.File = testConf()
		case "edit":
			q.MTU = 1360
			q.Endpoint = "other.example.org:32123"
		case "assign":
			q.ID = ""
			q.Mac = phone
			q.Policy = "Policy1"
			if m.rows[0].(object)["policy"] != "" {
				q.Policy = "default"
			}
		}
		before := m.saves
		r, e := operate(m, q)
		if e != nil || m.saves != before+1 || r.Revision == q.Revision {
			t.Fatalf("action %s failed: %v", op, e)
		}
		checkClean(t, r)
	}
	if len(m.links) != 3 || m.rows[0].(object)["policy"] != "" || m.rows[1].(object)["policy"] != "" {
		t.Fatal("isolation")
	}
	for _, line := range m.commands {
		if strings.Contains(line, "Wireguard0") || strings.Contains(line, "ip global") || strings.Contains(line, "ip route") || strings.Contains(line, "ip name-server") {
			t.Fatal("affected unrelated configuration")
		}
	}
}
func TestUndo(t *testing.T) {
	m := mock()
	q := requestFor(t, m, "start")
	m.fail = true
	_, e := operate(m, q)
	if e == nil || m.saves != 0 || m.links[q.ID].(object)["state"] != "down" || !strings.Contains(e.Error(), "восстановлено") {
		t.Fatal("restore failed", e)
	}
}
