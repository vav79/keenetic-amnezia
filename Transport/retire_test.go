package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const sleeping = "02:03:04:05:06:09"
const unaffected = "02:03:04:05:06:10"

type retirementLab struct {
	*lab
	mode     string
	failRead bool
	stage    int
}

func removalLab() *retirementLab {
	m := &retirementLab{lab: mock()}
	m.links["ISP"] = object{"description": "Provider", "state": "up"}
	m.links["Wireguard0"].(object)["connected"] = true
	m.rows[0].(object)["policy"] = "Policy1"
	m.rows = append(m.rows, object{"mac": sleeping, "registered": true, "ip": "0.0.0.0", "active": false, "policy": "Policy1"},
		object{"mac": unaffected, "registered": true, "policy": "Policy2", "ip": "192.168.10.8", "active": true})
	m.extra = "ip policy Policy1\n description Family\n permit global Wireguard1\n!\nip policy Policy2\n no permit global Wireguard1\n permit global ISP\n!\nip hotspot\n host " + sleeping + " policy Policy1\n host " + phone + " policy Policy1\n host " + unaffected + " policy Policy2\n!\nip name-server 192.0.2.1 \"\" on Wireguard1\nip name-server 192.0.2.2 on ISP\n"
	return m
}
func (m *retirementLab) get(name string) (object, error) {
	if m.failRead {
		return nil, transient
	}
	return m.lab.get(name)
}
func (m *retirementLab) apply(lines []string) error {
	m.stage++
	for _, l := range lines {
		m.commands = append(m.commands, l)
		switch l {
		case bind(sleeping, "default"), bind(phone, "default"):
			mac := strings.Fields(l)[4]
			for _, v := range m.rows {
				c := v.(object)
				if c["mac"] == mac {
					c["policy"] = ""
				}
			}
			m.extra = strings.ReplaceAll(m.extra, " host "+mac+" policy Policy1\n", "")
		case "ip policy Policy1 no permit global Wireguard1":
			m.extra = strings.Replace(m.extra, " permit global Wireguard1\n", " no permit global Wireguard1\n", 1)
		case "no ip name-server 192.0.2.1 \"\" on Wireguard1":
			m.extra = strings.ReplaceAll(m.extra, strings.TrimPrefix(l, "no ")+"\n", "")
		case "no ip policy Policy1":
			if m.mode == "keepPolicy" {
				return transient
			}
			_, tail, ok := strings.Cut(m.extra, "ip policy Policy1\n")
			if !ok {
				panic("repeat policy deletion")
			}
			_, m.extra, _ = strings.Cut(tail, "!\n")
		case "no interface Wireguard1":
			m.extra = strings.ReplaceAll(m.extra, " no permit global Wireguard1\n", "")
			delete(m.blocks, "Wireguard1")
			delete(m.links, "Wireguard1")
		case "system configuration save":
			m.saves++
		default:
			panic("unexpected command")
		}
		if m.mode == "partial" {
			return transient
		}
	}
	if m.stage == 1 {
		switch m.mode {
		case "disconnect":
			m.failRead = true
		case "drift":
			m.rows[3].(object)["policy"] = "Policy1"
		case "gateway":
			m.links["Wireguard2"].(object)["defaultgw"] = false
		case "replaced":
			m.blocks["Wireguard1"] += "description New\n"
		case "management":
			m.links["Wireguard0"].(object)["connected"] = false
		}
	}
	if m.stage == 2 {
		switch m.mode {
		case "newExit":
			m.extra = strings.Replace(m.extra, " description Family\n", " description Family\n permit global ISP\n", 1)
		case "newClient":
			m.extra += "ip hotspot host " + sleeping + " policy Policy1\n"
		case "newRef":
			m.extra += "ip hotspot policy Policy1\n"
		case "linkDown":
			m.failRead = true
		case "clientOnly":
			m.rows[2].(object)["policy"] = "Policy1"
		}
	}
	if m.mode == "lost"+fmt.Sprint(m.stage) {
		return transient
	}
	return nil
}
func TestRetire(t *testing.T) {
	for _, mode := range []string{"normal", "lost1", "lost2", "lost3", "lost4", "lost5", "partial", "disconnect", "drift", "gateway", "replaced", "management"} {
		t.Run(mode, func(t *testing.T) {
			m := removalLab()
			m.mode = mode
			q := requestFor(t, m.lab, "retire")
			r, err := operate(m, q)
			checkClean(t, r)
			if mode == "lost5" {
				if err == nil || m.saves != 1 || !strings.Contains(err.Error(), "сохранение") {
					t.Fatal("unconfirmed save")
				}
				return
			}
			if mode == "normal" || strings.HasPrefix(mode, "lost") {
				want := []string{bind(phone, "default"), bind(sleeping, "default"), "ip policy Policy1 no permit global Wireguard1", "no ip name-server 192.0.2.1 \"\" on Wireguard1", "no ip policy Policy1", "no interface Wireguard1", "system configuration save"}
				if err != nil || !slices.Equal(m.commands, want) || m.saves != 1 || !strings.Contains(m.extra, "192.0.2.2 on ISP") || !strings.Contains(m.extra, "permit global ISP") || !strings.Contains(m.extra, "host "+unaffected+" policy Policy2") {
					t.Fatal("order/scope", m.commands, err)
				}
				if mode != "normal" && !strings.Contains(r.Message, "двумя") {
					t.Fatal("lost response not reconciled")
				}
				if _, err = operate(m, q); err == nil || m.saves != 1 || !slices.Equal(m.commands, want) {
					t.Fatal("old preview replayed")
				}
			} else if err == nil || m.saves != 0 || m.stage != 1 || m.links[q.ID] == nil {
				t.Fatal("unsafe continuation", m.commands, err)
			}
		})
	}
}
func TestRetireConcurrentDependency(t *testing.T) {
	for _, mode := range []string{"newExit", "newClient", "newRef", "clientOnly", "linkDown", "keepPolicy"} {
		t.Run(mode, func(t *testing.T) {
			m := removalLab()
			m.mode = mode
			_, err := operate(m, requestFor(t, m.lab, "retire"))
			if err == nil || m.saves != 0 || m.links["Wireguard1"] == nil || !strings.Contains(m.extra, "ip policy Policy1\n") || (mode != "keepPolicy" && slices.Contains(m.commands, "no ip policy Policy1")) {
				t.Fatal(mode, m.commands, err)
			}
		})
	}
}
func TestRetireKeepsOtherPolicies(t *testing.T) {
	for _, directive := range []string{"permit global ISP", "permit auto", "custom setting", "permit global ISP order 2"} {
		m := removalLab()
		m.extra = strings.Replace(m.extra, " description Family\n", " description Family\n "+directive+"\n", 1)
		m.extra += "ip policy Policy5\n description Unrelated\n no permit global Wireguard1\n!\n"
		r, err := operate(m, requestFor(t, m.lab, "retire"))
		if err != nil || m.saves != 1 || strings.Contains(strings.Join(m.commands, "\n"), "no ip policy") || !strings.Contains(m.extra, directive) || r.PolicyLabels["Policy5"] == "" || slices.Contains(r.Policies, "Policy5") {
			t.Fatal(directive, err, m.commands)
		}
	}
}
func TestRetireGuard(t *testing.T) {
	for _, mode := range []string{"hidden", "unregistered", "otherref", "system", "gateway", "unknown", "service", "enabled", "conflict", "stale", "equivocal", "missing", "extraDNS"} {
		t.Run(mode, func(t *testing.T) {
			m := removalLab()
			q := requestFor(t, m.lab, "retire")
			switch mode {
			case "hidden":
				m.rows = slices.Delete(m.rows, 2, 3)
			case "unregistered":
				m.rows[2].(object)["registered"] = false
			case "otherref":
				m.extra += "ip route 192.0.2.0 255.255.255.0 Wireguard1\n"
			case "system":
				m.rows[2].(object)["system"] = true
			case "gateway":
				m.links["Wireguard1"].(object)["defaultgw"] = true
			case "unknown":
				m.extra += "ip hotspot policy Policy1\n"
			case "service":
				q.ID = "Wireguard0"
			case "enabled":
				m.links[q.ID].(object)["state"] = "up"
			case "conflict":
				m.rows[2].(object)["policy"] = "default"
			case "stale":
				m.extra = strings.Replace(m.extra, "192.0.2.1", "192.0.2.5", 1)
			case "equivocal":
				m.rows = append(m.rows, m.rows[2])
			case "missing":
				m.extra = strings.ReplaceAll(m.extra, " host "+sleeping+" policy Policy1\n", "")
			case "extraDNS":
				m.extra += "ip name-server invalid on Wireguard1\n"
			}
			if mode != "stale" {
				q.Revision = requestFor(t, m.lab, "retire").Revision
			}
			if _, err := operate(m, q); err == nil || len(m.commands) > 0 {
				t.Fatal("unsafe write", m.commands)
			}
		})
	}
}
func TestStartAddressConflict(t *testing.T) {
	m := mock()
	m.blocks["Wireguard2"] += "ip address 10.60.1.2 255.255.255.255\n"
	q := requestFor(t, m, "start")
	if _, err := operate(m, q); err == nil || !strings.Contains(err.Error(), "Wireguard2") || len(m.commands) != 0 {
		t.Fatal("duplicate enabled WG address")
	}
}
func TestRetireMultiplePoliciesAndSleepingClients(t *testing.T) {
	m := removalLab()
	m.extra = strings.Replace(m.extra, " no permit global Wireguard1\n", " permit global Wireguard1 order 0\n", 1)
	for i := 0; i < 7; i++ {
		mac := fmt.Sprintf("02:11:33:44:55:%02d", i)
		m.extra += "ip hotspot host " + mac + " policy Policy1\n"
		m.rows = append(m.rows, object{"mac": mac, "registered": true, "policy": "Policy1", "active": false})
	}
	s, err := readState(m, command{Op: "control", Management: "test", Router: "10.90.1.2"})
	if err != nil {
		t.Fatal(err)
	}
	p, reason := s.planRemoval(*s.lookup("Wireguard1"))
	if reason != "" || len(p.reset) != 10 || p.offline != 8 || len(p.policies) != 2 || len(p.detach) != 3 || slices.Contains(p.reset, mesh) {
		t.Fatal(reason, p)
	}
}
func TestRetireWithoutPolicy(t *testing.T) {
	m := removalLab()
	m.extra = strings.Replace(m.extra, "\n permit global Wireguard1\n", "\n", 1)
	q := requestFor(t, m.lab, "retire")
	_, err := operate(m, q)
	if err != nil || m.saves != 1 || len(m.commands) != 3 || m.rows[2].(object)["policy"] != "Policy1" {
		t.Fatal(err, m.commands)
	}
}
func TestLostStartAcknowledgement(t *testing.T) {
	m := removalLab()
	q := requestFor(t, m.lab, "start")
	api := &lostStart{lab: m.lab}
	if _, err := operate(api, q); err != nil || !slices.Equal(m.commands, []string{"interface Wireguard1 up", "system configuration save"}) || m.reads != 4 {
		t.Fatal(err, m.commands, m.reads)
	}
}

type lostStart struct{ *lab }

func (a *lostStart) apply(lines []string) error {
	if err := a.lab.apply(lines); err != nil {
		return err
	}
	if strings.HasSuffix(lines[0], " up") {
		return transient
	}
	return nil
}

type scriptedHTTP func(*http.Request) (*http.Response, error)

func (fn scriptedHTTP) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }
func TestReopenAfterLostWrite(t *testing.T) {
	writes, reads, closed := 0, 0, false
	old := scriptedHTTP(func(req *http.Request) (*http.Response, error) {
		if req.Method != "POST" {
			t.Fatal("old connection reused")
		}
		writes++
		return nil, io.ErrUnexpectedEOF
	})
	fresh := scriptedHTTP(func(req *http.Request) (*http.Response, error) {
		if req.Method != "GET" || req.URL.Host != "lab.example.org" || req.URL.Path != "/rci/show/interface" {
			t.Fatal("mutation replayed or new target")
		}
		reads++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	a := routerAPI{hc: &http.Client{Transport: old}, host: "lab.example.org", pin: "known", close: func() { closed = true }}
	a.reopen = func(pin string) (*routerAPI, error) {
		if !closed || pin != "known" {
			t.Fatal("parallel VPN or lost trust binding")
		}
		return &routerAPI{hc: &http.Client{Transport: fresh}, close: func() {}}, nil
	}
	if !errors.Is(a.apply([]string{"no interface Wireguard1"}), transient) {
		t.Fatal("lost response misclassified")
	}
	if _, err := a.get("interface"); err != nil || writes != 1 || reads != 1 || a.retries != 1 {
		t.Fatal(err, writes, reads)
	}
}

type changedDuringRecovery struct {
	*retirementLab
	checks int
}

func (a *changedDuringRecovery) get(name string) (object, error) {
	if a.stage == 1 && name == "ip/hotspot" {
		a.checks++
		if a.checks == 2 {
			a.rows[0].(object)["policy"] = "Policy2"
		}
	}
	return a.retirementLab.get(name)
}
func TestStopIfSecondReadDisagrees(t *testing.T) {
	m := removalLab()
	m.mode = "lost1"
	a := &changedDuringRecovery{retirementLab: m}
	q := requestFor(t, m.lab, "retire")
	if _, err := operate(a, q); err == nil || a.checks != 2 || m.stage != 1 || m.saves != 0 || m.links[q.ID] == nil {
		t.Fatal(err, m.commands)
	}
}

func TestReadRecovery(t *testing.T) {
	for _, mode := range []string{"get", "config", "write", "authentication", "pin", "refused", "unavailable", "unconfirmed"} {
		t.Run(mode, func(t *testing.T) {
			calls, reconnects := 0, 0
			transport := scriptedHTTP(func(req *http.Request) (*http.Response, error) {
				calls++
				status := 200
				if calls == 1 {
					switch mode {
					case "pin":
						return nil, pinError
					case "refused":
						status = 403
					case "unavailable":
						status = 503
					default:
						return nil, io.ErrUnexpectedEOF
					}
				}
				if mode == "unconfirmed" {
					return nil, io.ErrUnexpectedEOF
				}
				body := "{}"
				if mode == "config" {
					body = "[\"interface lab\"]"
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			hc := &http.Client{Transport: transport}
			a := &routerAPI{hc: hc, host: "lab.example.org", pin: "known", close: func() {}}
			a.reopen = func(pin string) (*routerAPI, error) {
				if pin != "known" {
					t.Fatal("missing pin")
				}
				reconnects++
				return &routerAPI{hc: hc, close: func() {}}, nil
			}
			var err error
			switch mode {
			case "config":
				_, err = a.config()
			case "write":
				err = a.apply([]string{"no interface Wireguard1"})
			case "authentication":
				_, _, err = a.send("/auth", object{"login": "test"})
			default:
				_, err = a.get("version")
			}
			switch mode {
			case "get", "config", "unavailable":
				if err != nil || calls != 2 || reconnects != 1 {
					t.Fatal(err, calls)
				}
			case "unconfirmed":
				if !errors.Is(err, transient) || calls != 2 || reconnects != 1 {
					t.Fatal(err, calls)
				}
			default:
				if err == nil || calls != 1 || reconnects != 0 {
					t.Fatal("unsafe retry", err, calls)
				}
			}
		})
	}
}
