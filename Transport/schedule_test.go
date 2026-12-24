package main

import (
	"strings"
	"testing"
)

type scheduleLab struct {
	*accessLab
	definition, binding string
	lost, partial       bool
}

func (m *scheduleLab) config() (string, error) {
	cfg, e := m.accessLab.config()
	return cfg + m.definition + m.binding, e
}
func (m *scheduleLab) apply(lines []string) error {
	m.commands = append(m.commands, lines...)
	cmd := lines[0]
	if len(lines) == 2 {
		p := strings.Fields(cmd)
		m.definition = "schedule " + p[1] + "\n " + strings.Join(p[2:], " ") + "\n"
		if !m.partial {
			m.definition += " " + strings.Join(strings.Fields(lines[1])[2:], " ") + "\n"
		}
		m.definition += "!\n"
	} else if strings.HasPrefix(cmd, "ip hotspot host ") {
		m.binding = cmd + "\n"
	} else if strings.HasPrefix(cmd, "no ip hotspot host ") {
		m.binding = ""
	} else if strings.HasPrefix(cmd, "no schedule ") {
		m.definition = ""
	} else if cmd == "system configuration save" {
		m.saves++
		return nil
	} else {
		panic("unexpected command")
	}
	if m.lost {
		return transient
	}
	return nil
}
func TestDailyWindow(t *testing.T) {
	for _, test := range []string{"normal", "lost", "partial", "protected", "stale", "wrong time", "external", "no confirm"} {
		t.Run(test, func(t *testing.T) {
			a, q := newAccessLab("permit", "Policy1")
			m := &scheduleLab{accessLab: a, lost: test == "lost", partial: test == "partial"}
			v, e := readState(m, q)
			if e != nil || !v.client(phone).CanSchedule || v.client(mesh).CanSchedule {
				t.Fatal("ineligible", e)
			}
			q.Name = "08:05-21:30"
			q.Mac = phone
			q.ExpectedIP = v.client(phone).IP
			q.Model = v.Model
			q.Op = "schedule"
			q.Revision = v.Revision
			q.Confirm = true
			switch test {
			case "protected":
				q.DeviceIPs = []string{q.ExpectedIP}
			case "stale":
				m.mode = "deny"
			case "wrong time":
				q.Name = "08:05-21:30\nreboot"
			case "external":
				m.extra += "ip hotspot host " + phone + " schedule School\n"
			case "no confirm":
				q.Confirm = false
			}
			r, e := operate(m, q)
			if test != "normal" && test != "lost" {
				if e == nil || m.saves != 0 || m.binding != "" || test != "partial" && len(m.commands) != 0 {
					t.Fatal("must decline", e)
				}
				return
			}
			if e != nil || m.saves != 1 || m.policy != "Policy1" || len(m.commands) != 4 {
				t.Fatal("apply", e, m.commands)
			}
			q.Op = "clearSchedule"
			q.Revision = r.Revision
			_, e = operate(m, q)
			if e != nil || m.saves != 2 || m.policy != "Policy1" || m.definition+m.binding != "" {
				t.Fatal("remove", e)
			}
		})
	}
}
