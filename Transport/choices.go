package main

import (
	"fmt"
	"slices"
	"strings"
)

// allPolicies is the inventory for reference checks. Only Policies goes into
// a device picker. A current assignment can still be described if no longer
// eligible, without making it an option for another device.
func (s *state) buildPolicyChoices(ifaces object) {
	s.Policies = []string{"default"}
	s.PolicyLabels = map[string]string{"default": "По умолчанию"}
	names := map[string]string{}
	duplicate := map[string]int{}
	for _, l := range s.Links {
		name := l.Name
		if wire.MatchString(l.ID) && (name == "" || name == l.ID) {
			name = "WireGuard №" + strings.TrimPrefix(l.ID, "Wireguard")
		}
		names[l.ID] = name
		duplicate[name]++
	}
	for i, l := range s.Links {
		name := names[l.ID]
		if duplicate[name] > 1 {
			name += " (" + l.ID + ")"
		}
		s.Links[i].ChoiceName = name
		names[l.ID] = name
	}
	labels := map[string]int{"По умолчанию": 1}
	for _, pid := range s.allPolicies {
		if !pol.MatchString(pid) {
			continue
		}
		var exits []string
		restricted := false
		for _, ln := range policyExits(s.blocks[pid]) {
			if ln == "permit auto" {
				exits = append(exits, "Автовыбор")
				continue
			}
			f := strings.Fields(ln)
			if len(f) < 3 || !interfaceID.MatchString(f[2]) || !targetExit(ln, f[2]) {
				continue
			}
			id := f[2]
			if l := s.lookup(id); l != nil && (l.Protected || l.ID == s.managementID) {
				restricted = true
				continue
			}
			name := names[id]
			if name == "" {
				obj, ok := ifaces[id].(object)
				if !ok || wire.MatchString(id) {
					continue
				}
				name = txt(obj, "description")
				if name == "" {
					name = id
				}
			}
			exits = append(exits, name)
		}
		title := ""
		for _, line := range strings.Split(s.blocks[pid], "\n") {
			if d, ok := strings.CutPrefix(line, "description "); ok {
				title = strings.Trim(strings.TrimSpace(d), "\"")
				break
			}
		}
		// Old DomSet policy names are stable router identifiers. Use the actual
		// interface description for presentation, never rename the router object.
		if wire.MatchString(strings.TrimPrefix(title, "VPN-")) || title == pid || slices.Contains(exits, title) {
			title = ""
		}
		if len(exits) == 0 || restricted {
			if title == "" {
				title = pid
			}
			if restricted {
				title += " · защищённый выход"
			} else {
				title += " · без выхода"
			}
		} else {
			if title != "" {
				title += " · "
			}
			title += strings.Join(exits, ", ")
			s.Policies = append(s.Policies, pid)
		}
		labels[title]++
		s.PolicyLabels[pid] = title
	}
	for id, label := range s.PolicyLabels {
		if id != "default" && labels[label] > 1 {
			s.PolicyLabels[id] = fmt.Sprintf("%s (%s)", label, id)
		}
	}
}

// Only ordinary client policies that lose their last positive exit qualify.
// Unknown directives can have semantics beyond the selected tunnel.
func disposablePolicy(block, pid, exit string) bool {
	if !pol.MatchString(pid) || !strings.HasPrefix(block, "ip policy "+pid+"\n") {
		return false
	}
	count, descriptions := 0, 0
	for _, line := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(block, "ip policy "+pid+"\n"), "\n"), "\n") {
		f := strings.Fields(line)
		switch {
		case line == "":
		case strings.HasPrefix(line, "description "):
			descriptions++
			if descriptions > 1 {
				return false
			}
		case exit != "" && targetExit(line, exit):
			count++
		case line == "no permit auto" || line == "no permit":
		case len(f) >= 2 && interfaceID.MatchString(f[len(f)-1]) && excluded(line, f[len(f)-1]):
		default:
			return false
		}
	}
	if exit == "" {
		return count == 0
	}
	return count == 1
}
func (s state) unusedPolicy(id string) bool {
	if !disposablePolicy(s.blocks[id], id, "") || previousReferences(s.cfg, id) != 1 {
		return false
	}
	for _, c := range s.Clients {
		if c.Policy == id {
			return false
		}
	}
	return true
}
