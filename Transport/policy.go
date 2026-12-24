package main

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Creation is deliberately separate from editing existing policies. A new
// policy is checked before a host is attached. Only its new, unused id, a
// previously non-global WG client and one selected host may be changed.
var minPriority = regexp.MustCompile("(?m)^[ \t]*ip global 1[ \t]*\r?$")

// Old clients cannot present a transfer preview. They may only remove an
// unused tunnel. The current UI confirms the separate retire operation.
func (s state) deleteBlock(t link) (reason string, inPolicy bool) {
	if t.Protected || !wire.MatchString(t.ID) {
		return "Защищённое подключение.", false
	}
	var dependencies []string
	for _, p := range s.allPolicies {
		if !pol.MatchString(p) || !usesInterface(s.blocks[p], t.ID) {
			continue
		}
		n := 0
		for _, c := range s.Clients {
			if c.Policy == p {
				n++
			}
		}
		dependencies = append(dependencies, fmt.Sprintf("%s · известных устройств %d", p, n))
	}
	if len(dependencies) > 0 {
		return "Перед удалением смените выход в политике. " + strings.Join(dependencies, " / "), true
	}
	if !strings.HasPrefix(s.blocks[t.ID], "interface "+t.ID+"\n") || previousReferences(s.cfg, t.ID) != 1 {
		return "Удаление заблокировано. Проверьте ссылки на интерфейс в настройках DNS, маршрутов и правилах.", false
	}
	if t.Enabled || t.Active {
		return "Сначала отключите туннель и обновите состояние.", false
	}
	return "", false
}

func (s state) canMakePolicy(t link) bool {
	if !s.Writable || !wire.MatchString(t.ID) || t.Protected || !t.Active || !t.Enabled || len(s.gateways) == 0 || slices.Contains(s.gateways, t.ID) {
		return false
	}
	management := s.lookup(s.managementID)
	if management == nil || !management.Active || !management.Enabled || management.ID == t.ID {
		return false
	}
	block := s.blocks[t.ID]
	if singlePeer(block) == "" || strings.Contains(block, "ip global") || minPriority.MatchString(s.cfg) {
		return false
	}
	if !strings.Contains(block, "allow-ips 0.0.0.0 0.0.0.0\n") && !strings.Contains(block, "allow-ips 0.0.0.0/0\n") {
		return false
	}
	for _, p := range s.allPolicies {
		if usesInterface(s.blocks[p], t.ID) || strings.Contains(s.blocks[p], "permit auto\n") {
			return false
		}
	}
	return true
}
func (s state) availablePolicy() string {
	for n := 0; n < 64; n++ {
		id := fmt.Sprintf("Policy%d", n)
		if previousReferences(s.cfg, id) > 0 || slices.Contains(s.allPolicies, id) {
			continue
		}
		used := false
		for _, c := range s.Clients {
			used = used || c.Policy == id
		}
		if !used {
			return id
		}
	}
	return ""
}
func policyExits(block string) []string {
	var result []string
	for _, line := range strings.Split(block, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "permit" {
			result = append(result, strings.Join(f, " "))
		}
	}
	return result
}
func exclusive(block, id string) bool {
	p := policyExits(block)
	return len(p) == 1 && (p[0] == "permit global "+id || p[0] == "permit global "+id+" order 0")
}
func hasPolicyLabel(block, label string) bool {
	return strings.Contains(block, "\ndescription "+label+"\n") || strings.Contains(block, "\ndescription \""+label+"\"\n")
}
func samePaths(old, now state, target, mac string) bool {
	if !slices.Equal(old.gateways, now.gateways) || !now.protectedFound || old.managementID != now.managementID || len(now.Links) != len(old.Links) {
		return false
	}
	for _, link := range old.Links {
		other := now.lookup(link.ID)
		if other == nil || link.Name != other.Name || link.Enabled != other.Enabled || link.IP != other.IP || link.Endpoint != other.Endpoint || singlePeer(old.blocks[link.ID]) != singlePeer(now.blocks[link.ID]) {
			return false
		}
		if link.ID != target && old.blocks[link.ID] != now.blocks[link.ID] {
			return false
		}
		if link.ID == old.managementID && !other.Active {
			return false
		}
	}
	for _, p := range old.allPolicies {
		if !slices.Equal(policyExits(old.blocks[p]), policyExits(now.blocks[p])) {
			return false
		}
	}
	for _, c := range old.Clients {
		if c.Mac == mac {
			continue
		}
		if row := now.client(c.Mac); row != nil && row.Policy != c.Policy {
			return false
		}
	}
	return true
}
func assignVPN(a api, s state, q command) (report, error) {
	t, c := s.lookup(q.ID), s.client(q.Mac)
	if t == nil || !s.canMakePolicy(*t) || c == nil || c.Protected || !c.Active || !macPattern.MatchString(c.Mac) || c.Policy != q.Policy || (!pol.MatchString(c.Policy) && c.Policy != "default") {
		return report{}, blocked
	}
	p := s.availablePolicy()
	if p == "" {
		return report{}, errors.New("Нет свободного номера политики.")
	}
	label := "VPN-" + q.ID
	selectPath := "ip policy " + p
	intf := "interface " + q.ID
	read := func() (state, error) {
		now, e := readState(a, q)
		if errors.Is(e, transient) {
			now, e = readState(a, q)
		}
		return now, e
	}
	interrupted := fmt.Errorf("Связь с роутером потеряна. Проверьте %s и политику клиента перед повтором.", p)
	rollback := func(now state, why string) (report, error) {
		uncertain := fmt.Errorf("Проверка не прошла (%s). Состояние %s нужно проверить вручную.", why, p)
		if !now.protectedFound || now.managementID != s.managementID || singlePeer(now.blocks[q.ID]) != singlePeer(s.blocks[q.ID]) {
			return report{}, uncertain
		}
		var undo []string
		if row := now.client(c.Mac); row != nil && row.Policy == p {
			undo = append(undo, bind(c.Mac, c.Policy))
		}
		for _, client := range now.Clients {
			if client.Policy == p && client.Mac != c.Mac {
				return report{}, uncertain
			}
		}
		if block := now.blocks[p]; block != "" {
			if !hasPolicyLabel(block, label) && len(policyExits(block)) != 0 {
				return report{}, uncertain
			}
			undo = append(undo, "no "+selectPath)
		}
		if minPriority.MatchString(now.blocks[q.ID]) {
			undo = append(undo, intf+" no ip global")
		}
		if len(undo) > 0 {
			_ = a.apply(undo)
		}
		back, e := read()
		if e != nil || !samePaths(s, back, q.ID, c.Mac) || back.client(c.Mac) == nil || back.client(c.Mac).Policy != c.Policy || back.blocks[p] != "" || strings.Contains(back.blocks[q.ID], "ip global") {
			return report{}, uncertain
		}
		return report{}, fmt.Errorf("Проверка не прошла (%s). Исходная политика и приоритеты восстановлены.", why)
	}
	// Priority one is the lowest available. Do not promote the VPN, touch
	// the primary gateway or reassign a policy already used by another host.
	// A new policy has no configured exits to clear. Never clear an
	// unexpected list. Check the actual set before binding any device.
	createErr := a.apply([]string{intf + " ip global 1", selectPath, selectPath + " description " + label, selectPath + " permit global " + q.ID})
	now, err := read()
	if err != nil {
		return report{}, interrupted
	}
	validate := func(next state, expected string) string {
		if !samePaths(s, next, q.ID, c.Mac) {
			return "изменился основной маршрут или прежние подключения"
		}
		target := next.lookup(q.ID)
		if target == nil || !target.Active || target.Protected || !minPriority.MatchString(next.blocks[q.ID]) {
			return "состояние VPN и минимальный приоритет"
		}
		if !hasPolicyLabel(next.blocks[p], label) || !exclusive(next.blocks[p], q.ID) || len(next.allPolicies) != len(s.allPolicies)+1 {
			return "состав новой политики"
		}
		for _, existing := range s.allPolicies {
			if !slices.Contains(next.allPolicies, existing) {
				return "список прежних политик"
			}
		}
		if row := next.client(c.Mac); row == nil || !row.Active || row.IP != c.IP || row.Protected || row.Policy != expected {
			return "привязка клиента"
		}
		for _, other := range next.Clients {
			if other.Policy == p && other.Mac != c.Mac {
				return "посторонний клиент"
			}
		}
		return ""
	}
	if why := validate(now, c.Policy); why != "" {
		return rollback(now, why)
	}
	if createErr != nil {
		// A lost batch acknowledgement does not tell us which commands ran.
		// Require two matching, fully validated running configurations over
		// the management VPN. Do not retry writes or relax the host check.
		again, err := read()
		if err != nil {
			return report{}, interrupted
		}
		if why := validate(again, c.Policy); why != "" {
			return rollback(again, why)
		}
		if now.Revision != again.Revision || now.blocks[p] != again.blocks[p] || now.blocks[q.ID] != again.blocks[q.ID] {
			return rollback(again, "повторное чтение новой политики")
		}
	}
	e := a.apply([]string{bind(c.Mac, p)})
	now, err = read()
	if err != nil {
		return report{}, interrupted
	}
	if why := validate(now, p); why != "" {
		return rollback(now, why)
	}
	if errors.Is(e, transient) {
		again, checkErr := read()
		if checkErr != nil || validate(again, p) != "" || again.Revision != now.Revision {
			return report{}, interrupted
		}
		now = again
	} else if e != nil {
		return rollback(now, "назначение политики")
	}
	if a.apply([]string{"system configuration save"}) != nil {
		return report{}, fmt.Errorf("Назначение %s выполнено, сохранение не подтверждено. Проверьте привязку.", p)
	}
	now.Message = fmt.Sprintf("Назначена политика «%s». Основной маршрут и VPN управления проверены.", now.PolicyLabels[p])
	if createErr != nil {
		now.Message += " Создание подтверждено двумя чтениями настроек."
	}
	return now.report, nil
}
