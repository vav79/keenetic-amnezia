package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

func (s state) startBlock(t link) string {
	if t.Enabled || t.Protected {
		return ""
	}
	addresses := map[string]bool{}
	for _, line := range strings.Split(s.blocks[t.ID], "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "ip" && f[1] == "address" {
			if ip, e := netip.ParseAddr(f[2]); e == nil && ip.Is4() {
				addresses[ip.String()] = true
			}
		}
	}
	for _, other := range s.Links {
		if !other.Enabled || !wire.MatchString(other.ID) {
			continue
		}
		for _, line := range strings.Split(s.blocks[other.ID], "\n") {
			f := strings.Fields(line)
			if len(f) >= 3 && f[0] == "ip" && f[1] == "address" && addresses[f[2]] {
				return fmt.Sprintf("Этот внутренний IPv4 уже использует %s (%s). Проверьте адреса профилей перед включением.", other.Name, other.ID)
			}
		}
	}
	return ""
}

type removal struct {
	policies, reset, detach          []string
	prune, droppedLabels, keptLabels []string
	offline, dns                     int
}

func (p removal) notice() string {
	var text []string
	if len(p.droppedLabels) > 0 {
		text = append(text, "После переноса клиентов будут удалены пустые политики — "+strings.Join(p.droppedLabels, ", ")+".")
	}
	if len(p.keptLabels) > 0 {
		text = append(text, "Туннель будет исключён из сохранённых политик — "+strings.Join(p.keptLabels, ", ")+".")
	}
	if len(p.reset) > 0 {
		text = append(text, fmt.Sprintf("Устройств для перевода на «По умолчанию» — %d, из них вне сети — %d. Трафик может пойти без VPN.", len(p.reset), p.offline))
	}
	if p.dns > 0 {
		text = append(text, fmt.Sprintf("Будут удалены привязанные к туннелю записи DNS (%d).", p.dns))
	}
	return strings.Join(text, "\n")
}

// Only positive policy exits cause a reset. Keenetic records negative
// exclusions for unrelated policies, including after removing an exit.
func targetExit(line, id string) bool {
	f := strings.Fields(line)
	if len(f) != 3 && len(f) != 5 || f[0] != "permit" || f[1] != "global" || f[2] != id {
		return false
	}
	if len(f) == 3 {
		return true
	}
	_, err := strconv.ParseUint(f[4], 10, 32)
	return f[3] == "order" && err == nil
}
func excluded(line, id string) bool {
	return line == "no permit global "+id || line == "deny global "+id || line == "deny "+id
}

const unknownDependency = "Есть другие ссылки на этот туннель. Проверьте маршруты, DNS и правила на роутере."
const uncertainClients = "Не удалось сверить все назначения, включая устройства вне сети. Обновите список клиентов."

func (s state) planRemoval(t link) (removal, string) {
	var p removal
	if !s.Writable || t.Protected || !wire.MatchString(t.ID) || t.ID == s.managementID || slices.Contains(s.gateways, t.ID) || singlePeer(s.blocks[t.ID]) == "" || !strings.HasPrefix(s.blocks[t.ID], "interface "+t.ID+"\n") {
		return p, blocked.Error()
	}
	refs := 1
	for _, policy := range s.allPolicies {
		if !pol.MatchString(policy) {
			continue
		}
		for _, line := range strings.Split(s.blocks[policy], "\n") {
			if excluded(line, t.ID) {
				refs++
				continue
			}
			if !targetExit(line, t.ID) {
				continue
			}
			if slices.Contains(p.policies, policy) {
				return p, unknownDependency
			}
			refs++
			p.policies = append(p.policies, policy)
			p.detach = append(p.detach, "ip policy "+policy+" no permit global "+t.ID)
		}
	}
	if t.Enabled || t.Active {
		return p, "Сначала отключите туннель и обновите состояние."
	}
	management := s.lookup(s.managementID)
	if management == nil || !management.Enabled || !management.Active || len(s.gateways) == 0 {
		return p, "Проверьте VPN управления и основной маршрут."
	}
	saved := map[string]string{}
	counts := map[string]int{}
	for _, raw := range strings.Split(s.cfg, "\n") {
		line := strings.TrimSpace(raw)
		if addr, ok := dnsOn(line, t.ID); ok {
			ip, err := netip.ParseAddr(addr)
			if err != nil || !ip.Is4() || ip.String() != addr {
				return p, unknownDependency
			}
			refs++
			p.dns++
			p.detach = append(p.detach, "no "+strings.Join(strings.Fields(line), " "))
		}
		f := strings.Fields(strings.TrimPrefix(line, "ip hotspot "))
		if len(f) != 4 || f[0] != "host" || f[2] != "policy" {
			continue
		}
		mac := strings.ToLower(f[1])
		if saved[mac] != "" && (slices.Contains(p.policies, saved[mac]) || slices.Contains(p.policies, f[3])) {
			return p, uncertainClients
		}
		saved[mac] = f[3]
		counts[f[3]]++
	}
	if previousReferences(s.cfg, t.ID) != refs {
		return p, unknownDependency
	}
	if len(p.policies) == 0 {
		return p, ""
	}
	for _, policy := range p.policies {
		if s.access.reserved[policy] {
			return p, "Сначала восстановите доступ клиента, для которого сохранена эта VPN-политика."
		}
		if previousReferences(s.cfg, policy) != 1+counts[policy] {
			return p, unknownDependency
		}
		for _, other := range s.Links {
			if other.Protected && usesInterface(s.blocks[policy], other.ID) {
				return p, blocked.Error()
			}
		}
	}
	// Reconcile persistent bindings and the live hotspot view, including
	// inactive rows without an IP. An incomplete list is never an empty list.
	seen := map[string]bool{}
	for _, c := range s.Clients {
		if seen[c.Mac] {
			return p, uncertainClients
		}
		seen[c.Mac] = true
		if !slices.Contains(p.policies, c.Policy) {
			continue
		}
		if saved[c.Mac] != c.Policy || !s.resettable[c.Mac] {
			return p, uncertainClients
		}
		p.reset = append(p.reset, c.Mac)
		delete(saved, c.Mac)
		if !c.Active {
			p.offline++
		}
	}
	for _, policy := range saved {
		if slices.Contains(p.policies, policy) {
			return p, uncertainClients
		}
	}
	for _, pid := range p.policies {
		label := s.PolicyLabels[pid]
		if label == "" {
			label = pid
		}
		if disposablePolicy(s.blocks[pid], pid, t.ID) {
			p.prune = append(p.prune, pid)
			p.droppedLabels = append(p.droppedLabels, label)
		} else {
			p.keptLabels = append(p.keptLabels, label)
		}
	}
	return p, ""
}

func unaffectedPolicy(block, id string) []string {
	var keep []string
	for _, line := range strings.Split(block, "\n") {
		if !targetExit(line, id) && !excluded(line, id) {
			keep = append(keep, line)
		}
	}
	return keep
}

type retirementStage int

const (
	clientsMoved retirementStage = iota
	exitsDetached
	policiesPruned
	tunnelRemoved
)

// At each boundary compare with the original preview, rather than adopting
// a changed state as the baseline for the next destructive operation.
func (p removal) matches(before, now state, id string, stage retirementStage) bool {
	detached, removed := stage >= exitsDetached, stage == tunnelRemoved
	policies := slices.Clone(before.allPolicies)
	if stage >= policiesPruned {
		policies = slices.DeleteFunc(policies, func(pid string) bool { return slices.Contains(p.prune, pid) })
		for _, pid := range p.prune {
			if now.blocks[pid] != "" || previousReferences(now.cfg, pid) != 0 {
				return false
			}
		}
	}
	if !now.Writable || now.Uptime < before.Uptime || now.managementID != before.managementID ||
		!slices.Equal(before.gateways, now.gateways) || !slices.Equal(policies, now.allPolicies) ||
		globalDNS(before.cfg, id) != globalDNS(now.cfg, id) {
		return false
	}
	count := len(before.Links)
	if removed {
		count--
	}
	if len(now.Links) != count {
		return false
	}
	for _, old := range before.Links {
		if removed && old.ID == id {
			continue
		}
		next := now.lookup(old.ID)
		if next == nil || next.Name != old.Name || next.Enabled != old.Enabled || next.Protected != old.Protected ||
			before.blocks[old.ID] != now.blocks[old.ID] || old.ID == before.managementID && !next.Active {
			return false
		}
	}
	for _, policy := range policies {
		if !slices.Equal(unaffectedPolicy(before.blocks[policy], id), unaffectedPolicy(now.blocks[policy], id)) {
			return false
		}
		want := policyExits(before.blocks[policy])
		if detached {
			want = slices.DeleteFunc(want, func(line string) bool { return targetExit(line, id) })
		}
		if !slices.Equal(want, policyExits(now.blocks[policy])) {
			return false
		}
		if slices.Contains(p.policies, policy) && previousReferences(now.cfg, policy) != 1 {
			return false
		}
	}
	for _, c := range before.Clients {
		if slices.Contains(p.reset, c.Mac) {
			row := now.client(c.Mac)
			if row == nil || row.Policy != "default" {
				return false
			}
		} else if row := now.client(c.Mac); row != nil && row.Policy != c.Policy {
			return false
		}
	}
	seen := map[string]bool{}
	for _, c := range now.Clients {
		if seen[c.Mac] || slices.Contains(p.policies, c.Policy) {
			return false
		}
		seen[c.Mac] = true
	}
	if removed {
		return now.lookup(id) == nil && previousReferences(now.cfg, id) == 0
	}
	t := now.lookup(id)
	if t == nil || t.Enabled || t.Active {
		return false
	}
	left, reason := now.planRemoval(*t)
	if reason != "" || len(left.reset) > 0 {
		return false
	}
	if detached {
		return len(left.detach) == 0
	}
	return slices.Equal(p.detach, left.detach)
}

func retire(a api, s state, q command, t link) (report, error) {
	p, why := s.planRemoval(t)
	if why != "" {
		return report{}, errors.New(why)
	}
	now := s
	recovered := false
	step := func(lines []string, name string, stage retirementStage) error {
		if len(lines) == 0 {
			return nil
		}
		// The write is issued once, even when the acknowledgement is lost.
		ack := a.apply(lines)
		reads := 1
		if ack != nil {
			reads = 2
		}
		var first string
		for i := 0; i < reads; i++ {
			after, err := readState(a, q)
			if err != nil {
				return fmt.Errorf("Этап «%s» не подтверждён. Связь прервалась. Обновите объект и проверьте назначения, DNS и туннель. Сохранение не выполнялось.", name)
			}
			if !p.matches(s, after, t.ID, stage) || i > 0 && after.Revision != first {
				return fmt.Errorf("Этап «%s» не подтверждён. Возможны частичные изменения. Обновите объект и проверьте назначения, DNS и туннель. Сохранение не выполнялось.", name)
			}
			first = after.Revision
			now = after
		}
		recovered = recovered || ack != nil
		return nil
	}
	var bindings []string
	for _, mac := range p.reset {
		bindings = append(bindings, bind(mac, "default"))
	}
	if err := step(bindings, "Перевод на политику по умолчанию", clientsMoved); err != nil {
		return report{}, err
	}
	if err := step(p.detach, "Отвязка политик и DNS", exitsDetached); err != nil {
		return report{}, err
	}
	var prune []string
	for _, pid := range p.prune {
		if !now.unusedPolicy(pid) {
			return report{}, errors.New("Политика изменилась. Удаление остановлено до проверки назначений.")
		}
		prune = append(prune, "no ip policy "+pid)
	}
	if err := step(prune, "Удаление пустых политик", policiesPruned); err != nil {
		return report{}, err
	}
	if err := step([]string{"no interface " + t.ID}, "Удаление туннеля", tunnelRemoved); err != nil {
		return report{}, err
	}
	if a.apply([]string{"system configuration save"}) != nil {
		return report{}, errors.New("Удаление проверено, но сохранение на роутере не подтверждено. Обновите объект и проверьте сохранение до перезагрузки.")
	}
	now.Message = fmt.Sprintf("Туннель удалён. На «По умолчанию» переведено устройств — %d, из них вне сети — %d. Настройки проверены и сохранены.", len(p.reset), p.offline)
	if len(p.prune) > 0 {
		now.Message += fmt.Sprintf(" Удалено пустых политик — %d.", len(p.prune))
	}
	if recovered {
		now.Message += " После потери ответа результат подтверждён двумя чтениями."
	}
	return now.report, nil
}
