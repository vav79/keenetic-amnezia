package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Only exact host directives in ip hotspot are relevant. In particular,
// "known host" is registration, not a permission to use the Internet.
type hostRule struct {
	mode, policy, identity, schedule string
	invalid                          bool
}

type accessInventory struct {
	reserved map[string]bool
	rules    map[string]hostRule
	defaults []string
	managed  map[string]bool
}

func parseHostRules(cfg string) accessInventory {
	book := accessInventory{rules: map[string]hostRule{}, managed: map[string]bool{}}
	hotspot := false
	for _, line := range strings.Split(cfg, "\n") {
		line = strings.TrimSpace(line)
		if line == "!" || line == "exit" {
			hotspot = false
			continue
		}
		if line == "ip hotspot" {
			hotspot = true
			continue
		}
		if strings.HasPrefix(line, "known host ") {
			fields := strings.Fields(line)
			for _, word := range fields[2:] {
				mac := strings.ToLower(word)
				if !macPattern.MatchString(mac) {
					continue
				}
				r := book.rules[mac]
				if r.identity != "" {
					r.invalid = true
				}
				r.identity = line
				book.rules[mac] = r
			}
			continue
		}
		sub, full := strings.CutPrefix(line, "ip hotspot ")
		if !hotspot && !full {
			continue
		}
		f := strings.Fields(sub)
		if len(f) < 2 {
			continue
		}
		if f[0] == "policy" || f[0] == "default-policy" {
			book.defaults = append(book.defaults, sub)
		}
		if f[0] != "host" {
			continue
		}
		mac := strings.ToLower(f[1])
		if !macPattern.MatchString(mac) {
			continue
		}
		r := book.rules[mac]
		if len(f) < 3 {
			r.invalid = true
		} else {
			switch f[2] {
			case "permit", "deny", "conform":
				if len(f) != 3 || r.mode != "" {
					r.invalid = true
				}
				r.mode = f[2]
			case "policy":
				if len(f) != 4 || r.policy != "" || !pol.MatchString(f[3]) {
					r.invalid = true
				} else {
					r.policy = f[3]
				}
			case "schedule":
				if len(f) != 4 || r.schedule != "" || !strings.HasPrefix(f[3], "DS") || len(f[3]) != 14 {
					r.invalid = true
				} else {
					r.schedule = f[3]
				}
			case "priority", "service-class", "description", "rate-limit":
				// These directives are not touched by access operations.
			default:
				// Unrecognised combinations.
				r.invalid = true
			}
		}
		book.rules[mac] = r
	}
	sort.Strings(book.defaults)
	return book
}

func (b accessInventory) rule(mac string) hostRule {
	r := b.rules[mac]
	if r.mode == "" {
		r.mode = "inherit"
	}
	if r.policy == "" {
		r.policy = "default"
	}
	return r
}

func fingerprint(v any) string {
	data, _ := json.Marshal(v)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// A receipt binds one name + registered MAC to one pinned router and route.
// Never persist the running configuration, passwords, peer keys or addresses in it.
func (s state) receipt(q command, c clientRow, mode, policy string) string {
	if !slices.Contains(s.Policies, policy) || policy != "default" && !pol.MatchString(policy) {
		return ""
	}
	if mode != "permit" && mode != "inherit" && mode != "conform" {
		return ""
	}
	pin := q.Pin
	if q.Profile != nil {
		pin = fingerprint(q.Profile.TLSPin)
	}
	if pin == "" || q.Host == "" || q.Router == "" {
		return ""
	}
	parts := []any{"access-v1", q.Host, q.Router, pin, s.Model, s.managementID, c.Mac, c.Name, s.access.rule(c.Mac).identity, mode, policy}
	if policy == "default" || mode == "conform" || mode == "inherit" {
		parts = append(parts, s.access.defaults)
	}
	if policy != "default" {
		parts = append(parts, s.blocks[policy])
		for _, exit := range policyExits(s.blocks[policy]) {
			f := strings.Fields(exit)
			if len(f) < 3 || !targetExit(exit, f[2]) {
				return ""
			}
			if t := s.lookup(f[2]); t != nil {
				if t.Protected || t.ID == s.managementID || singlePeer(s.blocks[t.ID]) == "" {
					return ""
				}
				parts = append(parts, t.ID, t.Name, t.Endpoint, t.IP, singlePeer(s.blocks[t.ID]))
			} else if wire.MatchString(f[2]) {
				return ""
			}
		}
	}
	return strings.Join([]string{"v1", mode, policy, fingerprint(parts)}, "|")
}
func decodeReceipt(text string) (string, string) {
	f := strings.Split(text, "|")
	if len(f) != 4 || f[0] != "v1" || len(f[3]) != 64 {
		return "", ""
	}
	return f[1], f[2]
}

func (s *state) prepareAccess(q command, hosts []object, ifaces object) {
	s.access = parseHostRules(s.cfg)
	s.access.reserved = map[string]bool{}
	for mac, ticket := range q.AccessRecords {
		_, policy := decodeReceipt(ticket)
		if pol.MatchString(policy) && s.access.rule(mac).mode == "deny" {
			s.access.reserved[policy] = true
		}
	}
	rows := map[string]object{}
	counts := map[string]int{}
	ips := map[string]int{}
	for _, raw := range hosts {
		mac := strings.ToLower(txt(raw, "mac"))
		counts[mac]++
		rows[mac] = raw
		if yes(raw["active"]) {
			ips[txt(raw, "ip")]++
		}
	}
	for _, item := range ifaces {
		iface, _ := item.(object)
		for _, field := range []string{"address", "mac", "mac-address"} {
			if v := strings.ToLower(txt(iface, field)); v != "" && v != "0.0.0.0" {
				s.access.managed[v] = true
			}
		}
	}
	for i := range s.Clients {
		c := &s.Clients[i]
		h := rows[c.Mac]
		rule := s.access.rule(c.Mac)
		hw, err := net.ParseMAC(c.Mac)
		invalid := err != nil || len(hw) != 6 || hw[0]&1 != 0 || counts[c.Mac] != 1 || s.access.managed[c.Mac] || s.access.managed[c.IP] || c.Active && ips[c.IP] != 1
		for _, field := range []string{"mesh-node", "mws", "repeater", "controller", "gateway", "is-router", "is-self", "infrastructure", "access-point"} {
			invalid = invalid || yes(h[field])
		}
		name := strings.ToLower(c.Name + " " + txt(h, "hostname") + " " + txt(h, "type"))
		for _, tag := range []string{"keenetic", "netcraze", "mesh", "роутер", "router", "extender", "repeater", "domset", "домсеть"} {
			invalid = invalid || strings.Contains(name, tag)
		}
		registered := yes(h["registered"]) || h["registered"] == nil && rule.identity != ""
		denied := rule.mode == "deny"
		c.Internet = "Интернет · по политике"
		if denied {
			c.Internet = "Интернет · запрещён"
		}
		if denied || invalid {
			c.Protected = true
			s.resettable[c.Mac] = false
		}
		if !s.Writable || invalid || !registered || !macPattern.MatchString(c.Mac) || c.Mac == "00:00:00:00:00:00" || c.IP == q.Router || yes(h["mesh"]) || yes(h["router"]) || yes(h["self"]) || yes(h["extender"]) || yes(h["system"]) {
			if !denied {
				c.Internet = ""
			}
			continue
		}
		if rule.schedule != "" {
			c.Window = ownWindow(s.cfg, c.Mac, rule.schedule, true)
			c.CanSchedule = c.Window != "" && s.eligibleWindow(*c, q, h, rule)
			c.Internet = "Интернет · расписание в панели"
			if c.Window != "" {
				c.Internet = "Ежедневный доступ · " + c.Window + " по часам роутера"
			}
			continue
		}
		if rule.invalid || txt(h, "schedule") != "" || yes(h["scheduled"]) {
			c.Internet = "Интернет · расписание или неподдерживаемое правило"
			continue
		}
		_, known := h["policy"].(string)
		if !known || rule.policy != c.Policy {
			c.Internet = "Не удалось сверить политику с настройками роутера"
			continue
		}
		if mgmt := s.lookup(s.managementID); mgmt == nil || !mgmt.Enabled || !mgmt.Active || len(s.gateways) == 0 {
			continue
		}
		if denied && rule.policy == "default" && (txt(h, "access") == "permit" || knownDown(h["blocked"])) {
			c.Internet = "Показания роутера расходятся с правилом запрета. Обновите устройства."
			continue
		}
		if !denied && (yes(h["blocked"]) || txt(h, "access") == "deny") {
			c.Internet = "Запрет задан вне приложения. Проверьте правила роутера."
			continue
		}
		recheckingRestore := q.Op == "restoreInternet" && q.Mac == c.Mac
		if !denied && (c.Protected || !c.Active) && !recheckingRestore {
			continue
		}
		if (c.Active || net.ParseIP(c.IP) != nil && c.IP != "0.0.0.0") && !q.safeClient(*c) {
			c.Internet += " · защита управляющего устройства"
			continue
		}
		saved := q.AccessRecords[c.Mac]
		mode, policy := rule.mode, c.Policy
		if denied {
			if saved == "" {
				c.Internet += " · исходная политика не сохранена здесь. Используйте устройство, установившее запрет."
				continue
			}
			mode, policy = decodeReceipt(saved)
		}
		ticket := s.receipt(q, *c, mode, policy)
		if ticket == "" || (saved != "" && saved != ticket) || denied && c.Policy != "default" && c.Policy != policy {
			c.Internet += " · политика или устройство изменились. Проверьте привязку в панели роутера."
			continue
		}
		c.AccessReceipt = ticket
		c.AccessPolicy = s.PolicyLabels[policy]
		if denied {
			c.AccessOp = "restoreInternet"
			c.Internet += " · вернуть «" + c.AccessPolicy + "»"
		} else if c.Active && !c.Protected {
			c.AccessOp = "blockInternet"
			c.CanSchedule = s.eligibleWindow(*c, q, h, rule)
		}
	}
}

func (q command) safeClient(c clientRow) bool {
	ip, err := netip.ParseAddr(c.IP)
	if err != nil || !ip.Is4() || !ip.IsPrivate() || len(q.DeviceIPs) == 0 {
		return false
	}
	for _, addr := range q.DeviceIPs {
		local, err := netip.ParseAddr(addr)
		if err != nil || local.Unmap() == ip {
			return false
		}
	}
	return true
}

var accessUnknown = errors.New("Результат неизвестен. Обновите устройства и сверьте запрет и политику. Повторной записи не было.")
var accessConflict = errors.New("Устройство, правило или исходная политика изменились. Команда не отправлена. Обновите список.")

func (s state) accessProof(mac string) string {
	r := s.access.rule(mac)
	return fingerprint([]any{r.mode, r.policy, r.invalid, r.identity, r.schedule, ownWindow(s.cfg, mac, r.schedule, true)})
}

func (s state) sameNeighbors(next state, mac string) bool {
	if !next.Writable || next.managementID != s.managementID || s.Model != next.Model || len(next.Clients) != len(s.Clients) || !slices.Equal(s.gateways, next.gateways) {
		return false
	}
	for _, c := range s.Clients {
		if c.Mac == mac {
			continue
		}
		v := next.client(c.Mac)
		if v == nil || v.Policy != c.Policy || s.accessProof(c.Mac) != next.accessProof(c.Mac) {
			return false
		}
	}
	return true
}

func changeInternet(a api, s state, q command) (report, error) {
	c := s.client(q.Mac)
	ticket := q.AccessRecords[q.Mac]
	if !s.Writable || c == nil || !macPattern.MatchString(q.Mac) || c.AccessOp != q.Op || ticket == "" || c.AccessReceipt != ticket || c.IP != q.ExpectedIP {
		return report{}, accessConflict
	}
	mode, policy := decodeReceipt(ticket)
	cmd := "ip hotspot host " + q.Mac + " "
	now := s
	// Each stage is issued once. A lost response is resolved by reading,
	// never by replaying the command or permitting an unverified route.
	step := func(line string, valid func(hostRule) bool) error {
		_ = a.apply([]string{line}) // The read-back is authoritative even when the response is lost.
		for i := 0; i < 2; i++ {
			next, e := readState(a, q)
			if e != nil {
				continue
			}
			row := next.client(q.Mac)
			if !s.sameNeighbors(next, q.Mac) || row == nil || row.Name != c.Name || row.Active && row.IP != c.IP {
				return accessUnknown
			}
			if row.AccessReceipt != ticket {
				continue
			}
			rule := next.access.rule(q.Mac)
			if valid(rule) {
				now = next
				return nil
			}
		}
		return accessUnknown
	}
	if q.Op == "blockInternet" {
		if err := step(cmd+"deny", func(r hostRule) bool { return r.mode == "deny" && (r.policy == policy || r.policy == "default") }); err != nil {
			return report{}, err
		}
		// Some versions retain a separate per-host route. Only detach it
		// after verifying deny, so the client never passes through an open WAN.
		if now.access.rule(q.Mac).policy != "default" {
			if err := step(bind(q.Mac, "default"), func(r hostRule) bool { return r.mode == "deny" && r.policy == "default" }); err != nil {
				return report{}, err
			}
		}
	} else {
		if policy != "default" && now.access.rule(q.Mac).policy == "default" {
			if err := step(bind(q.Mac, policy), func(r hostRule) bool { return r.policy == policy && (r.mode == "deny" || r.mode == mode) }); err != nil {
				return report{}, err
			}
		}
		if now.access.rule(q.Mac).mode == "deny" {
			grant := cmd + mode
			if mode == "inherit" {
				grant = "no " + cmd + "access"
			}
			if err := step(grant, func(r hostRule) bool { return r.policy == policy && r.mode == mode }); err != nil {
				return report{}, err
			}
		}
	}
	if err := a.apply([]string{"system configuration save"}); err != nil {
		return report{}, errors.New("Правило изменено. Сохранение на роутере не подтверждено. Проверьте его перед перезагрузкой.")
	}
	now.Message = "Интернет запрещён для выбранного устройства. Исходная политика сохранена."
	if q.Op == "restoreInternet" {
		now.Message = "Доступ восстановлен. Политика · " + c.AccessPolicy
	}
	return now.report, nil
}
