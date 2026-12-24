package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// All members, exits and the management interface are checked from a new
// snapshot. A partial response must never cause a second batch of writes.
func assignGroup(a api, s state, q command) (report, error) {
	if !s.Writable || len(q.Selected) < 2 || len(q.Selected) > 32 || !slices.Contains(s.Policies, q.Policy) || (q.Policy != "default" && !pol.MatchString(q.Policy)) {
		return report{}, blocked
	}
	for _, t := range s.Links {
		if exclusive(s.blocks[q.Policy], t.ID) && (!t.Active || !t.Enabled) {
			return report{}, errors.New("Единственный туннель политики сейчас недоступен. Назначение группы отменено.")
		}
		if t.Protected && usesInterface(s.blocks[q.Policy], t.ID) {
			return report{}, blocked
		}
	}
	members := map[string]bool{}
	lines := []string{}
	for _, mac := range q.Selected {
		c := s.client(mac)
		if !macPattern.MatchString(mac) || members[mac] || c == nil || !c.Active || c.Protected || !q.safeClient(*c) || c.Policy == q.Policy || c.AccessOp != "blockInternet" {
			return report{}, stale
		}
		members[mac] = true
		lines = append(lines, bind(mac, q.Policy))
	}
	verify := func(t state) bool {
		if !t.Writable || s.Model != t.Model || len(s.Clients) != len(t.Clients) || !slices.Equal(s.allPolicies, t.allPolicies) {
			return false
		}
		expected := s
		expected.Clients = slices.Clone(s.Clients)
		for i, c := range expected.Clients {
			n := t.client(c.Mac)
			if n == nil {
				return false
			}
			if members[c.Mac] {
				if n.Protected || n.IP != c.IP || n.Policy != q.Policy || n.AccessOp != "blockInternet" {
					return false
				}
				expected.Clients[i].Policy = q.Policy
			} else if s.accessProof(c.Mac) != t.accessProof(c.Mac) {
				return false
			}
		}
		return samePaths(expected, t, "", "")
	}
	uncertain := errors.New("Возможно частичное назначение. Обновите устройства и сверьте политики группы. Повторных команд не было.")
	err := a.apply(lines)
	after, e := readState(a, q)
	if e != nil || !verify(after) {
		return report{}, uncertain
	}
	if err != nil {
		again, e := readState(a, q)
		if e != nil || !verify(again) || again.Revision != after.Revision {
			return report{}, uncertain
		}
	}
	if a.apply([]string{"system configuration save"}) != nil {
		return report{}, errors.New("Назначения проверены, сохранение не подтверждено. Повторно обновите список.")
	}
	final, e := readState(a, q)
	if e != nil || !verify(final) {
		return report{}, uncertain
	}
	final.Message = fmt.Sprintf("Политика назначена и перечитана · устройств %d", len(lines))
	return final.report, nil
}
func exchangeHint(t link, peers []object) string {
	if !t.Enabled || t.Active || !wire.MatchString(t.ID) {
		return ""
	}
	if len(peers) == 0 {
		return "Нет сведений о пирах. Сверьте профиль и повторите опрос."
	}
	if len(peers) == 1 {
		rx, e := counter(peers[0]["rxbytes"])
		tx, f := counter(peers[0]["txbytes"])
		if e == nil && f == nil && rx == 0 && tx > 0 {
			return "Есть отправка без приёма. Проверьте адрес сервера и доступность пира. Одного снимка недостаточно для вывода об отказе."
		}
	}
	return "Нет активного пира. Сравните время обмена и счётчики при следующем опросе."
}
func conflict(s state, c config, name string) error {
	for _, l := range s.Links {
		if strings.EqualFold(l.Name, name) || strings.EqualFold(l.ID, name) {
			return errors.New("Такое имя уже есть среди настроенных туннелей. Выберите другое имя.")
		}
		if l.IP == c.IP || strings.Contains(s.blocks[l.ID], "ip address "+c.IP+" ") {
			return fmt.Errorf("Адрес занят интерфейсом %s. Выберите отдельный профиль.", l.ID)
		}
	}
	return nil
}
