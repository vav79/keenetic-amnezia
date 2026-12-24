package main

import (
	"errors"
	"fmt"
	"time"
)

// A restart is a short runtime action, never a persistent configuration edit.
// Only expose it on an enabled, confirmed offline, single-peer data tunnel.
func (s state) recoveryHint(t link) (bool, string) {
	if !t.Enabled || t.Active || t.Status != "Нет обмена" {
		return false, ""
	}
	if !wire.MatchString(t.ID) || !s.Writable || t.Protected || s.managementID == t.ID || s.managementID == "" || singlePeer(s.blocks[t.ID]) == "" {
		return false, "Перезапуск недоступен для этого подключения."
	}
	management := s.lookup(s.managementID)
	if management == nil || !management.Active || !management.Enabled || len(s.gateways) == 0 {
		return false, "Проверьте канал управления и основной маршрут."
	}
	t.Enabled = false
	for i := range s.Links {
		if s.Links[i].ID == t.ID {
			other := append([]link(nil), s.Links...)
			other[i] = t
			s.Links = other
			break
		}
	}
	if reason := s.startBlock(t); reason != "" {
		return false, reason
	}
	n := 0
	for _, c := range s.Clients {
		if usesInterface(s.blocks[c.Policy], t.ID) {
			n++
		}
	}
	return true, fmt.Sprintf("Нет обмена. По явным политикам зависят устройств · %d. Перезапуск может прервать связь. Повторно проверьте доступность пира.", n)
}
func recoverVPN(a api, s state, q command) (report, error) {
	t := s.lookup(q.ID)
	if t == nil || !t.CanRecover || !q.Confirm || !s.Writable || t.Protected || !wire.MatchString(q.ID) || s.managementID == q.ID {
		return report{}, blocked
	}
	// Re-check independently just before sending the pair. Online status is
	// deliberately excluded from the general revision, so also check CanRecover.
	before, e := readState(a, q)
	if e != nil {
		return report{}, e
	}
	current := before.lookup(q.ID)
	if before.Revision != s.Revision || current == nil || !current.CanRecover || before.managementID != s.managementID || s.blocks[q.ID] != before.blocks[q.ID] {
		return report{}, stale
	}
	prefix := "interface " + q.ID + " "
	err := a.apply([]string{prefix + "down", prefix + "up"})
	uncertain := errors.New("Перезапуск не подтверждён. Команды не повторялись. Проверьте состояние туннеля.")
	for i := 0; i < 2; i++ {
		if i > 0 {
			if _, real := a.(*routerAPI); real {
				time.Sleep(1800 * time.Millisecond)
			}
		}
		after, e := readState(a, q)
		if e != nil {
			continue
		}
		v := after.lookup(q.ID)
		if v == nil || v.Protected || !after.protectedFound || s.managementID != after.managementID {
			return report{}, uncertain
		}
		if !v.Enabled {
			return report{}, errors.New("Туннель остался выключенным. Обновите список и проверьте параметры перед включением.")
		}
		if after.Revision != s.Revision || before.blocks[q.ID] != after.blocks[q.ID] || !s.sameNeighbors(after, "") {
			return report{}, uncertain
		}
		if v.Active && v.Status == "На связи" {
			after.Message = "После проверки пир на связи. Конфигурация не сохранялась."
			return after.report, nil
		}
		if i == 1 && err == nil {
			after.Message = "Команды приняты. Туннель включён, обмен с пиром пока не подтверждён. Повторите опрос."
			return after.report, nil
		}
	}
	return report{}, uncertain
}
