package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Daily permitted interval in the router's clock. A shared, manually edited
// or unrecognised schedule must never be replaced or removed by this client.
var intervalRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])$`)

func windowName(mac, interval string) string { return "DS" + fingerprint([]string{mac, interval})[:12] }
func windowLines(mac, interval string) []string {
	v := intervalRE.FindStringSubmatch(interval)
	if v == nil || interval[:5] == interval[6:] {
		return nil
	}
	k := "schedule " + windowName(mac, interval) + " action "
	return []string{k + "start " + v[2] + " " + v[1] + " *", k + "stop " + v[4] + " " + v[3] + " *"}
}

func ownWindow(cfg, mac, key string, attached bool) string {
	if !strings.HasPrefix(key, "DS") || len(key) != 14 {
		return ""
	}
	refs := 1
	if attached {
		refs++
	}
	if strings.Count(strings.ToLower(cfg), strings.ToLower(key)) != refs {
		return ""
	}
	times := map[string]string{}
	inside := false
	for _, line := range strings.Split(cfg, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if !inside {
			inside = len(f) == 2 && f[0] == "schedule" && f[1] == key
			continue
		}
		if f[0] == "!" || f[0] == "exit" {
			break
		}
		if len(f) != 5 || f[0] != "action" || (f[1] != "start" && f[1] != "stop") || times[f[1]] != "" || (f[4] != "*" && f[4] != "0,1,2,3,4,5,6") {
			return ""
		}
		m, e := strconv.ParseUint(f[2], 10, 8)
		h, err := strconv.ParseUint(f[3], 10, 8)
		if e != nil || err != nil || m > 59 || h > 23 {
			return ""
		}
		times[f[1]] = fmt.Sprintf("%02d:%02d", h, m)
	}
	w := times["start"] + "-" + times["stop"]
	if windowLines(mac, w) == nil || key != windowName(mac, w) {
		return ""
	}
	return w
}
func (s state) eligibleWindow(c clientRow, q command, h object, r hostRule) bool {
	return !r.invalid && r.mode != "deny" && c.Active && !c.Protected && r.identity != "" &&
		c.Policy == r.policy && !c.Mesh && q.safeClient(c) && q.AccessRecords[c.Mac] == "" &&
		len(s.gateways) > 0 && s.lookup(s.managementID) != nil && s.lookup(s.managementID).Active &&
		s.receipt(q, c, r.mode, c.Policy) != "" && (txt(h, "schedule") == "" || txt(h, "schedule") == r.schedule)
}

var windowUnknown = errors.New("Изменение расписания не подтверждено. Проверьте расписание и политику в панели. Повторных команд не было.")

func changeWindow(a api, s state, q command) (report, error) {
	c := s.client(q.Mac)
	if c == nil || !s.Writable || !c.CanSchedule || c.IP != q.ExpectedIP || c.Protected || !macPattern.MatchString(c.Mac) {
		return report{}, accessConflict
	}
	removing := q.Op == "clearSchedule"
	if removing != (c.Window != "") || removing && q.Name != c.Window {
		return report{}, stale
	}
	actions := windowLines(c.Mac, q.Name)
	if len(actions) != 2 {
		return report{}, errors.New("Укажите два разных времени в формате 08:00-21:30.")
	}
	key := windowName(c.Mac, q.Name)
	rule := s.access.rule(c.Mac)
	if !removing && strings.Contains(strings.ToLower(s.cfg), strings.ToLower(key)) {
		return report{}, stale
	}
	if removing && (rule.schedule != key || ownWindow(s.cfg, c.Mac, key, true) != q.Name) {
		return report{}, stale
	}
	// Each stage checks the attachment, policy, other clients and management
	// path before issuing the next command. Never repeat an ambiguous write.
	verify := func(lines []string, defined, attached bool) (state, error) {
		_ = a.apply(lines)
		next, e := readState(a, q)
		if e != nil || !s.sameNeighbors(next, c.Mac) || next.Model != s.Model || !next.protectedFound {
			return state{}, windowUnknown
		}
		row := next.client(c.Mac)
		r := next.access.rule(c.Mac)
		if row == nil || row.IP != c.IP || row.Name != c.Name || row.Policy != c.Policy || r.mode != rule.mode || r.identity != rule.identity || r.invalid || r.policy != rule.policy || r.schedule != map[bool]string{true: key}[attached] || s.blocks[c.Policy] != next.blocks[c.Policy] {
			return state{}, windowUnknown
		}
		if defined && ownWindow(next.cfg, c.Mac, key, attached) != q.Name || !defined && strings.Contains(strings.ToLower(next.cfg), strings.ToLower(key)) {
			return state{}, windowUnknown
		}
		if !attached && defined && !removing && (!row.CanSchedule || !row.Active || row.Protected || next.Revision != s.Revision) {
			return state{}, windowUnknown
		}
		return next, nil
	}
	cmd := "ip hotspot host " + c.Mac + " schedule"
	var next state
	var e error
	if removing {
		if _, e = verify([]string{"no " + cmd}, true, false); e != nil {
			return report{}, e
		}
		next, e = verify([]string{"no schedule " + key}, false, false)
	} else {
		if _, e = verify(actions, true, false); e != nil {
			return report{}, e
		}
		next, e = verify([]string{cmd + " " + key}, true, true)
	}
	if e != nil {
		return report{}, e
	}
	if a.apply([]string{"system configuration save"}) != nil {
		return report{}, errors.New("Расписание изменено, сохранение не подтверждено. Повторите опрос.")
	}
	next.Message = "Расписание сохранено · " + q.Name + " ежедневно по часам роутера. Политика сохранена."
	if removing {
		next.Message = "Расписание снято. Политика сохранена."
	}
	return next.report, nil
}
