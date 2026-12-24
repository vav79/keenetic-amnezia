package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const maxPortEvents = 100

type portEvent struct {
	Key, When, Device, Mapping, Proof string
	At                                int64
	Identified                        bool
}
type portHistory struct {
	ReadAt  int64 `json:",omitempty"`
	Limit   int   `json:",omitempty"`
	Events  []portEvent
	Notice  string
	Updated bool
}

// Only creation events are stored. A live table gives no evidence about
// when a rule was created. Never use poll time as the creation time.
var (
	creationLine = regexp.MustCompile(`(?i)\bupnp::(?:service|manager):\s*(?:"[^"\r\n]{0,80}":\s*)?redirect rule added:\s*(tcp|udp)\s+([a-z0-9._/-]{1,96}):([0-9]{1,5})\s*->\s*([0-9.]{7,15}):([0-9]{1,5})\.?\s*$`)
	dhcpLine     = regexp.MustCompile(`(?i)\b(?:dhcpack|ack)\s+(?:of\s+|on\s+|for\s+)?([0-9.]{7,15})\s+(?:to\s+)?((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\b`)
	sysStamp     = regexp.MustCompile(`^(?:\[[^\]\r\n]{1,30}\]\s*)?([A-Z][a-z]{2}\s+[0-9]{1,2}\s+\d\d:\d\d:\d\d)\s`)
	isoStamp     = regexp.MustCompile(`^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[-+]\d\d:\d\d)?)\s`)
)

type logTime struct {
	time.Time
	implicitYear bool
}

func portTime(s string, now time.Time) logTime {
	s = strings.TrimSpace(s)
	if t, e := time.Parse(time.RFC3339Nano, strings.Replace(s, " ", "T", 1)); e == nil {
		return logTime{Time: t}
	}
	if t, e := time.Parse("2006-01-02T15:04:05", strings.Replace(s, " ", "T", 1)); e == nil {
		return logTime{Time: t}
	}
	if t, e := time.Parse("Jan _2 15:04:05", s); e == nil {
		t = t.AddDate(now.Year(), 0, 0)
		if t.After(now.Add(48 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		return logTime{Time: t, implicitYear: true}
	}
	return logTime{}
}
func eachPortLog(raw any, now time.Time, visit func(logTime, string)) {
	// RCI may return structured entries or rendered CLI text. Preserve
	// timestamps belonging to the same entry only, irrespective of map order.
	var walk func(any, int)
	walk = func(v any, depth int) {
		if depth > 16 {
			return
		}
		switch m := v.(type) {
		case []any:
			for _, sub := range m {
				walk(sub, depth+1)
			}
		case object:
			var stamp logTime
			for _, k := range []string{"timestamp", "time", "date"} {
				stamp = portTime(txt(m, k), now)
				if !stamp.IsZero() {
					break
				}
			}
			// RCI on some firmware versions puts timestamp and ident beside a nested
			// message. Do not propagate a time into lists or other records.
			if payload, ok := m["message"].(object); ok {
				if line := txt(payload, "message"); line != "" {
					for _, k := range []string{"timestamp", "time", "date"} {
						if _, ownTime := payload[k]; ownTime {
							walk(payload, depth+1)
							return
						}
					}
					if !strings.ContainsAny(line, "\r\n") {
						visit(stamp, txt(m, "ident")+" "+line)
					}
					return
				}
			}
			for _, k := range []string{"message", "text", "msg", "output"} {
				if line := txt(m, k); line != "" {
					if !stamp.IsZero() && !strings.Contains(line, "\n") {
						visit(stamp, txt(m, "ident")+" "+line)
					} else {
						walk(line, depth+1)
					}
					return
				}
			}
			for _, sub := range m {
				walk(sub, depth+1)
			}
		case string:
			for _, l := range strings.Split(m, "\n") {
				l = strings.TrimSpace(l)
				if len(l) == 0 || len(l) > 4096 {
					continue
				}
				var t logTime
				if p := sysStamp.FindStringSubmatch(l); p != nil {
					t = portTime(p[1], now)
				} else if p := isoStamp.FindStringSubmatch(l); p != nil {
					t = portTime(p[1], now)
				}
				visit(t, l)
			}
		}
	}
	walk(raw, 0)
}

func deviceTitle(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" _-.()#'", r) {
			b.WriteRune(r)
		}
		if b.Len() >= 90 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func buildPortHistory(raw any, hosts object, previous []portEvent, now time.Time) *portHistory {
	type lease struct {
		at  int64
		mac string
	}
	type creation struct {
		t              logTime
		proto, wan, ip string
		from, to       int
	}
	leases := map[string][]lease{}
	names := map[string]string{}
	for _, host := range listOf(hosts["host"]) {
		mac := strings.ToLower(txt(host, "mac"))
		if !macPattern.MatchString(mac) {
			continue
		}
		label := deviceTitle(txt(host, "name"))
		if label == "" {
			label = deviceTitle(txt(host, "hostname"))
		}
		if other, found := names[mac]; found && other != label {
			label = ""
		}
		names[mac] = label
	}
	var rows []creation
	timed, skipped := 0, 0
	eachPortLog(raw, now, func(stamp logTime, line string) {
		if len(line) > 4096 {
			return
		}
		lower := strings.ToLower(line)
		valid := !stamp.IsZero() && stamp.Year() >= 2000 && !stamp.After(now.Add(48*time.Hour))
		if valid {
			timed++
		}
		if strings.Contains(lower, "dhcp") && valid {
			if p := dhcpLine.FindStringSubmatch(line); p != nil {
				leases[p[1]] = append(leases[p[1]], lease{stamp.Unix(), strings.ToLower(p[2])})
			}
		}
		if !strings.Contains(lower, "upnp") || !strings.Contains(lower, "redirect rule added") {
			return
		}
		p := creationLine.FindStringSubmatch(line)
		if !valid || p == nil {
			skipped++
			return
		}
		from, _ := strconv.Atoi(p[3])
		to, _ := strconv.Atoi(p[5])
		addr, err := netip.ParseAddr(p[4])
		if err != nil || !addr.Is4() || !addr.IsPrivate() || from < 1 || from > 65535 || to < 1 || to > 65535 {
			skipped++
			return
		}
		rows = append(rows, creation{stamp, strings.ToUpper(p[1]), p[2], p[4], from, to})
	})
	for ip := range leases {
		sort.Slice(leases[ip], func(i, j int) bool { return leases[ip][i].at < leases[ip][j].at })
	}
	index := map[string]portEvent{}
	for _, e := range previous {
		if len(index) >= maxPortEvents {
			break
		}
		if len(e.Key) == 64 && e.At > 0 && len(e.When) <= 80 && len(e.Device) <= 160 && len(e.Mapping) <= 100 && len(e.Proof) <= 160 {
			index[e.Key] = e
		}
	}
	out := &portHistory{Events: []portEvent{}, Updated: timed > 0}
	if out.Updated {
		out.ReadAt = now.Unix()
	}
	added := map[string]bool{}
	for _, row := range rows {
		at := row.t.Unix()
		e := portEvent{At: at, When: row.t.Format("02.01.2006 15:04:05"), Device: "Устройство не определено", Proof: "Нет подтверждения DHCP"}
		if row.t.implicitYear {
			e.When += " · год оценочный"
		}
		e.Mapping = fmt.Sprintf("%s %d → %s:%d", row.proto, row.from, row.ip, row.to)
		e.Key = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s", at, row.wan, e.Mapping))))
		// A current occupant of an address is not proof of a historical lease.
		// Use only an unambiguous DHCP ACK in the preceding five minutes.
		list := leases[row.ip]
		last := sort.Search(len(list), func(i int) bool { return list[i].at > at }) - 1
		if last >= 0 && at-list[last].at <= 300 {
			mac := list[last].mac
			for i := last - 1; i >= 0 && list[i].at == list[last].at; i-- {
				if list[i].mac != mac {
					mac = ""
					break
				}
			}
			if mac != "" && mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff" {
				e.Device = names[mac]
				if e.Device == "" {
					e.Device = "Устройство"
				}
				e.Device += " · …" + strings.ToUpper(mac[len(mac)-5:])
				e.Proof = "По журналу DHCP"
				e.Identified = true
			}
		}
		old, known := index[e.Key]
		if !known {
			added[e.Key] = true
		}
		if !known || (!old.Identified && e.Identified) || (old.Identified && e.Identified && strings.HasPrefix(old.Device, "Устройство · …") && !strings.HasPrefix(e.Device, "Устройство · …")) {
			index[e.Key] = e
		}
	}
	for _, e := range index {
		out.Events = append(out.Events, e)
	}
	sort.Slice(out.Events, func(i, j int) bool {
		a, b := out.Events[i], out.Events[j]
		if a.At == b.At {
			return a.Key < b.Key
		}
		return a.At > b.At
	})
	if len(out.Events) > maxPortEvents {
		out.Events = out.Events[:maxPortEvents]
	}
	fresh := 0
	for _, e := range out.Events {
		if added[e.Key] {
			fresh++
		}
	}
	switch {
	case !out.Updated:
		out.Notice = "Журнал недоступен или формат времени неизвестен. Показаны сохранённые события."
	case len(rows) == 0:
		out.Notice = "В прочитанной части журнала нет подтверждённых созданий пробросов."
	default:
		out.Notice = fmt.Sprintf("Новых событий · %d. В истории · %d.", fresh, len(out.Events))
	}
	if skipped > 0 {
		out.Notice += fmt.Sprintf(" Не удалось разобрать · %d.", skipped)
	}
	return out
}

// The second result permits only a different-sized log query on a local
// deadline or unsupported command. Never reconnect, repeat login or write.
func (a *routerAPI) readPortLog(cmd string) (lines []any, resize bool) {
	r, b, e := a.sendOnce("/rci/", []object{{"parse": cmd}})
	defer clear(b)
	if e != nil {
		return nil, errors.Is(e, requestTimedOut)
	}
	if r.StatusCode != 200 {
		return nil, r.StatusCode == 400
	}
	if json.Unmarshal(b, &lines) != nil || len(lines) != 1 {
		return nil, false
	}
	if !okRCI(lines) {
		return nil, true
	}
	return lines, false
}

func (a *routerAPI) portHistory(previous []portEvent, elapsed time.Duration) *portHistory {
	// Resolve names only after the log reads. A current IP alone never
	// identifies a historic device. Do not query hosts after a denied read.
	finish := func(lines []any, h *portHistory, limit int, allowHosts bool) *portHistory {
		for _, event := range h.Events {
			if allowHosts && event.Identified && strings.HasPrefix(event.Device, "Устройство · …") {
				r, b, e := a.sendOnce("/rci/show/ip/hotspot", nil)
				var hosts object
				if e == nil && r.StatusCode == 200 && json.Unmarshal(b, &hosts) == nil {
					h = buildPortHistory(lines, hosts, previous, time.Now())
				}
				clear(b)
				break
			}
		}
		if limit > 0 {
			h.Limit = limit
			h.Notice = fmt.Sprintf("Сокращённая выборка до %d последних записей. ", limit) + h.Notice
		}
		return h
	}
	// Keep a small sample when the preceding audit already consumed half
	// a request deadline. Never commit partial JSON or retry a denied read.
	var small []any
	var limited *portHistory
	if elapsed >= 6*time.Second {
		var resize bool
		small, resize = a.readPortLog("show log 100 once")
		if small == nil && !resize {
			return buildPortHistory(nil, nil, previous, time.Now())
		}
		if small != nil {
			h := buildPortHistory(small, nil, previous, time.Now())
			if h.Updated {
				limited = h
			}
		}
	}
	// The larger read may contain a DHCP lease missing from the small
	// sample. Merge before de-duplication, using a single clock and host table.
	for i, cmd := range []string{"show log 3000 once", "show log 500 once"} {
		lines, resize := a.readPortLog(cmd)
		if lines == nil {
			if limited != nil {
				return finish(small, limited, 100, resize)
			}
			if resize && i == 0 {
				continue
			}
			break
		}
		now := time.Now()
		h := buildPortHistory(lines, nil, previous, now)
		if !h.Updated {
			break
		}
		if limited != nil {
			lines = append(lines, small...)
			h = buildPortHistory(lines, nil, previous, now)
		}
		if i > 0 {
			return finish(lines, h, 500, true)
		}
		return finish(lines, h, 0, true)
	}
	if limited != nil {
		return finish(small, limited, 100, false)
	}
	return buildPortHistory(nil, nil, previous, time.Now())
}
