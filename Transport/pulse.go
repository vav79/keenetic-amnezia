package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Local observation pipeline shared with the Swift reader. Keys and raw logs
// never enter the timeline. A missing section is not a transition to zero.
type readingPoint struct {
	ID, Name, Tag, Status, RX, TX string
}
type frame37 struct {
	Uptime             int
	VPN, Devices       []readingPoint
	HasVPN, HasDevices bool
	Security           string
}
type pulse37 struct {
	Memory, Usage, Latest string
	Events                []string
	At                    int64
}
type meter37 struct {
	RX, TX uint64
	Tag    string
}
type memory37 struct {
	At        int64
	Uptime    int
	Meters    map[string]meter37
	Seen      []string
	FirstList bool
	Links     map[string]string
	Security  string
	Events    []string
}

func fillBytes(point *readingPoint, row object) {
	for _, pair := range [][2]string{{"rxbytes", "txbytes"}, {"rx-bytes", "tx-bytes"}} {
		x, e := counter(row[pair[0]])
		y, f := counter(row[pair[1]])
		if e == nil && f == nil {
			point.RX = fmt.Sprint(x)
			point.TX = fmt.Sprint(y)
			return
		}
	}
}
func makeFrame(s state, interfaces, hosts object) *frame37 {
	_, hostsOK := hosts["host"].([]any)
	now := &frame37{Uptime: s.Uptime, HasVPN: len(interfaces) > 0, HasDevices: hostsOK}
	for _, l := range s.Links {
		item, _ := interfaces[l.ID].(object)
		wg, _ := item["wireguard"].(object)
		peers := listOf(wg["peer"])
		p := readingPoint{ID: l.ID, Name: l.Name, Status: l.Status}
		if len(peers) == 1 {
			p.Tag = fingerprint([]string{txt(wg, "public-key"), txt(peers[0], "public-key"), l.Name})[:20]
			fillBytes(&p, peers[0])
		} else if len(peers) == 0 {
			p.Tag = fingerprint([]string{l.ID, l.Name})[:20]
			fillBytes(&p, item)
		}
		now.VPN = append(now.VPN, p)
	}
	for _, raw := range listOf(hosts["host"]) {
		p := readingPoint{ID: strings.ToLower(txt(raw, "mac")), Name: txt(raw, "name")}
		if p.Name == "" {
			p.Name = txt(raw, "hostname")
		}
		if yes(raw["active"]) {
			p.Status = "online"
		}
		fillBytes(&p, raw)
		now.Devices = append(now.Devices, p)
	}
	return now
}
func observe37(frame frame37, previous string, now time.Time) *pulse37 {
	var old memory37
	if len(previous) > 512*1024 || json.Unmarshal([]byte(previous), &old) != nil || old.At <= 0 || old.At > now.Unix() {
		old = memory37{}
	}
	next := memory37{At: now.Unix(), Uptime: frame.Uptime, Meters: map[string]meter37{}, Links: map[string]string{}, Security: old.Security, FirstList: old.FirstList}
	var news, lines []string
	seen := map[string]bool{}
	for _, id := range old.Seen {
		if macPattern.MatchString(id) && !seen[id] {
			seen[id] = true
			next.Seen = append(next.Seen, id)
		}
	}
	if frame.Security != "" {
		next.Security = fingerprint(frame.Security)
		if old.Security != "" && old.Security != next.Security {
			news = append(news, "Изменились сведения безопасности. Проверьте аудит.")
		}
	}
	known := frame.Uptime > 0 && old.Uptime > 0 && frame.Uptime >= old.Uptime && next.At > old.At &&
		abs37(int64(frame.Uptime-old.Uptime)-(next.At-old.At)) <= 90
	if old.At != 0 && next.At > old.At {
		lines = append(lines, fmt.Sprintf("Между опросами · %s", time.Duration(next.At-old.At)*time.Second))
	}
	for _, section := range []struct {
		name, prefix string
		rows         []readingPoint
		ok           bool
	}{
		{"VPN", "v/", frame.VPN, frame.HasVPN}, {"Устройства", "c/", frame.Devices, frame.HasDevices},
	} {
		lines = append(lines, "", section.name)
		vpn := section.prefix == "v/"
		if !section.ok {
			lines = append(lines, "Нет свежих данных")
			if vpn {
				next.Links = old.Links
			}
			continue
		}
		if len(section.rows) == 0 {
			lines = append(lines, "Нет записей")
		}
		sort.SliceStable(section.rows, func(i, j int) bool { return section.rows[i].ID < section.rows[j].ID })
		count := map[string]int{}
		for _, p := range section.rows {
			count[p.ID]++
		}
		for i, p := range section.rows {
			if i >= 256 {
				lines = append(lines, "Показано до 256 строк.")
				break
			}
			id := p.ID
			if id == "" || len(id) > 80 || count[id] != 1 || !plain(id, 80) {
				continue
			}
			name := deviceTitle(p.Name)
			if name == "" {
				name = id
			}
			key := section.prefix + id
			if vpn {
				if p.Status == "На связи" || p.Status == "Нет обмена" || p.Status == "Выключен" {
					next.Links[id] = p.Status
					if old.Links[id] != p.Status && (old.Links[id] != "" || p.Status == "Нет обмена") {
						news = append(news, "VPN · "+name+" · "+p.Status)
					}
				} else if old.Links[id] != "" {
					next.Links[id] = old.Links[id]
				}
			} else {
				if !macPattern.MatchString(id) || id == "00:00:00:00:00:00" {
					continue
				}
				if name != id {
					name += " · …" + id[12:]
				}
				if !seen[id] && (!old.FirstList || p.Status == "online") {
					if old.FirstList {
						news = append(news, "Новое устройство · "+name)
					}
					seen[id] = true
					next.Seen = append(next.Seen, id)
				}
			}
			rx, e := counter(p.RX)
			tx, f := counter(p.TX)
			if e != nil || f != nil {
				lines = append(lines, name+" · нет счётчиков")
				continue
			}
			next.Meters[key] = meter37{rx, tx, p.Tag}
			line := name + " · RX " + dataVolume(rx) + " · TX " + dataVolume(tx)
			if before, ok := old.Meters[key]; ok {
				if known && before.Tag == p.Tag && before.RX <= rx && before.TX <= tx {
					line += "\n  За интервал · RX " + dataVolume(rx-before.RX) + " · TX " + dataVolume(tx-before.TX)
				} else {
					line += "\n  Новая точка отсчёта"
				}
			}
			lines = append(lines, line)
		}
		if !vpn {
			next.FirstList = true
		}
	}
	if len(next.Seen) > 1024 {
		next.Seen = next.Seen[len(next.Seen)-1024:]
	}
	if len(news) > 16 {
		news = append(news[:16], fmt.Sprintf("Ещё событий · %d", len(news)-16))
	}
	for _, msg := range news {
		next.Events = append(next.Events, now.Format("02.01.2006 15:04")+" · "+msg)
	}
	next.Events = append(next.Events, old.Events...)
	if len(next.Events) > 50 {
		next.Events = next.Events[:50]
	}
	data, _ := json.Marshal(next)
	return &pulse37{Memory: string(data), Usage: strings.TrimSpace(strings.Join(lines, "\n")), Latest: strings.Join(news, "\n"), Events: next.Events, At: next.At}
}
func abs37(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}
