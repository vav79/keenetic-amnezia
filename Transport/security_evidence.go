package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

const telnetID = "telnet"
const upnpID = "upnp"

// Only an explicit empty table permits disabling UPnP. A permission error,
// a new firmware schema or a truncated response is not an empty table.
func countMappings(b []byte) int {
	var table any
	if json.Unmarshal(b, &table) != nil {
		return -1
	}
	if !okRCI(table) {
		return -1
	}
	if root, ok := table.(object); ok {
		if len(root) == 0 {
			return 0
		}
		if len(root) == 1 && root["redirect"] != nil {
			table = root["redirect"]
		}
	}
	switch rows := table.(type) {
	case []any:
		for _, raw := range rows {
			if row, ok := raw.(object); !ok || len(row) == 0 || !okRCI(row) {
				return -1
			}
		}
		return len(rows)
	case object:
		for _, raw := range rows {
			if row, ok := raw.(object); !ok || len(row) == 0 || !okRCI(row) {
				return -1
			}
		}
		if !okRCI(rows) {
			return -1
		}
		return len(rows)
	}
	return -1
}

func (a *routerAPI) mappingCount() int {
	r, b, e := a.sendOnce("/rci/show/upnp/redirect", nil)
	defer clear(b)
	if e != nil || r.StatusCode != 200 {
		return -1
	}
	return countMappings(b)
}

// Configuration text is confined to the transport. Only the states of the
// three supported controls leave this function, never the source lines.
type securityFlags map[string]bool

func (a *routerAPI) securityFlags(startup bool) securityFlags {
	if !startup {
		raw, err := a.config()
		if err != nil {
			return nil
		}
		return parseSecurityFlags(raw)
	}
	r, b, e := a.sendOnce("/ci/startup-config.txt", nil)
	defer clear(b)
	if e != nil || r.StatusCode != 200 {
		return nil
	}
	return parseSecurityFlags(string(b))
}

// On 5.x "no wps" can remove the entire wps object. Absence of the
// directive is meaningful only in a unique, complete, enabled AP block.
func parseSecurityFlags(raw string) securityFlags {
	if strings.ContainsRune(raw, 0) {
		return nil
	}
	services := map[string]bool{}
	ambiguous := map[string]bool{}
	flags := securityFlags{}
	seen := map[string]bool{}
	var id string
	var ssid, enc, up, wps, invalid, wireguard bool
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		top := line[0] != ' ' && line[0] != '\t'
		if id != "" {
			if t == "!" || t == "exit" || top {
				if ssid && enc && up && !invalid {
					flags[id] = wps
				}
				id = ""
			} else {
				switch {
				case strings.HasPrefix(t, "ssid "):
					ssid = true
				case strings.HasPrefix(t, "encryption "):
					enc = true
				case t == "up":
					up = true
				case t == "wps" || t == "wps enable":
					wps = true
				case strings.HasPrefix(t, "wps ") || t == "down" || t == "no up" || t == "no wps" && wps:
					invalid = true
				}
				continue
			}
		}
		if !top {
			continue
		}
		if name, ok := strings.CutPrefix(t, "interface "); ok {
			if wire.MatchString(name) {
				wireguard = true
			}
			if apID.MatchString(name) {
				id = name
				ssid, enc, up, wps, invalid = false, false, false, false, seen[id]
				delete(flags, id)
				seen[id] = true
			}
		}
		if name, ok := strings.CutPrefix(t, "service "); ok {
			key := strings.Fields(name)[0]
			if key != name || services[key] {
				ambiguous[key] = true
			}
			services[key] = true
		}
	}
	if !wireguard || !services["http"] || ambiguous["http"] {
		return nil
	}
	for _, key := range []string{telnetID, upnpID} {
		if !ambiguous[key] {
			flags[key] = services[key]
		}
	}
	parseScopes(raw, flags)
	return flags
}

func (s securityState) flag(id string) any {
	if id == telnetID || id == upnpID {
		return s.data["/rci/service"][id]
	}
	return at(s.data["/rci/interface"], id, "wps")["enabled"]
}
func (s securityState) setOff(id string) {
	if scopeAction(id) {
		scope := s.serviceScope(id)
		clear(scope)
		scope["private"] = true
		return
	}
	if id == telnetID || id == upnpID {
		s.data["/rci/service"][id] = false
	} else {
		at(s.data["/rci/interface"], id)["wps"] = object{"enabled": false}
	}
}
func (s securityState) controls() []string {
	return append([]string{telnetID, upnpID}, s.active...)
}

// Never normalize a malformed response. For an omitted flag require a
// separate positive read of the matching configuration section, over VPN.
func (s *securityState) corroborate(a auditRouter, q command, checkStartup bool) {
	if q.PrivateRead || s.vpn == "" || !version5.MatchString(s.os) ||
		!yes(s.data["/rci/service"]["http"]) || !yes(at(s.data["/rci/ip/http"], "ssl")["enable"]) {
		return
	}
	var running securityFlags
	loaded := false
	for _, id := range s.controls() {
		if s.flag(id) != nil {
			continue
		}
		if yes(s.data["/rci/service"][id+"-malformed"]) {
			continue
		}
		ap := at(s.data["/rci/interface"], id)
		if apID.MatchString(id) && (yes(ap["wps-malformed"]) || !yes(at(ap, "encryption")["enable"])) {
			continue
		}
		if !loaded {
			running = a.securityFlags(false)
			loaded = true
		}
		if on, ok := running[id]; ok && !on {
			s.setOff(id)
		}
	}
	if !checkStartup {
		return
	}
	var off []string
	for _, id := range s.controls() {
		if knownDown(s.flag(id)) {
			off = append(off, id)
		}
	}
	if len(off) == 0 {
		return
	}
	saved := a.securityFlags(true)
	for _, id := range off {
		on, ok := saved[id]
		if !ok {
			s.storage = "Не удалось подтвердить сохранение отключённых функций."
			return
		}
		if on {
			s.storage = "Текущие и сохранённые настройки расходятся. Проверьте конфигурацию перед сохранением."
			return
		}
	}
	s.startupScopes = saved
	s.stored = true
}

func (s securityState) checks() string {
	on, unknown := 0, 0
	for _, id := range s.active {
		if yes(s.flag(id)) {
			on++
		} else if !knownDown(s.flag(id)) {
			unknown++
		}
	}
	wps := fmt.Sprintf("WPS включён на %d из %d", on, len(s.active))
	switch {
	case !s.covered || unknown > 0:
		wps = "WPS · неполные данные"
	case len(s.active) == 0:
		wps = "WPS · нет активных точек"
	case on == 0:
		wps = fmt.Sprintf("WPS выключен на %d из %d", len(s.active), len(s.active))
	}
	state := func(id string) string {
		if yes(s.flag(id)) {
			return "вкл."
		}
		if knownDown(s.flag(id)) {
			return "выкл."
		}
		return "нет данных"
	}
	text := wps + " · Telnet " + state(telnetID) + " · UPnP " + state(upnpID)
	if yes(s.flag(upnpID)) {
		if s.mappings < 0 {
			text += " · пробросы неизвестны"
		} else {
			text += fmt.Sprintf(" · пробросов %d", s.mappings)
		}
	}
	return text
}
