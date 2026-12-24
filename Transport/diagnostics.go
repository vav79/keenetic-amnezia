package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Classify the provider's interface, independently of Internet Checker and
// the VPN selected for a client. No lookup is made outside the router.
type wanRow struct{ ID, Address, Kind string }
type wanInfo struct {
	Rows            []wanRow
	Summary, Detail string
}

func address4(raw string) (string, string) {
	ip, e := netip.ParseAddr(raw)
	if e != nil || !ip.Is4() || ip.IsUnspecified() {
		return "", "Нет данных"
	}
	a := ip.As4()
	switch {
	case ip.IsPrivate():
		return raw, "Частный"
	case a[0] == 100 && a[1] >= 64 && a[1] <= 127:
		return raw, "Диапазон CGNAT"
	case !ip.IsGlobalUnicast() || a[0] == 0 || a[0] >= 224 ||
		a[0] == 192 && a[1] == 0 && (a[2] == 0 && a[3] != 9 && a[3] != 10 || a[2] == 2) ||
		a[0] == 192 && a[1] == 88 && a[2] == 99 ||
		a[0] == 198 && (a[1] == 18 || a[1] == 19 || a[1] == 51 && a[2] == 100) ||
		a[0] == 203 && a[1] == 0 && a[2] == 113:
		return raw, "Служебный"
	default:
		return raw, "Публичный («белый»)"
	}
}
func wan4(ifaces object) *wanInfo {
	w := &wanInfo{Summary: "Нет данных", Detail: "Не удалось определить активный выход провайдера."}
	var ids []string
	for id, v := range ifaces {
		o, _ := v.(object)
		if !interfaceID.MatchString(id) || kind6(id, o) != "wan" || !(yes(o["defaultgw"]) || yes(o["global"]) && txt(o, "security-level") == "public") || !yes(o["connected"]) ||
			knownDown(o["state"]) || knownDown(o["link"]) || knownDown(o["enabled"]) || o["wireguard"] != nil ||
			txt(o, "security-level") == "private" || txt(o, "security-level") == "protected" {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var detail []string
	for _, id := range ids {
		o := ifaces[id].(object)
		raw, _ := o["address"].(string)
		ip, kind := address4(raw)
		row := wanRow{id, ip, kind}
		w.Rows = append(w.Rows, row)
		title := kind + " · " + ip
		if ip == "" {
			title = "Нет данных об IPv4"
		}
		detail = append(detail, id+" · "+title)
		if len(w.Rows) == 1 {
			w.Summary = title
		}
	}
	if len(ids) > 1 {
		w.Summary = fmt.Sprintf("Активных выходов · %d", len(ids))
	}
	if len(detail) > 0 {
		w.Detail = strings.Join(detail, "\n")
	}
	return w
}
func internetText(v any) string {
	if knownDown(v) {
		return "проверка не пройдена"
	}
	return stateText(v)
}

// Only these six authenticated GETs are allowed. Never export arbitrary RCI
// subtrees, network names or authentication material to the GUI or cache.
var auditPaths = []string{"/rci/service", "/rci/ip/http", "/rci/interface", "/rci/ip/telnet", "/rci/ip/ssh", "/rci/cloud/control2"}

// Wireless interface settings are substantially larger than the other sections.
func sectionTimeout(path string) time.Duration {
	if path == "/rci/interface" {
		return 8 * time.Second
	}
	return 3 * time.Second
}
func auditPath(p string) bool {
	for _, s := range auditPaths {
		if p == s {
			return true
		}
	}
	return false
}

var apID = regexp.MustCompile("^WifiMaster[0-9]{1,3}/AccessPoint[0-9]{1,3}$")

type securityInfo struct {
	Summary, Detail string
	Findings        int
	Partial         bool
}
type auditData map[string]object

func at(o object, path ...string) object {
	for _, k := range path {
		o, _ = o[k].(object)
	}
	return o
}
func projectAudit(path string, b []byte) object {
	var src object
	if !auditPath(path) || json.Unmarshal(b, &src) != nil || src == nil || src["error"] != nil {
		return nil
	}
	out := object{}
	keep := func(src, dst object, keys ...string) {
		for _, key := range keys {
			parts := strings.Split(key, ".")
			last := parts[len(parts)-1]
			v := at(src, parts[:len(parts)-1]...)[last]
			if !yes(v) && !knownDown(v) {
				continue
			}
			d := dst
			for _, k := range parts[:len(parts)-1] {
				if d[k] == nil {
					d[k] = object{}
				}
				d = d[k].(object)
			}
			d[last] = yes(v)
		}
	}
	switch path {
	case "/rci/service":
		keep(src, out, "http", "telnet", "ssh", "upnp", "webdav", "ftp")
		for _, id := range []string{"telnet", "upnp"} {
			if _, present := src[id]; present && out[id] == nil {
				out[id+"-malformed"] = true
			}
		}
	case "/rci/interface":
		for id := range src {
			if apID.MatchString(id) {
				m := object{}
				keep(at(src, id), m, "wps.enabled", "encryption.enable")
				if _, present := at(src, id)["wps"]; present && m["wps"] == nil {
					m["wps-malformed"] = true
				}
				out[id] = m
			}
		}
	default:
		keep(src, out, "security-level.private", "security-level.public", "security-level.protected", "ssl.enable", "lockout-policy.enable", "webdav.security-level.private", "webdav.security-level.public")
	}
	return out
}
func level(o object) string {
	l := at(o, "security-level")
	if yes(l["public"]) {
		return "public"
	}
	if yes(l["private"]) {
		return "private"
	}
	if yes(l["protected"]) {
		return "protected"
	}
	return "нет данных"
}
func (d auditData) summarize(active []string, coverage bool) *securityInfo {
	s := &securityInfo{}
	var rows []string
	add := func(name, value string, risk bool) {
		if strings.Contains(value, "нет данных") {
			s.Partial = true
		}
		if risk {
			s.Findings++
			value += " · проверить"
		}
		rows = append(rows, name+" · "+value)
	}
	svc, panel := d["/rci/service"], d["/rci/ip/http"]
	state := func(v any) string {
		if yes(v) {
			return "вкл."
		}
		if knownDown(v) {
			return "выкл."
		}
		return "нет данных"
	}
	web := level(panel)
	add("Веб-панель", web, web == "public")
	for _, test := range []struct{ name, key string }{{"HTTPS", "ssl"}, {"Защита входа", "lockout-policy"}} {
		v := at(panel, test.key)["enable"]
		add(test.name, state(v), knownDown(v))
	}
	for _, k := range []string{"telnet", "ssh", "ftp", "upnp"} {
		label := map[string]string{"telnet": "Telnet", "ssh": "SSH", "ftp": "FTP", "upnp": "UPnP"}[k]
		v := svc[k]
		// Known enabled services are positively listed. Missing entries may
		// reflect filtering by permissions, so never call absence proof of safety.
		text := state(v)
		if v == nil && yes(svc["http"]) && !yes(svc[k+"-malformed"]) {
			text = "нет в списке включённых"
		}
		scope := ""
		if k == "telnet" || k == "ssh" {
			scope = level(d["/rci/ip/"+k])
			if yes(v) {
				text += " · " + scope
			}
		}
		add(label, text, yes(v) && (k != "ssh" || scope == "public"))
	}
	dav := level(at(panel, "webdav"))
	davState := state(svc["webdav"])
	if svc["webdav"] == nil && yes(svc["http"]) {
		davState = "нет в списке включённых"
	}
	add("WebDAV", "уровень "+dav+" · служба "+davState, dav == "public" || yes(svc["webdav"]))
	cloud := level(d["/rci/cloud/control2"])
	add("Cloud Control2", "уровень "+cloud, cloud == "public")
	for _, key := range []string{"wps", "encryption"} {
		hits, missing := 0, 0
		for _, id := range active {
			row := at(d["/rci/interface"], id, key)
			v := row["enabled"]
			if key == "encryption" {
				v = row["enable"]
			}
			if !yes(v) && !knownDown(v) {
				missing++
				continue
			}
			if yes(v) == (key == "wps") {
				hits++
			}
		}
		title := "WPS включён"
		if key == "encryption" {
			title = "Wi-Fi без шифрования"
		}
		text := fmt.Sprintf("%d из %d активных точек", hits, len(active))
		if len(active) == 0 {
			text = "нет активных точек"
		}
		if missing > 0 || !coverage {
			text = fmt.Sprintf("обнаружено %d · нет данных по части точек", hits)
		}
		if key == "wps" {
			switch {
			case missing > 0 || !coverage:
				title = "WPS"
				text = fmt.Sprintf("подтверждено включение на %d · нет данных по части точек. Откройте «Проверить безопасность».", hits)
				if hits == 0 {
					s.Partial = true
					text = "краткий ответ не содержит статуса. Сверьте дату расширенного аудита."
				}
			case hits == 0 && len(active) > 0:
				title = "WPS"
				text = fmt.Sprintf("выключен на %d из %d активных точек", len(active), len(active))
			}
		}
		add(title, text, hits > 0)
	}
	s.Summary = fmt.Sprintf("Замечаний · %d", s.Findings)
	if s.Partial {
		s.Summary += " · неполные данные"
	}
	if len(d) == 0 {
		s.Summary = "Нет данных"
		s.Detail = "Нет доступа к параметрам или нет ответа."
		s.Partial = true
		return s
	}
	s.Detail = strings.Join(rows, "\n")
	return s
}
func activeAPs(ifaces object) (ids []string, complete bool) {
	complete = len(ifaces) > 0
	for id, v := range ifaces {
		if !apID.MatchString(id) {
			continue
		}
		o, _ := v.(object)
		if knownDown(o["state"]) || knownDown(o["enabled"]) {
			continue
		}
		if yes(o["state"]) || yes(o["connected"]) {
			ids = append(ids, id)
		} else {
			complete = false
		}
	}
	return
}
func (a *routerAPI) readAudit() auditData { return a.auditSections(nil) }

// Keep HTTP statuses for the on-demand review only. Never return error
// bodies, headers or URLs to a client.
func (a *routerAPI) auditSections(status map[string]int) auditData {
	d := auditData{}
	deadline := time.Now().Add(12 * time.Second)
	for _, p := range auditPaths {
		if time.Now().After(deadline) {
			break
		}
		r, b, e := a.sendOnce(p, nil)
		if status != nil {
			switch {
			case r != nil:
				status[p] = r.StatusCode
			case e == limited:
				status[p] = 429
			default:
				status[p] = 0
			}
		}
		if e != nil || r.StatusCode == 401 || r.StatusCode == 429 {
			break
		}
		if r.StatusCode == 200 {
			if m := projectAudit(p, b); m != nil {
				d[p] = m
			}
		}
		clear(b)
	}
	return d
}
