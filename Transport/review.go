package main

import (
	"fmt"
	"strings"
	"time"
)

// IDs are constants, never interpolated from UI input into device commands.
const privateDAV = "private-webdav"
const privateCloud = "private-cloud"

func scopeAction(id string) bool { return id == privateDAV || id == privateCloud }
func (s securityState) serviceScope(id string) object {
	if id == privateDAV {
		return at(s.data["/rci/ip/http"], "webdav", "security-level")
	}
	if id == privateCloud {
		return at(s.data["/rci/cloud/control2"], "security-level")
	}
	return nil
}
func (s securityState) canRestrict(id string) bool {
	scope := s.serviceScope(id)
	return len(scope) == 1 && yes(scope["public"]) && s.startupScopes[id+"-public"] && s.stored && s.vpn != "" &&
		level(s.data["/rci/ip/http"]) == "private" && !s.dataMalformed() && version5.MatchString(s.os)
}
func (s securityState) dataMalformed() bool {
	panel := s.data["/rci/ip/http"]
	return len(at(panel, "security-level")) != 1 || !yes(at(panel, "lockout-policy")["enable"])
}

// Require a positive saved directive. Defaults and missing sections never
// constitute evidence that a newly applied restriction was persisted.
func scopeSaved(a auditRouter, id string) bool {
	f, ok := a.securityFlags(true)[id]
	return ok && f
}
func parseScopes(raw string, flags securityFlags) {
	seen := map[string]bool{}
	prefix := ""
	web := false
	for _, line := range strings.Split(raw, "\n") {
		v := strings.TrimSpace(line)
		if v == "" {
			continue
		}
		top := line[0] != ' ' && line[0] != '\t'
		if top || v == "!" || v == "exit" {
			prefix = ""
			web = false
		}
		if top && (v == "ip http webdav" || v == "cloud control2" || v == "ip http") {
			prefix = v
			continue
		}
		if !top && prefix == "ip http" && v == "webdav" {
			web = true
			continue
		}
		if !top && prefix != "" {
			p := prefix
			if web {
				p += " webdav"
			}
			v = p + " " + v
		}
		for id, pat := range map[string]string{privateDAV: "ip http webdav security-level ", privateCloud: "cloud control2 security-level "} {
			if strings.HasPrefix(v, pat) || strings.HasPrefix(v, "no "+pat) {
				flags[id+"-public"] = !seen[id] && v == pat+"public"
				flags[id] = !seen[id] && v == pat+"private"
				seen[id] = true
			}
		}
	}
}

type visitAudit struct {
	At                        int64
	Head, Body, Checks, Grade string
}

func auditRecord(s securityState, p *securityPlan, info *securityInfo) *visitAudit {
	var high, caution, review []string
	panel, svc := s.data["/rci/ip/http"], s.data["/rci/service"]
	if level(panel) == "public" {
		high = append(high, "Веб-панель разрешена извне")
	}
	if knownDown(at(panel, "ssl")["enable"]) {
		high = append(high, "HTTPS отключён")
	}
	if knownDown(at(panel, "lockout-policy")["enable"]) {
		high = append(high, "Нет защиты от повторных попыток")
	}
	for _, id := range s.active {
		ap := at(s.data["/rci/interface"], id)
		if knownDown(at(ap, "encryption")["enable"]) {
			high = append(high, "Wi-Fi без шифрования · "+id)
		}
		if yes(s.flag(id)) {
			caution = append(caution, "Включён WPS · "+id)
		}
	}
	if yes(svc["ssh"]) && level(s.data["/rci/ip/ssh"]) == "public" {
		high = append(high, "Разрешён внешний SSH")
	}
	for _, k := range []string{"telnet", "ftp"} {
		if yes(svc[k]) {
			if level(s.data["/rci/ip/"+k]) == "public" {
				high = append(high, "Внешний доступ · "+k)
			} else {
				caution = append(caution, "Включён "+k)
			}
		}
	}
	if yes(svc["webdav"]) && level(at(panel, "webdav")) == "public" {
		high = append(high, "WebDAV включён с уровнем public")
	} else if level(at(panel, "webdav")) == "public" {
		review = append(review, "WebDAV · public, работа службы не подтверждена")
	} else if yes(svc["webdav"]) {
		review = append(review, "WebDAV включён")
	}
	if level(s.data["/rci/cloud/control2"]) == "public" {
		review = append(review, "Cloud Control2 · public, проверьте привязки")
	}
	if yes(svc["upnp"]) {
		if s.mappings > 0 {
			caution = append(caution, fmt.Sprintf("UPnP · активных пробросов %d", s.mappings))
		} else {
			review = append(review, "Включён UPnP")
		}
	}
	if info.Partial {
		review = append(review, "Часть параметров недоступна")
	}
	_, ssh := s.missingSections()
	if ssh {
		review = append(review, "Нет данных · раздел SSH недоступен")
	}
	if !s.covered {
		review = append(review, "Нет полной информации о точках Wi-Fi")
	}
	if s.tokens < 0 {
		review = append(review, "Не удалось проверить токены")
	}
	if s.storage != "" {
		review = append(review, s.storage)
	}
	grade := "Нет замечаний по доступным данным"
	var lines []string
	for _, g := range []struct {
		name string
		v    []string
	}{{"Высокий риск", high}, {"Внимание", caution}, {"Проверить", review}} {
		if len(g.v) > 0 {
			if len(lines) == 0 {
				grade = g.name
			}
			lines = append(lines, g.name+" · "+strings.Join(g.v, " • "))
		}
	}
	head := fmt.Sprintf("%s · всего %d", grade, len(high)+len(caution)+len(review))
	if len(lines) == 0 {
		head = grade
	}
	body := strings.Join(lines, "\n")
	return &visitAudit{At: time.Now().Unix(), Head: head, Body: strings.TrimSpace(body + "\n" + info.Detail + "\n" + p.Tokens + "\n" + p.Storage), Checks: p.Checks, Grade: grade}
}
