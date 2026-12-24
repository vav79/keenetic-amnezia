package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// UI selection is restricted to freshly verified AP IDs and fixed service
// IDs. Labels and effects are for display only, never parsed as commands.
type securityPlan struct {
	Issued                                 int64
	Access, Tokens, Limit, Checks, Storage string
	Advice, Actions                        []string
	Labels, Effects                        map[string]string
}

type auditRouter interface {
	api
	auditSections(map[string]int) auditData
	mappingCount() int
	securityFlags(bool) securityFlags
	tokenCount() int
	reconnect() error
	verifiedPin() string
}

func (a *routerAPI) verifiedPin() string { return a.pin }

func countTokens(b []byte) int {
	// Unknown firmware shapes and permission errors are not an empty list.
	var entries map[string]json.RawMessage
	if json.Unmarshal(b, &entries) != nil || entries == nil {
		return -1
	}
	for _, raw := range entries {
		var row struct {
			ID *int64 `json:"id"`
		}
		if json.Unmarshal(raw, &row) != nil || row.ID == nil || *row.ID < 0 {
			return -1
		}
	}
	return len(entries)
}
func (a *routerAPI) tokenCount() int {
	r, b, e := a.sendOnce("/rci/show/authentication/token", nil)
	if e != nil || r.StatusCode != 200 {
		return -1
	}
	defer clear(b)
	return countTokens(b)
}

func securityRequest(q command) error {
	if q.Model == "" || (q.Pin == "" && (q.Profile == nil || len(q.Profile.TLSPin) == 0)) || q.Host == "" || q.Router == "" {
		return blocked
	}
	if q.Op == "securityAudit" {
		if q.Confirm || len(q.Selected) != 0 || q.Revision != "" || q.Issued != 0 {
			return blocked
		}
		return nil
	}
	if q.Op != "applySecurity" || q.PrivateRead || q.Profile == nil && q.Management == "" || !q.Confirm || len(q.Revision) != 64 || len(q.Selected) == 0 || len(q.Selected) > 32 {
		return blocked
	}
	if q.Issued <= 0 || q.Issued > time.Now().Unix() || time.Now().Unix()-q.Issued > 300 {
		return stale
	}
	seen := map[string]bool{}
	for _, id := range q.Selected {
		if (!apID.MatchString(id) && id != telnetID && id != upnpID && !scopeAction(id)) || seen[id] {
			return blocked
		}
		seen[id] = true
	}
	return nil
}

type securityState struct {
	model, os, pin, vpn string
	active              []string
	covered             bool
	data                auditData
	status              map[string]int
	tokens, mappings    int
	startupScopes       securityFlags
	stored              bool
	storage             string
}

func inspectSecurity(a auditRouter, q command) (securityState, error) {
	return readSecurity(a, q, true)
}

func readSecurity(a auditRouter, q command, checkStartup bool) (securityState, error) {
	s := securityState{mappings: -1}
	v, err := a.get("version")
	if err != nil {
		return s, err
	}
	s.model = txt(v, "model")
	if s.model == "" {
		s.model = txt(v, "device")
	}
	s.os = txt(v, "title")
	if s.os == "" {
		s.os = txt(v, "release")
	}
	if s.model != q.Model || s.model == "" || s.os == "" {
		return s, errors.New("Не удалось подтвердить модель и версию роутера.")
	}
	rows, err := a.get("interface")
	if err != nil {
		return s, err
	}
	s.active, s.covered = activeAPs(rows)
	sort.Strings(s.active)
	for id, v := range rows {
		iface, ok := v.(object)
		if !ok || !wire.MatchString(id) || txt(iface, "address") != q.Router {
			continue
		}
		if s.vpn != "" || knownDown(iface["state"]) || knownDown(iface["connected"]) {
			return s, blocked
		}
		if yes(iface["state"]) || yes(iface["connected"]) {
			s.vpn = id
		}
	}
	s.status = map[string]int{}
	s.data = a.auditSections(s.status)
	if len(s.data) == 0 {
		return s, errors.New("Не удалось прочитать параметры защиты. Повторите проверку объекта.")
	}
	s.tokens = a.tokenCount()
	s.pin = a.verifiedPin()
	if s.pin == "" || q.Pin != "" && s.pin != q.Pin {
		return s, pinError
	}
	s.corroborate(a, q, checkStartup)
	if yes(s.flag(upnpID)) {
		s.mappings = a.mappingCount()
	}
	return s, nil
}

func (s securityState) revision(q command, issued int64) string {
	data, _ := json.Marshal([]any{"security-v2", issued, q.Host, q.Router, s.pin, s.model, s.os, s.vpn, q.PrivateRead, q.Token != "", q.User, s.covered, s.active, s.data, s.status, s.tokens, s.mappings == 0})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// A missing configuration endpoint is distinct from a failed HTTPS session.
// Only SSH scope is optional on firmware that returns 404 for this component,
// if the router has supplied the service inventory and SSH is not listed as on.
// Never infer that SSH is unreachable. The status participates in the revision.
func (s securityState) missingSections() (missing []string, optionalSSH bool) {
	names := map[string]string{"/rci/service": "службы", "/rci/ip/http": "панель", "/rci/interface": "Wi-Fi", "/rci/ip/telnet": "Telnet", "/rci/ip/ssh": "SSH", "/rci/cloud/control2": "Cloud Control2"}
	for _, path := range auditPaths {
		if s.data[path] != nil {
			continue
		}
		code, asked := s.status[path]
		svc := s.data["/rci/service"]
		if path == "/rci/ip/ssh" && code == 404 && yes(svc["http"]) && !yes(svc["ssh"]) && s.status["/rci/service"] == 200 {
			optionalSSH = true
			continue
		}
		why := "нет ответа"
		switch {
		case !asked:
			why = "опрос прерван"
		case code == 200:
			why = "неизвестный формат"
		case code > 0:
			why = fmt.Sprintf("HTTP %d", code)
		}
		missing = append(missing, names[path]+" ("+why+")")
	}
	return
}

func (s securityState) plan(q command, issued int64) report {
	p := &securityPlan{Issued: issued, Actions: []string{}, Advice: []string{},
		Access: "HTTPS и ключ панели проверены", Checks: s.checks(), Storage: s.storage,
		Labels: map[string]string{}, Effects: map[string]string{}}
	if s.stored {
		p.Storage = "Отключение подтверждено в загрузочной конфигурации."
	}
	offer := func(id, label, effect string) {
		p.Actions = append(p.Actions, id)
		p.Labels[id] = label
		p.Effects[id] = effect
	}
	info := s.data.summarize(s.active, s.covered)
	panel, svc := s.data["/rci/ip/http"], s.data["/rci/service"]
	advice := func(v string) { p.Advice = append(p.Advice, v) }
	if q.PrivateRead {
		p.Access += " · частная сеть"
	} else {
		p.Access += " · VPN управления"
	}
	if q.Token != "" {
		p.Access += " · вход по токену"
	} else {
		p.Access += " · вход по паролю"
	}
	if s.tokens < 0 {
		p.Tokens = "Список токенов недоступен"
		info.Partial = true
		advice("Токены. Проверьте раздел «Пользователи и доступ» с правами администратора. Число выданных токенов неизвестно.")
	} else {
		p.Tokens = fmt.Sprintf("Выдано токенов · %d", s.tokens)
		if s.tokens > 0 {
			advice("Токены. Сверьте владельцев и последнее использование. Отзывайте ненужные токены только после проверки другого входа для каждого клиента.")
		}
	}
	if level(panel) == "public" {
		advice("Панель. Проверьте возможность входа из интернета. Ограничивайте её только после отдельной проверки локального входа и VPN.")
	}
	if knownDown(at(panel, "ssl")["enable"]) {
		advice("HTTPS. Сверьте режим веб-панели и сертификат. Проверьте локальный вход по HTTPS до ограничения HTTP.")
	}
	if knownDown(at(panel, "lockout-policy")["enable"]) {
		advice("Защита входа. Рассмотрите ограничение неудачных попыток после проверки автовхода на всех клиентах.")
	}
	if yes(svc["telnet"]) {
		advice("Telnet передаёт данные без шифрования. Проверьте, используют ли его сценарии управления. Убедитесь, что у вас есть другой способ входа.")
	}
	if yes(svc["ssh"]) && level(s.data["/rci/ip/ssh"]) == "public" {
		advice("SSH. Проверьте разрешения со стороны интернета. Сначала подтвердите доступ через VPN.")
	}
	if yes(svc["ftp"]) {
		advice("FTP. Проверьте, используют ли службу сетевые диски. Для передачи файлов выбирайте защищённый протокол.")
	}
	if yes(svc["upnp"]) {
		switch {
		case s.mappings < 0:
			advice("UPnP. Таблица пробросов недоступна или её формат неизвестен. Отключение заблокировано.")
		case s.mappings > 0:
			advice("UPnP. Есть активные пробросы. Отключение заблокировано. Проверьте, какие устройства их используют.")
		default:
			advice("UPnP. Сейчас пробросов нет. Проверьте, нужны ли они игровым приставкам и другим устройствам, когда те в сети.")
		}
	}
	if yes(svc["webdav"]) || level(at(panel, "webdav")) == "public" {
		if yes(svc["webdav"]) {
			advice("WebDAV. Проверьте, кому нужен доступ к дискам и разрешён ли доступ из интернета.")
		} else {
			advice("WebDAV. Задан уровень public. Работа службы не подтверждена. Перед включением ограничьте доступ к дискам.")
		}
	}
	if level(s.data["/rci/cloud/control2"]) == "public" {
		advice("Cloud Control2. Проверьте привязки облачных приложений. Уровень public сам по себе не подтверждает доступ к панели извне.")
	}
	activeWPS := 0
	for _, id := range s.active {
		ap := at(s.data["/rci/interface"], id)
		enc := at(ap, "encryption")["enable"]
		wps := at(ap, "wps")["enabled"]
		if knownDown(enc) {
			advice(id + " · Wi-Fi без шифрования. Согласуйте переход на WPA2 или WPA3 с владельцами устройств.")
		}
		if yes(wps) {
			activeWPS++
			if yes(enc) {
				offer(id, "Отключить WPS · "+id, "Кнопка и PIN WPS станут недоступны. Подготовьте пароль Wi-Fi. Возможен краткий перерыв связи.")
			}
		}
	}
	wpsChoices := len(p.Actions)
	if yes(svc[telnetID]) {
		offer(telnetID, "Отключить Telnet", "Вход и сценарии через Telnet перестанут работать. Убедитесь, что доступ по HTTPS через VPN вам подходит.")
	}
	if yes(svc[upnpID]) && s.mappings == 0 {
		offer(upnpID, "Отключить UPnP", "Автоматический проброс портов прекратится. Это может повлиять на игры, звонки и домашние устройства.")
	}
	if q.Token == "" && s.canRestrict(privateDAV) {
		offer(privateDAV, "Ограничить WebDAV частной сетью", "Внешний доступ к файлам WebDAV прекратится. Служба не включается. Проверьте зависимые приложения.")
	}
	if q.Token == "" && s.canRestrict(privateCloud) {
		offer(privateCloud, "Ограничить Cloud Control2 частной сетью", "Мобильное приложение производителя может потерять удалённый доступ. Проверьте локальный вход. Настройки панели и VPN сохраняются.")
	}
	missing, optionalSSH := s.missingSections()
	if optionalSSH {
		info.Summary += " · Раздел SSH недоступен (404)"
		info.Detail += "\nSSH · служба не указана среди включённых. Роутер не предоставил раздел настроек SSH (HTTP 404)."
	}
	if len(missing) > 0 {
		info.Partial = true
	}
	switch {
	case q.PrivateRead || q.Profile == nil && q.Management == "":
		p.Limit = "Только просмотр. Для изменений выберите VPN управления."
	case !version5.MatchString(s.os) || s.vpn == "":
		p.Limit = "Только просмотр. Не подтверждены ОС 5.x и интерфейс VPN управления."
	case len(missing) > 0:
		p.Limit = "Нет данных по разделам — " + strings.Join(missing, ", ") + ". Изменения заблокированы."
	case s.tokens < 0:
		p.Limit = "Нет данных о токенах. Изменения заблокированы."
	case !yes(at(panel, "ssl")["enable"]) || !yes(svc["http"]):
		p.Limit = "Не подтверждены параметры веб-службы и HTTPS в настройках роутера."
	case s.storage != "":
		p.Limit = "До сверки сохранённых настроек изменения заблокированы."
	case s.flag(telnetID) == nil || s.flag(upnpID) == nil:
		p.Limit = "Статус Telnet или UPnP не подтверждён. Повторите проверку."
	case info.Partial:
		p.Limit = "Часть параметров недоступна. Разверните подробности и повторите проверку."
	case len(p.Actions) == 0:
		p.Limit = "Нет доступных действий. См. результаты проверки."
	}
	if p.Limit != "" {
		p.Actions = []string{}
		clear(p.Labels)
		clear(p.Effects)
		wpsChoices = 0
	}
	if activeWPS > wpsChoices {
		advice("WPS. Проверьте включённые точки вручную и отключите быстрое подключение, если оно не требуется.")
	}
	if s.storage != "" || s.flag(telnetID) == nil || s.flag(upnpID) == nil || yes(s.flag(upnpID)) && s.mappings < 0 {
		info.Partial = true
	}
	if info.Partial && !strings.Contains(info.Summary, "неполные") {
		info.Summary += " · неполные данные"
	}
	return report{Review: auditRecord(s, p, info), Model: s.model, OS: s.os, Security: info, Hardening: p, Revision: s.revision(q, issued), Writable: len(p.Actions) > 0}
}

func runSecurity(a auditRouter, q command) (report, error) {
	if err := securityRequest(q); err != nil {
		return report{}, err
	}
	before, err := inspectSecurity(a, q)
	if err != nil {
		return report{}, err
	}
	if q.Op == "securityAudit" {
		return before.plan(q, time.Now().Unix()), nil
	}
	preview := before.plan(q, q.Issued)
	if !preview.Writable || preview.Revision != q.Revision {
		return report{}, stale
	}
	var changes []string
	for _, id := range q.Selected {
		if !slices.Contains(preview.Hardening.Actions, id) {
			return report{}, blocked
		}
		switch id {
		case privateCloud:
			changes = append(changes, "cloud control2 security-level private")
		case privateDAV:
			changes = append(changes, "ip http webdav security-level private")
		case telnetID:
			changes = append(changes, "no service telnet")
		case upnpID:
			changes = append(changes, "no service upnp")
		default:
			changes = append(changes, "interface "+id+" no wps")
		}
	}
	// Verify the exact delta against both reads, including unaffected APs,
	// management interface, HTTPS settings, TLS identity and service states.
	if err = securityRequest(q); err != nil {
		return report{}, err
	}
	// An active mapping that appears after unrelated changes should not
	// prevent their save. Mapping eligibility is checked in the preview.
	before.mappings = -1
	var labels []string
	for _, id := range q.Selected {
		before.setOff(id)
		labels = append(labels, preview.Hardening.Labels[id])
	}
	wanted := before.revision(q, q.Issued)
	uncertain := errors.New("Результат не подтверждён. Изменения могли вступить в силу частично. Сохранение не отправлялось. Команды не повторялись. Проверьте безопасность заново.")
	if err = a.apply(changes); err != nil {
		return report{}, uncertain
	}
	if err = a.reconnect(); err != nil {
		return report{}, uncertain
	}
	// An unsaved change must differ from startup-config at this stage.
	after, err := readSecurity(a, q, false)
	after.mappings = -1
	if err != nil || after.revision(q, q.Issued) != wanted {
		return report{}, uncertain
	}
	unverified := errors.New("Изменения вступили в силу. Результат сохранения не подтверждён. Команды не повторялись. Проверьте безопасность заново.")
	if err = a.apply([]string{"system configuration save"}); err != nil {
		return report{}, unverified
	}
	if err = a.reconnect(); err != nil {
		return report{}, unverified
	}
	saved, err := inspectSecurity(a, q)
	check := saved
	check.mappings = -1
	if err != nil || !saved.stored || check.revision(q, q.Issued) != wanted {
		return report{}, unverified
	}
	for _, id := range q.Selected {
		if scopeAction(id) && !scopeSaved(a, id) {
			return report{}, unverified
		}
	}
	result := saved.plan(q, time.Now().Unix())
	result.Message = "Выполнено и сохранено · " + strings.Join(labels, ", ") + ". Повторный вход через VPN подтверждён."
	return result, nil
}
