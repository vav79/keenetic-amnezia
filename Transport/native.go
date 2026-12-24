package main

// KeeneticOS 5.2 can read an AmneziaWG 3.1 file directly. Normalize
// whitelisted fields only. Never let a profile select the target interface.
import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var extraRanges = []string{"ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts"}
var flags = []string{"RandomTrailers", "DisableCookies"}
var supportsNative = regexp.MustCompile("(^| )5[.]([2-9]|[1-9][0-9]+)($|[^0-9])")

func parseBounds(v string) (int, int, error) {
	left, right, both := strings.Cut(v, "-")
	low, e := integer(left, 0, 65535)
	if e != nil {
		return 0, 0, badFile
	}
	if !both {
		return low, low, nil
	}
	hi, e := integer(right, low, 65535)
	if e != nil {
		return 0, 0, badFile
	}
	return low, hi, nil
}
func prepareNative(c *config, m map[string]string) error {
	native := m["headerprotectionkey"] != ""
	for _, k := range extraRanges {
		v := m[strings.ToLower(k)]
		if v == "" {
			continue
		}
		native = true
		if _, _, e := parseBounds(v); e != nil {
			return badFile
		}
	}
	for _, k := range flags {
		v := m[strings.ToLower(k)]
		if v == "" {
			continue
		}
		native = true
		switch strings.ToLower(v) {
		case "true", "false", "on", "off", "yes", "no", "1", "0":
		default:
			return badFile
		}
	}
	if !native {
		return nil
	}
	if keyBytes(m["headerprotectionkey"]) == nil || m["jc"] == "" || m["s3"] == "" || m["s4"] == "" {
		return errors.New("Неполный профиль AmneziaWG 3.1. Проверьте поля ASC и ключ защиты заголовка.")
	}
	c.native = m
	return nil
}
func (c config) wireFile() string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\nAddress = %s\n", c.Key, c.Prefix)
	if c.native["mtu"] != "" {
		fmt.Fprintf(&b, "MTU = %d\n", c.MTU)
	}
	write := func(names ...string) {
		for _, name := range names {
			if val := c.native[strings.ToLower(name)]; val != "" {
				fmt.Fprintf(&b, "%s = %s\n", name, val)
			}
		}
	}
	if len(c.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(c.DNS, ", "))
	}
	write("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5", "HeaderProtectionKey")
	write(extraRanges...)
	write(flags...)
	b.WriteString("\n[Peer]\n")
	write("PublicKey", "PresharedKey", "Endpoint", "PersistentKeepalive")
	b.WriteString("AllowedIPs = " + strings.Join(c.Routes, ", "))
	if c.dual {
		b.WriteString(", ::/0")
	}
	b.WriteString("\n")
	return b.String()
}

type nativeAPI interface{ importNew(string, string) error }

func (a *routerAPI) importNew(id, body string) error {
	if !wire.MatchString(id) || body == "" {
		return blocked
	}
	args := object{"import": base64.StdEncoding.EncodeToString([]byte(body)), "filename": ""}
	response, raw, e := a.send("/rci/", object{"interface": object{id: object{"wireguard": object{"import": args}}}})
	if e != nil {
		return e
	}
	var result object
	if response.StatusCode != 200 || json.Unmarshal(raw, &result) != nil || !okRCI(result) {
		return noAuth
	}
	target := nested(result, "interface", id, "wireguard", "import")
	checks := listOf(target["status"])
	if len(checks) == 0 {
		return noAuth
	}
	for _, check := range checks {
		switch txt(check, "status") {
		case "message", "info", "success", "notice", "ok":
		default:
			return noAuth
		}
	}
	return nil
}
func nested(d object, names ...string) object {
	for _, key := range names {
		d, _ = d[key].(object)
	}
	return d
}
func (s state) preserved(before state, extra string) bool {
	return before.lookup(extra) == nil && len(s.Links) == len(before.Links)+1 && s.unchangedOutside(before, extra)
}
func (s state) unchangedOutside(before state, except string) bool {
	if !s.protectedFound || s.managementID != before.managementID || s.OS != before.OS || s.Model != before.Model || len(s.allPolicies) != len(before.allPolicies) {
		return false
	}
	for _, old := range before.Links {
		if old.ID == except {
			continue
		}
		v := s.lookup(old.ID)
		if v == nil || old.Name != v.Name || old.Enabled != v.Enabled || old.IP != v.IP || old.MTU != v.MTU || old.Endpoint != v.Endpoint || before.blocks[old.ID] != s.blocks[old.ID] {
			return false
		}
	}
	for _, id := range before.allPolicies {
		if s.blocks[id] != before.blocks[id] {
			return false
		}
	}
	return true
}
func previousReferences(cfg, id string) int {
	ref := regexp.MustCompile("(^|[^a-zA-Z0-9])" + regexp.QuoteMeta(id) + "([^a-zA-Z0-9]|$)")
	return len(ref.FindAllString(cfg, -1))
}
func nativeCheck(s state, id, name string, c config) string {
	item := s.lookup(id)
	b := s.blocks[id]
	if item == nil || item.Name != name {
		return "имя нового интерфейса"
	}
	if item.Enabled || item.Active || strings.Contains(b, "ip global") {
		return "изоляция нового интерфейса"
	}
	if !onlyNewReferences(s.cfg, id, c, true) {
		return "DNS или привязки интерфейса"
	}
	if c.native["mtu"] != "" && item.MTU != c.MTU {
		return "MTU"
	}
	if item.Endpoint != c.Endpoint {
		return "адрес сервера"
	}
	if singlePeer(b) != c.Peer {
		return "публичный ключ пира"
	}
	if !strings.Contains(b, "ip address "+network(c.Prefix)+"\n") {
		return "адрес интерфейса"
	}
	if !strings.Contains(b, "wireguard asc ") {
		return "параметры ASC"
	}
	for _, r := range c.Routes {
		p, _ := netip.ParsePrefix(r)
		if !strings.Contains(b, "allow-ips "+network(p)+"\n") && !strings.Contains(b, "allow-ips "+r+"\n") {
			return "разрешённые сети IPv4"
		}
	}
	if c.dual && !strings.Contains(b, "allow-ips ::/0") && !strings.Contains(b, "allow-ips :: 0") {
		return "сеть IPv6"
	}
	return ""
}

// Check the structured router output as well as running-config. Private
// keys are never sent back to the caller, including as part of error data.
func verifyASC(a api, id string, c config) string {
	v, e := a.get("sc/interface")
	if e != nil {
		return "чтение ASC"
	}
	wg := nested(v, id, "wireguard")
	asc := nested(wg, "asc")
	if len(asc) == 0 {
		return "параметры ASC 3.1"
	}
	if txt(asc, "header-protection-key") != c.native["headerprotectionkey"] {
		return "защита заголовка ASC"
	}
	for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"} {
		if val := c.native[k]; val != "" {
			got := fmt.Sprint(asc[k])
			if n, ok := asc[k].(float64); ok {
				got = strconv.FormatFloat(n, 'f', -1, 64)
			}
			if got != val {
				return "параметр ASC " + k
			}
		}
	}
	for _, k := range []string{"content-padding-addition", "rekey-after-time", "rekey-timeout", "reject-after-time", "keepalive-timeout", "max-handshake-attempts"} {
		if v := c.native[strings.ReplaceAll(k, "-", "")]; v != "" {
			low, hi, _ := parseBounds(v)
			if num(asc, k+"-start") != low || hi != low && num(asc, k+"-end") != hi {
				return "интервал " + k
			}
		}
	}
	for _, k := range []string{"random-trailers", "disable-cookies"} {
		if v := c.native[strings.ReplaceAll(k, "-", "")]; v != "" {
			flag := func(x any) bool {
				val := strings.ToLower(fmt.Sprint(x))
				return val == "1" || val == "yes" || val == "on" || val == "true"
			}
			if flag(asc[k]) != flag(v) {
				return "параметр " + k
			}
		}
	}
	peers := listOf(wg["peer"])
	if len(peers) != 1 || txt(peers[0], "key") != c.Peer {
		return "пир"
	}
	k := nested(peers[0], "keepalive-interval")
	if num(k, "interval") != c.Keep || c.high > c.Keep && num(k, "end-interval") != c.high {
		return "интервал keepalive"
	}
	return ""
}
func dnsOn(ln, id string) (string, bool) {
	f := strings.Fields(ln)
	if (len(f) != 5 && len(f) != 6) || f[0] != "ip" || f[1] != "name-server" || f[len(f)-2] != "on" || f[len(f)-1] != id {
		return "", false
	}
	if len(f) == 6 && f[3] != "\"\"" {
		return "", false
	}
	return f[2], true
}
func onlyNewReferences(cfg, id string, c config, complete bool) bool {
	header := 0
	seen := map[string]bool{}
	for _, ln := range strings.Split(cfg, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.Contains(ln, id) {
			continue
		}
		if ln == "interface "+id {
			header++
			continue
		}
		if dns, ok := dnsOn(ln, id); ok {
			allowed := false
			for _, ip := range c.DNS {
				allowed = allowed || ip == dns
			}
			if !allowed {
				return false
			}
			seen[dns] = true
			continue
		}
		if previousReferences(ln, id) > 0 {
			return false
		}
	}
	return header == 1 && (!complete || len(seen) == len(c.DNS))
}
func safeForNative(s state, c config, name string) error {
	if !supportsNative.MatchString(s.OS) {
		return errors.New("Для профиля 3.1 нужна KeeneticOS 5.2 или новее.")
	}
	if c.native == nil || len(c.ASC) < 11 {
		return badFile
	}
	for _, dns := range c.DNS {
		ip, e := netip.ParseAddr(dns)
		if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
			return badFile
		}
	}
	k, e := ecdh.X25519().NewPrivateKey(keyBytes(c.Key))
	if e != nil {
		return badFile
	}
	pub := base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	for _, l := range s.Links {
		if strings.EqualFold(l.Name, name) || l.IP == c.IP || strings.Contains(s.blocks[l.ID], "wireguard private-key "+c.Key) || s.publicKeys[l.ID] == pub {
			return errors.New("Имя, адрес или ключ клиента уже используется. Существующий туннель не изменён.")
		}
		if strings.Contains(s.blocks[l.ID], "wireguard peer "+c.Peer) && keyBytes(s.publicKeys[l.ID]) == nil {
			return errors.New("Не удалось подтвердить уникальность клиента на этом VPN-сервере. Изменений нет.")
		}
	}
	return nil
}
func globalDNS(cfg string, id string) string {
	var result []string
	for _, ln := range strings.Split(cfg, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "ip name-server ") || strings.HasPrefix(ln, "ipv6 name-server ") {
			if _, ok := dnsOn(ln, id); !ok {
				result = append(result, ln)
			}
		}
	}
	return strings.Join(result, "\n")
}

func createNative(a api, s state, q command, id string, c config) (report, error) {
	writer, allowed := a.(nativeAPI)
	if !allowed || !wire.MatchString(id) || s.lookup(id) != nil || strings.Contains(s.cfg, id) {
		return report{}, blocked
	}
	if e := safeForNative(s, c, q.Name); e != nil {
		return report{}, e
	}
	// No full configuration, including any keys, is returned to the user interface.
	// Never remove an interface that was present in the initial snapshot.
	read := func() (state, error) {
		t, e := readState(a, q)
		if errors.Is(e, transient) {
			t, e = readState(a, q)
		}
		return t, e
	}
	fail := func(t state, stage string) (report, error) {
		v := t.lookup(id)
		if v == nil && t.blocks[id] == "" {
			return report{}, fmt.Errorf("Импорт не завершён (%s). Новый интерфейс отсутствует.", stage)
		}
		if t.protectedFound && v != nil && v.Name == q.Name && !v.Enabled && !v.Active && onlyNewReferences(t.cfg, id, c, false) {
			peer := singlePeer(t.blocks[id])
			if (peer == "" || peer == c.Peer) && !strings.Contains(t.blocks[id], "ip global") {
				cleanup := []string{}
				for _, ln := range strings.Split(t.cfg, "\n") {
					if ip, ok := dnsOn(ln, id); ok {
						cleanup = append(cleanup, "no ip name-server "+ip+" \"\" on "+id)
					}
				}
				cleanup = append(cleanup, "no interface "+id)
				_ = a.apply(cleanup)
				if back, e := read(); e == nil && back.lookup(id) == nil && back.protectedFound && previousReferences(back.cfg, id) == 0 && globalDNS(s.cfg, id) == globalDNS(back.cfg, id) {
					for _, l := range s.Links {
						if back.lookup(l.ID) == nil || back.blocks[l.ID] != s.blocks[l.ID] {
							return report{}, errors.New("Новый интерфейс удалён. Проверьте прежние подключения.")
						}
					}
					return report{}, fmt.Errorf("Импорт отменён (%s). Новый интерфейс удалён, прежние туннели проверены.", stage)
				}
			}
		}
		return report{}, fmt.Errorf("Проверка не завершена (%s). Сохранение не выполнялось. Проверьте %s вручную.", stage, id)
	}
	prefix := "interface " + id + " "
	if e := a.apply([]string{"interface " + id}); e != nil {
		return report{}, fmt.Errorf("Не подтверждено создание %s. Проверьте список перед повтором.", id)
	}
	e := a.apply([]string{prefix + "down", prefix + "description " + q.Name, prefix + "security-level public"})
	blank, er := read()
	if er != nil {
		return report{}, fmt.Errorf("Нет связи после создания %s. Проверьте его состояние.", id)
	}
	v := blank.lookup(id)
	if e != nil || v == nil || v.Name != q.Name || v.Enabled || v.IP != "" && v.IP != "0.0.0.0" || !blank.preserved(s, id) || !onlyNewReferences(blank.cfg, id, c, false) || strings.Contains(blank.blocks[id], "wireguard peer ") {
		return fail(blank, "подготовка "+id)
	}
	e = writer.importNew(id, c.wireFile())
	// Make the pilot inactive even on firmware which auto-enables a new import.
	downErr := a.apply([]string{prefix + "down"})
	t, er := read()
	if er != nil {
		return report{}, fmt.Errorf("Не получен ответ. Проверьте %s. Сохранение не выполнялось.", id)
	}
	if e != nil || downErr != nil {
		return fail(t, "команда штатного импорта")
	}
	if !t.preserved(s, id) || globalDNS(s.cfg, id) != globalDNS(t.cfg, id) {
		return fail(t, "прежние подключения или DNS")
	}
	if q.Cascade != nil && (t.lookup(id) == nil || t.lookup(id).CascadeKey == "") {
		return fail(t, "не подтверждён клиентский интерфейс Каскада")
	}
	if issue := nativeCheck(t, id, q.Name, c); issue != "" {
		return fail(t, issue)
	}
	if issue := verifyASC(a, id, c); issue != "" {
		return fail(t, issue)
	}
	if a.apply([]string{"system configuration save"}) != nil {
		return report{}, fmt.Errorf("Профиль %s проверен, но сохранение не подтверждено.", id)
	}
	t.Message = "Профиль AmneziaWG 3.1 проверен и сохранён. " + id + " выключен. Прежние подключения проверены."
	return t.cascadeResult(q, id), nil
}
