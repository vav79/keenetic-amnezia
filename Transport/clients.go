package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Display only. The map never infers available exits or write access from these counts.
type siteOverview struct {
	Internet, VPN, Devices, Diagnosis        string
	VPNUp, VPNTotal, ClientsUp, ClientsTotal int
	Attention                                bool
}

func tunnelStatus(t link, obj object, peers []object) string {
	if knownDown(obj["state"]) {
		return "Выключен"
	}
	if len(peers) == 0 {
		if t.Active {
			return "На связи"
		}
		if t.Enabled && (knownDown(obj["connected"]) || obj["connected"] == nil && knownDown(obj["link"])) {
			return "Нет обмена"
		}
		return "Нет данных"
	}
	active, unknown, offline := false, false, false
	for _, p := range peers {
		if knownDown(p["enabled"]) {
			continue
		}
		switch {
		case yes(p["online"]):
			active = true
		case knownDown(p["online"]):
			offline = true
		default:
			unknown = true
		}
	}
	if active {
		if knownDown(obj["connected"]) || obj["connected"] == nil && knownDown(obj["link"]) {
			return "Нет данных"
		}
		return "На связи"
	}
	if offline && !unknown && t.Enabled {
		return "Нет обмена"
	}
	return "Нет данных"
}

func summarizeSite(links []link, clients []clientRow, internet any) *siteOverview {
	status := internetText(internet)
	o := &siteOverview{Internet: "Интернет · " + status, Attention: knownDown(internet),
		VPNTotal: len(links), ClientsTotal: len(clients)}
	var idle, disabled, unknown int
	var names, hints []string
	if o.Attention {
		hints = append(hints, "Роутер на связи. Встроенная проверка не подтвердила доступ в интернет.")
	}
	for _, l := range links {
		switch l.Status {
		case "На связи":
			o.VPNUp++
		case "Нет обмена":
			idle++
			if idle <= 2 {
				label := strings.Map(func(r rune) rune {
					if r < 32 || r >= 127 && r <= 159 || r >= 0x2028 && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
						return ' '
					}
					return r
				}, l.Name)
				value := []rune(strings.TrimSpace(label))
				if len(value) > 80 {
					value = append(value[:79], '…')
				}
				names = append(names, string(value))
			}
		case "Выключен":
			disabled++
		default:
			unknown++
		}
	}
	o.Attention = o.Attention || idle > 0
	o.VPN = fmt.Sprintf("VPN на связи · %d из %d", o.VPNUp, o.VPNTotal)
	if o.VPNTotal == 0 {
		o.VPN = "VPN · нет туннелей"
	}
	if idle > 0 {
		o.VPN += fmt.Sprintf("  ·  Без обмена %d", idle)
		label := "Без обмена · " + strings.Join(names, ", ")
		if idle > 2 {
			label += fmt.Sprintf("  +%d", idle-2)
		}
		hints = append(hints, label)
	}
	if disabled > 0 {
		o.VPN += fmt.Sprintf("  ·  Выключено %d", disabled)
	}
	if unknown > 0 {
		o.VPN += fmt.Sprintf("  ·  Нет данных %d", unknown)
	}
	for _, c := range clients {
		if c.Active {
			o.ClientsUp++
		}
	}
	o.Diagnosis = strings.Join(hints, "\n")
	o.Devices = fmt.Sprintf("Устройств в сети · %d из %d", o.ClientsUp, o.ClientsTotal)
	return o
}

// Desktop and mobile clients have their own management file and TLS pin.
// A local read-only connection is never sufficient for a NAT inspection.
func routeAllowed(q command) bool {
	if q.Model == "" || q.Confirm || q.ExpectedIP == q.Router ||
		!canInspect(clientRow{Active: true, Mac: q.Mac, IP: q.ExpectedIP}) {
		return false
	}
	if q.Profile != nil {
		// Mac stores the raw certificate key. Profile.verify checks its exact bytes.
		return q.Management == "" && len(q.Profile.TLSPin) > 0
	}
	pin, e := base64.StdEncoding.DecodeString(q.Pin)
	return q.Management != "" && e == nil && len(pin) == 32
}

// Fetch the public authentication realm over verified HTTPS. The pin must be
// retained during enrollment. This probe never takes a password.
func (a *routerAPI) accountRealm() (report, error) {
	return a.selectAccountScheme(false)
}

func (a *routerAPI) selectAccountScheme(explicitNDW2 bool) (report, error) {
	r, _, err := a.send("/auth", nil)
	if err != nil {
		return report{}, err
	}
	if r.StatusCode != 401 {
		return report{}, panelStatus(r.StatusCode, true)
	}
	v4, e := advertised(r.Header)
	if e != nil {
		return report{}, e
	}
	if explicitNDW2 && !offersNDW2(r.Header) {
		return report{}, noExplicitNDW2
	}
	if v4 && !explicitNDW2 && a.pin != "" && len(r.Cookies()) > 0 {
		return report{Pin: a.pin, Scheme: protocol4}, nil
	}
	realm := r.Header.Get("X-NDM-Realm")
	if r.StatusCode != 401 || a.pin == "" || realm == "" || len(realm) > 512 || r.Header.Get("X-NDM-Challenge") == "" || len(r.Cookies()) == 0 {
		return report{}, noAuth
	}
	if explicitNDW2 {
		return report{Pin: a.pin, Realm: realm, Scheme: "NDW2"}, nil
	}
	return report{Pin: a.pin, Realm: realm}, nil
}

func publicPeer(t link) string {
	if t.Protected || !t.Enabled || !t.Active || !wire.MatchString(t.ID) {
		return ""
	}
	host, port, e := net.SplitHostPort(t.Endpoint)
	if e != nil || !publicDestination(host) || strings.HasPrefix(host, "192.88.99.") {
		return ""
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return ""
	}
	return host
}
func healthText(sys object) string {
	up := num(sys, "uptime")
	text := fmt.Sprintf("Время работы %d д %d ч %d мин", up/86400, up/3600%24, up/60%60)
	if sys["cpuload"] != nil {
		text += fmt.Sprintf("  ·  ЦП %d%%", num(sys, "cpuload"))
	}
	var used, total float64
	if _, e := fmt.Sscanf(txt(sys, "memory"), "%f/%f", &used, &total); e == nil && total > 0 && used >= 0 && used <= total {
		text += fmt.Sprintf("  ·  ОЗУ %.0f%%", used*100/total)
	}
	return text
}
func dataVolume(raw any) string {
	n, err := counter(raw)
	if err != nil {
		return "—"
	}
	size := float64(n)
	for _, unit := range []string{"Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ"} {
		if size < 1024 {
			if unit == "Б" {
				return fmt.Sprintf("%d Б", n)
			}
			return fmt.Sprintf("%.1f %s", size, unit)
		}
		size /= 1024
	}
	return fmt.Sprintf("%d Б", n)
}
func counter(raw any) (uint64, error) {
	if v, ok := raw.(float64); ok {
		if v >= 0 && v < 1<<64 && float64(uint64(v)) == v {
			return uint64(v), nil
		}
		return 0, strconv.ErrSyntax
	}
	return strconv.ParseUint(fmt.Sprint(raw), 10, 64)
}
func peerText(peers []object) string {
	var lines []string
	for i, p := range peers {
		if i == 32 {
			lines = append(lines, "Показаны первые 32 пира")
			break
		}
		handshake := "Нет обмена ключами"
		if n, err := counter(p["last-handshake"]); err == nil && n < 2147483647 {
			handshake = fmt.Sprintf("Обмен ключами %d мин %d с назад", n/60, n%60)
		}
		status := stateText(p["online"])
		if p["enabled"] != nil && !yes(p["enabled"]) {
			status = "выключен"
		}
		lines = append(lines, fmt.Sprintf("Пир %d · %s · %s\nПринято %s  ·  Передано %s", i+1, status, handshake, dataVolume(p["rxbytes"]), dataVolume(p["txbytes"])))
	}
	return strings.Join(lines, "\n")
}
func knownDown(v any) bool {
	switch fmt.Sprint(v) {
	case "0", "false", "no", "down", "disconnected":
		return true
	}
	return false
}
func stateText(v any) string {
	if yes(v) {
		return "на связи"
	}
	if knownDown(v) {
		return "нет связи"
	}
	return "нет данных"
}
func clientConnection(c object) string {
	if !yes(c["active"]) {
		return ""
	}
	if mode := txt(c, "mode"); mode != "" {
		result := "Wi-Fi " + mode
		if c["rssi"] != nil {
			result += fmt.Sprintf("  ·  %d дБм", num(c, "rssi"))
		}
		return result
	}
	iface, _ := c["interface"].(object)
	if label := txt(iface, "description"); label != "" {
		return label
	}
	return txt(iface, "name")
}
func canInspect(c clientRow) bool {
	ip, err := netip.ParseAddr(c.IP)
	return c.Active && err == nil && ip.Is4() && ip.IsPrivate() && macPattern.MatchString(c.Mac)
}

// Only this presentation string is retained as the last successful snapshot.
// No credentials, NAT data, endpoints, revision or authorization flags.
func snapshotText(r report) string {
	var out strings.Builder
	fmt.Fprintf(&out, "%s · %s\n%s", r.Model, r.OS, r.Health)
	if w := r.WAN; w != nil {
		fmt.Fprintf(&out, "\nIPv4 WAN · %s", w.Detail)
	}
	if s := r.Security; s != nil {
		fmt.Fprintf(&out, "\nАудит безопасности · %s\n%s", s.Summary, s.Detail)
	}
	if v := r.IPv6; v != nil {
		fmt.Fprintf(&out, "\nIPv6 · %s\n%s", v.Title, v.Detail)
		fmt.Fprintf(&out, "\nМаршрут · %s\nДомашняя сеть · %s\nNAT66 · %s\nVPN-политика · %s\nБлокировка · %s\n%s", v.RouteText, v.LANText, v.NAT66, v.VPNRisk, v.BlockRisk, v.Evidence)
	}
	fmt.Fprintf(&out, "\n\nVPN · %d", len(r.Links))
	for _, t := range r.Links {
		status := strings.ToLower(t.Status)
		if status == "" {
			status = "нет данных"
		}
		fmt.Fprintf(&out, "\n%s (%s) · %s", t.Name, t.ID, status)
		if t.Detailed != "" {
			fmt.Fprintf(&out, "\n%s", t.Detailed)
		}
		if out.Len() > 65536 {
			return out.String() + "\n…"
		}
	}
	fmt.Fprintf(&out, "\n\nУстройства · %d", len(r.Clients))
	for _, c := range r.Clients {
		status := "вне сети"
		if c.Active {
			status = "в сети"
		}
		label := r.PolicyLabels[c.Policy]
		if label == "" {
			label = c.Policy
		}
		fmt.Fprintf(&out, "\n%s · %s\n%s  %s  %s · %s", c.Name, status, c.IP, c.Mac, c.Connection, label)
		if out.Len() > 65536 {
			return out.String() + "\n…"
		}
	}
	return out.String()
}
