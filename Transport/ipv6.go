package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// These are passive hints. Neither an address nor an advertised prefix proves
// reachability. Keep raw IPv6 addresses out of reports, receipts and snapshots.
type ipv6Info struct {
	Scope, Title, Detail, Warning                                     string
	PrefixesRead, Risk                                                bool
	Facts                                                             v6Facts
	MapTitle, RouteText, LANText, NAT66, VPNRisk, BlockRisk, Evidence string
	aliases                                                           map[string]string
	kinds                                                             map[string]string
	down                                                              map[string]bool
}

type v6Kind int

const (
	v6None v6Kind = iota
	v6Local
	v6Global
)

func address6(s string) v6Kind {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, ":") || len(s) > 100 {
		return v6None
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() < 3 {
			return v6None
		}
		s = p.Addr().String()
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is6() || ip.Is4In6() {
		return v6None
	}
	if ip.IsLinkLocalUnicast() || ip.IsPrivate() {
		return v6Local
	}
	b := ip.As16()
	// Skip documentation and benchmarking ranges even in synthetic snapshots.
	if b[0]&0xe0 != 0x20 || b[0] == 0x20 && b[1] == 1 && (b[2] == 0x0d && b[3] == 0xb8 || b[2] == 0 && b[3] == 2 && b[4] == 0 && b[5] == 0) ||
		b[0] == 0x3f && b[1] == 0xff && b[2]&0xf0 == 0 {
		return v6None
	}
	return v6Global
}

// Only descend through address fields. DNS servers, routes, peer endpoints,
// traffic counters and AllowedIPs are not addresses assigned to a client.
func scan6(v any, depth int) v6Kind {
	if depth > 6 {
		return v6None
	}
	var best v6Kind
	switch x := v.(type) {
	case string:
		return address6(x)
	case []any:
		for _, item := range x {
			best = max(best, scan6(item, depth+1))
		}
	case object:
		if !active6(x) {
			return v6None
		}
		for _, key := range []string{"address", "addresses", "ip", "prefix", "prefixes", "ipv6", "ipv6-address", "ipv6-addresses", "ipv6-prefix", "ipv6-prefixes", "ip6", "address6"} {
			if child, ok := x[key]; ok {
				best = max(best, scan6(child, depth+1))
			}
		}
	}
	return best
}

func (i *ipv6Info) observe(k v6Kind, scope string) {
	switch k {
	case v6Global:
		if i.Scope == "client" || i.Scope == "lan" && scope == "uplink" {
			return
		}
		i.Scope = scope
	case v6Local:
		if i.Scope == "unknown" {
			i.Scope = "local"
		}
	}
}

// Only interface identifiers, prefix lengths and aggregate observations may
// leave the parser. In particular a host route /128 is not an assigned address.
type v6Facts struct {
	GlobalInterfaces, NATCandidates, DefaultRoutes, LocalNetworks      []string
	RoutesRead, SegmentsRead, OutsideVPN, VPN, PublicLAN, PublicPrefix bool
}

func remember6(set *[]string, s string) {
	if !slices.Contains(*set, s) && len(*set) < 64 {
		*set = append(*set, s)
		sort.Strings(*set)
	}
}
func safeID6(id string) string {
	if !interfaceID.MatchString(id) {
		return "неизвестный интерфейс"
	}
	return id
}
func kind6(id string, o object) string {
	for _, name := range []string{id, txt(o, "type")} {
		name = strings.ToLower(name)
		if name == "home" || name == "guest" || strings.HasPrefix(name, "bridge") {
			return "lan"
		}
		for _, base := range []string{"wireguard", "amneziawg", "openvpn", "ipsec", "ikev2", "sstp", "openconnect", "zerotier", "pptp", "l2tp", "vpn"} {
			if strings.HasPrefix(name, base) {
				return "vpn"
			}
		}
	}
	for _, name := range []string{id, txt(o, "type")} {
		name = strings.ToLower(name)
		for _, base := range []string{"gigabitethernet", "fastethernet", "ethernet", "isp", "wan", "pppoe", "usblte", "usbmodem", "lte", "mobile", "wifista", "vlan"} {
			if strings.HasPrefix(name, base) {
				return "wan"
			}
		}
	}
	return "other"
}
func active6(o object) bool {
	return !knownDown(o["enabled"]) && !knownDown(o["active"]) && !yes(o["expired"]) && !yes(o["tentative"]) && !knownDown(o["state"]) && !knownDown(o["connected"]) && !knownDown(o["valid-lifetime"])
}
func (i *ipv6Info) assigned(v any, id, kind string, bits, depth int) {
	if depth > 6 {
		return
	}
	switch x := v.(type) {
	case string:
		if address6(x) != v6Global {
			return
		}
		if p, e := netip.ParsePrefix(strings.TrimSpace(x)); e == nil {
			bits = p.Bits()
		}
		label := id
		if bits >= 3 && bits <= 128 {
			label += fmt.Sprintf(" /%d", bits)
		}
		remember6(&i.Facts.GlobalInterfaces, label)
		if bits == 128 && kind != "lan" {
			remember6(&i.Facts.NATCandidates, id)
		}
	case []any:
		for _, c := range x {
			i.assigned(c, id, kind, bits, depth+1)
		}
	case object:
		if !active6(x) {
			return
		}
		if x["prefix-length"] != nil {
			bits = num(x, "prefix-length")
			if fmt.Sprint(x["prefix-length"]) != fmt.Sprint(bits) {
				bits = 0
			}
		}
		for _, key := range []string{"address", "addresses", "ipv6", "ip", "ipv6-address", "ipv6-addresses", "ip6", "address6"} {
			if child, ok := x[key]; ok {
				i.assigned(child, id, kind, bits, depth+1)
			}
		}
	}
}
func detect6(ifaces object, hosts []object) *ipv6Info {
	i := &ipv6Info{Scope: "unknown", aliases: map[string]string{}, kinds: map[string]string{}, down: map[string]bool{}}
	for key, v := range ifaces {
		o, ok := v.(object)
		if !ok {
			continue
		}
		id := safeID6(key)
		kind := kind6(key, o)
		i.kinds[id] = kind
		if alias := txt(o, "interface-name"); alias != "" && alias != id {
			if prev, ok := i.aliases[alias]; ok && prev != id {
				i.aliases[alias] = ""
			} else {
				i.aliases[alias] = id
			}
		}
		if !active6(o) {
			i.down[id] = true
			continue
		}
		if !(yes(o["state"]) || yes(o["connected"]) || yes(o["link"])) {
			continue
		}
		k := scan6(o, 0)
		if kind == "lan" {
			if k == v6Global {
				i.Facts.PublicLAN = true
			}
			i.observe(k, "lan")
		} else {
			i.observe(k, "uplink")
		}
		if k == v6Global {
			i.assigned(o, id, kind, 0, 0)
		}
	}
	for _, h := range hosts {
		if yes(h["active"]) {
			i.observe(scan6(h, 0), "client")
		}
	}
	i.describe()
	return i
}
func (i *ipv6Info) resolve(name string) string {
	if alias := i.aliases[name]; alias != "" && i.kinds[name] == "" {
		return alias
	}
	return safeID6(name)
}
func (i *ipv6Info) routes6(doc object) {
	if doc == nil || doc["error"] != nil {
		return
	}
	rows, ok := doc["route6"].([]any)
	if !ok {
		rows, ok = doc["route"].([]any)
	}
	if !ok {
		return
	}
	f := &i.Facts
	f.RoutesRead = true
	for _, item := range rows {
		row, ok := item.(object)
		if !ok {
			f.RoutesRead = false
			continue
		}
		if !active6(row) || yes(row["disabled"]) || yes(row["reject"]) || yes(row["blackhole"]) {
			continue
		}
		dest := txt(row, "destination")
		if dest == "default" {
			dest = "::/0"
		}
		p, err := netip.ParsePrefix(dest)
		if err != nil || !p.Addr().Is6() {
			f.RoutesRead = false
			continue
		}
		if p.Bits() > 1 || p != p.Masked() {
			continue
		}
		id := i.resolve(txt(row, "interface"))
		if i.down[id] {
			continue
		}
		kind := i.kinds[id]
		if kind == "" {
			kind = kind6(id, nil)
		}
		tag := "Другой"
		switch kind {
		case "vpn":
			f.VPN = true
			tag = "VPN"
		case "wan":
			f.OutsideVPN = true
			tag = "Провайдер"
		}
		if p.Bits() == 1 {
			tag += " (часть /1)"
		}
		remember6(&f.DefaultRoutes, tag+" · "+id)
	}
}
func (i *ipv6Info) segments6(doc object) {
	if doc == nil || doc["error"] != nil {
		return
	}
	var rows []any
	switch x := doc["subnet"].(type) {
	case []any:
		rows = x
	case object:
		if x["interface"] != nil {
			rows = []any{x}
		} else {
			for _, v := range x {
				rows = append(rows, v)
			}
		}
	default:
		return
	}
	f := &i.Facts
	f.SegmentsRead = true
	for _, v := range rows {
		row, ok := v.(object)
		if !ok || txt(row, "interface") == "" {
			f.SegmentsRead = false
			continue
		}
		id := i.resolve(txt(row, "interface"))
		if i.down[id] || !active6(row) {
			continue
		}
		k := scan6(row, 0)
		if k == v6Global {
			f.PublicLAN = true
		}
		if k == v6Local {
			remember6(&f.LocalNetworks, id)
		}
		i.observe(k, "lan")
	}
}

func (i *ipv6Info) describe() {
	f := &i.Facts
	i.Risk = i.Scope == "client" || i.Scope == "lan" || i.Scope == "uplink" || f.OutsideVPN
	switch i.Scope {
	case "client":
		i.Title = "У устройства"
		i.Detail = "У активного устройства есть глобальный IPv6."
	case "lan":
		i.Title = "Глобальный префикс"
		i.Detail = "Обнаружен глобальный префикс или адрес локального сегмента."
	case "uplink":
		i.Title = "На интерфейсе"
		i.Detail = "На активном интерфейсе есть глобальный IPv6."
	case "local":
		i.Title = "Локальные адреса"
		i.Detail = "Видны только локальные адреса IPv6."
	default:
		i.Title = "Нет данных"
		i.Detail = "Роутер не сообщил адреса IPv6."
	}
	i.MapTitle = i.Title
	if len(f.GlobalInterfaces) > 0 {
		var ids []string
		lengths := map[string][]string{}
		for _, label := range f.GlobalInterfaces {
			id, length, hasLength := strings.Cut(label, " /")
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
			if hasLength {
				lengths[id] = append(lengths[id], "/"+length)
			}
		}
		if i.Scope == "uplink" {
			i.MapTitle = ids[0]
			if len(ids) > 1 {
				i.MapTitle += fmt.Sprintf(" +%d", len(ids)-1)
			}
		}
		for j, id := range ids {
			if len(lengths[id]) > 0 {
				ids[j] += " (" + strings.Join(lengths[id], ", ") + ")"
			}
		}
		i.Detail = "Глобальный IPv6 · " + strings.Join(ids, ", ")
	}
	if !i.PrefixesRead {
		i.Detail += "  Нет данных о префиксах."
	}
	switch {
	case f.PublicLAN:
		i.LANText = "Есть глобальная адресация в локальной сети."
	case len(f.LocalNetworks) > 0:
		i.LANText = "Локальная адресация · " + strings.Join(f.LocalNetworks, ", ")
	case f.SegmentsRead:
		i.LANText = "В сегментах не видно глобальных адресов."
	default:
		i.LANText = "Данные о сегментах недоступны."
	}
	if f.PublicPrefix {
		i.LANText += "  Есть глобальный префикс."
	}
	switch {
	case len(f.DefaultRoutes) > 0:
		i.RouteText = strings.Join(f.DefaultRoutes, ", ")
		if !f.RoutesRead {
			i.RouteText += " (неполные данные)"
		}
	case f.RoutesRead:
		i.RouteText = "Основной маршрут IPv6 не найден."
	default:
		i.RouteText = "Таблица маршрутов недоступна."
	}
	switch {
	case len(f.NATCandidates) > 0:
		i.NAT66 = "Возможен при /128 на " + strings.Join(f.NATCandidates, ", ") + ". Работа не подтверждена."
	case i.Scope == "unknown":
		i.NAT66 = "Недостаточно данных."
	default:
		i.NAT66 = "Признаков по /128 не найдено."
	}
	switch {
	case f.OutsideVPN:
		i.VPNRisk = "Есть маршрут вне VPN. Трафик устройства не проверен."
	case !f.RoutesRead:
		i.VPNRisk = "Недостаточно данных о маршрутах."
	case f.VPN:
		i.VPNRisk = "Виден путь через VPN. Маршрут устройства не проверен."
	case len(f.DefaultRoutes) > 0:
		i.VPNRisk = "Не удалось определить тип выхода."
	default:
		i.VPNRisk = "Основного маршрута вне VPN не видно."
	}
	switch {
	case i.Scope == "client":
		i.Evidence = "Подтверждён только адрес клиента"
	case f.PublicLAN:
		i.Evidence = "Глобальная адресация в локальной сети"
	case i.Risk:
		i.Evidence = "Косвенные признаки"
	case i.Scope == "unknown" || !f.RoutesRead || !i.PrefixesRead || !f.SegmentsRead:
		i.Evidence = "Неполные данные"
	default:
		i.Evidence = "Признаков выхода не найдено"
	}
	if i.Risk {
		i.BlockRisk = "Обход возможен. Нужен тест на устройстве с запретом."
		if i.Scope != "client" && !f.PublicLAN && !f.PublicPrefix && len(f.NATCandidates) == 0 {
			i.BlockRisk = "Доступ устройств по IPv6 и обход запрета не подтверждены."
		}
		i.Warning = "Возможен обход блокировки по IPv6. Проверьте доступ с устройства."
		if f.OutsideVPN {
			i.Warning = "Возможен обход VPN и блокировки по IPv6. Нужна проверка с устройства."
		}
	} else {
		i.BlockRisk = "Блокировка IPv6 не проверена."
		i.Warning = i.BlockRisk + " Проверьте доступ с устройства."
	}
}

type ipv6Tables struct {
	prefixes, routes, subnets object
	stop                      bool
}

// Optional, single-attempt reads follow the main operation. A missing table
// never retries a write. Stop on a broken transport or throttling.
func (a *routerAPI) readIPv6() ipv6Tables {
	var tables ipv6Tables
	for _, req := range []struct {
		path string
		dst  *object
	}{
		{"/rci/show/ipv6/prefixes", &tables.prefixes},
		{"/rci/show/ipv6/route", &tables.routes},
		{"/rci/show/ipv6/subnets", &tables.subnets},
	} {
		r, b, e := a.sendOnce(req.path, nil)
		if e != nil || r.StatusCode == 401 || r.StatusCode == 429 {
			tables.stop = true
			break
		}
		if r.StatusCode != 200 {
			continue
		}
		var doc object
		if json.Unmarshal(b, &doc) == nil && doc["error"] == nil {
			*req.dst = doc
		}
	}
	return tables
}
func (r *report) finish6(t ipv6Tables) {
	i := r.IPv6
	if i == nil {
		return
	}
	if t.prefixes["error"] == nil {
		for _, key := range []string{"prefix", "prefixes"} {
			if v, ok := t.prefixes[key]; ok {
				k := scan6(v, 0)
				if rows, ok := v.([]any); k != v6None || ok && len(rows) == 0 {
					i.PrefixesRead = true
				}
				if k == v6Global {
					i.Facts.PublicPrefix = true
				}
				i.observe(k, "lan")
			}
		}
	}
	i.routes6(t.routes)
	i.segments6(t.subnets)
	i.describe()
	if o := r.Overview; o != nil && i.Risk {
		o.Attention = true
		o.Diagnosis = strings.TrimSpace(o.Diagnosis + "\n" + i.Warning)
	}
}
