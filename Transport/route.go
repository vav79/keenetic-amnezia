package main

import (
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// No configuration, write methods, remote destinations or raw NAT records in a route report.
type observer interface {
	get(string) (object, error)
	natRows() (any, error)
}
type routeCheck struct {
	Notice         string
	Total, Unknown int
	Paths          []routePath
}
type routePath struct {
	ID, Name, Local string
	Count, Replies  int
}
type pathKey struct{ ID, Name string }

var routeChanged = errors.New("Устройство или интерфейсы изменились. Обновите список и повторите проверку.")
var natMissing = errors.New("Нет данных таблицы NAT. Повторите проверку или проверьте права на чтение.")
var interfaceID = regexp.MustCompile("^[A-Za-z][A-Za-z0-9._/-]{0,62}$")

func (a *routerAPI) natRows() (any, error) {
	r, b, e := a.send("/rci/show/ip/nat", nil)
	if e != nil {
		return nil, e
	}
	var v any
	if r.StatusCode != 200 || json.Unmarshal(b, &v) != nil || v == nil || !okRCI(v) {
		return nil, natMissing
	}
	return v, nil
}

func publicDestination(s string) bool {
	ip, e := netip.ParseAddr(s)
	if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	a := ip.As4()
	return a[0] != 0 && a[0] < 224 && !(a[0] == 100 && a[1] >= 64 && a[1] <= 127) &&
		!(a[0] == 198 && (a[1] == 18 || a[1] == 19)) &&
		!(a[0] == 192 && a[1] == 0 && (a[2] == 0 || a[2] == 2)) &&
		!(a[0] == 198 && a[1] == 51 && a[2] == 100) && !(a[0] == 203 && a[1] == 0 && a[2] == 113)
}
func clientBound(a observer, q command) error {
	h, e := a.get("ip/hotspot")
	if e != nil {
		return e
	}
	hits := 0
	for _, row := range listOf(h["host"]) {
		if !yes(row["active"]) {
			continue
		}
		matching := strings.EqualFold(txt(row, "mac"), q.Mac)
		sameIP := txt(row, "ip") == q.ExpectedIP
		if !matching && !sameIP {
			continue
		}
		policy, ok := row["policy"].(string)
		if policy == "" {
			policy = "default"
		}
		if !ok || !matching || !sameIP || policy != q.Policy || yes(row["router"]) || yes(row["self"]) {
			return routeChanged
		}
		hits++
	}
	if hits != 1 {
		return routeChanged
	}
	return nil
}
func pathsNow(a observer) (map[string]pathKey, error) {
	interfaces, e := a.get("interface")
	if e != nil {
		return nil, e
	}
	result := map[string]pathKey{}
	for id, raw := range interfaces {
		entry, ok := raw.(object)
		if !ok {
			continue
		}
		ip := txt(entry, "address")
		addr, e := netip.ParseAddr(ip)
		if e != nil || !addr.Is4() || !addr.IsGlobalUnicast() {
			continue
		}
		// A translated address shared by multiple interfaces cannot identify a tunnel.
		if _, exists := result[ip]; exists || !interfaceID.MatchString(id) || !(yes(entry["state"]) || yes(entry["connected"])) {
			result[ip] = pathKey{}
			continue
		}
		result[ip] = pathKey{id, txt(entry, "description")}
	}
	return result, nil
}
func summarizeNAT(doc any, ip string, paths map[string]pathKey) (routeCheck, error) {
	result := routeCheck{Paths: []routePath{}}
	groups := map[string]*routePath{}
	rows := 0
	var visit func(any, int)
	visit = func(v any, level int) {
		if level > 12 {
			return
		}
		switch x := v.(type) {
		case []any:
			for _, child := range x {
				visit(child, level+1)
			}
		case object:
			src, ok := x["src"].(string)
			if !ok {
				for _, child := range x {
					visit(child, level+1)
				}
				return
			}
			rows++
			if src != ip || !publicDestination(txt(x, "dst")) {
				return
			}
			result.Total++
			local := txt(x, "dst-out")
			path := paths[local]
			if path.ID == "" || txt(x, "src-out") != txt(x, "dst") {
				result.Unknown++
				return
			}
			p := groups[path.ID]
			if p == nil {
				p = &routePath{ID: path.ID, Name: path.Name, Local: local}
				groups[path.ID] = p
			}
			p.Count++
			if num(x, "packets") > 0 && num(x, "packets-out") > 0 {
				p.Replies++
			}
		}
	}
	visit(doc, 0)
	if rows == 0 {
		// Distinguish an empty list from an unsupported response.
		switch d := doc.(type) {
		case []any:
			if len(d) > 0 {
				return routeCheck{}, natMissing
			}
		case object:
			if items, ok := d["connection"].([]any); !ok || len(items) > 0 {
				return routeCheck{}, natMissing
			}
		default:
			return routeCheck{}, natMissing
		}
	}
	for _, p := range groups {
		result.Paths = append(result.Paths, *p)
	}
	sort.Slice(result.Paths, func(i, j int) bool { return result.Paths[i].ID < result.Paths[j].ID })
	return result, nil
}
func observeRoute(a observer, q command) (report, error) {
	ip, e := netip.ParseAddr(q.ExpectedIP)
	if e != nil || !ip.Is4() || !ip.IsPrivate() || q.Router == q.ExpectedIP || !macPattern.MatchString(q.Mac) {
		return report{}, blocked
	}
	version, e := a.get("version")
	if e != nil {
		return report{}, e
	}
	model := txt(version, "model")
	if model == "" {
		model = txt(version, "device")
	}
	if q.Model == "" || model != q.Model {
		return report{}, routeChanged
	}
	if e = clientBound(a, q); e != nil {
		return report{}, e
	}
	paths, e := pathsNow(a)
	if e != nil {
		return report{}, e
	}
	doc, e := a.natRows()
	if e != nil {
		return report{}, e
	}
	summary, e := summarizeNAT(doc, q.ExpectedIP, paths)
	if e != nil {
		return report{}, e
	}
	if e = clientBound(a, q); e != nil {
		return report{}, e
	}
	after, e := pathsNow(a)
	if e != nil {
		return report{}, e
	}
	if !maps.Equal(paths, after) {
		return report{}, routeChanged
	}
	if wire.MatchString(q.ID) && summary.Total > 0 {
		matched, other := 0, 0
		for _, p := range summary.Paths {
			if p.ID == q.ID {
				matched += p.Count
			} else if p.ID != "" {
				other += p.Count
			}
		}
		if other > 0 {
			summary.Notice = "Есть соединения вне ожидаемого " + q.ID + ". Проверьте новые соединения после смены политики и отдельно IPv6."
		} else if matched == summary.Total && summary.Unknown == 0 {
			summary.Notice = "Все видимые соединения IPv4 идут через " + q.ID + ". Проверка IPv6 выполняется отдельно."
		} else {
			summary.Notice = "Выход подтверждён только для части соединений либо данных недостаточно."
		}
	}
	return report{Route: &summary}, nil
}
