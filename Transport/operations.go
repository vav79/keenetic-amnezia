package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

var wire = regexp.MustCompile("^Wireguard[0-9]{1,3}$")
var pol = regexp.MustCompile("^Policy[0-9]{1,5}$")
var safeName = regexp.MustCompile("^[a-zA-Z0-9А-Яа-яЁё][a-zA-Z0-9А-Яа-яЁё_-]{0,30}$")
var macPattern = regexp.MustCompile("^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
var blocked = errors.New("Действие заблокировано для служебного, основного или неподдерживаемого подключения.")
var stale = errors.New("Настройки изменились. Обновите данные и подтвердите заново.")

func txt(d object, k string) string { s, _ := d[k].(string); return strings.TrimSpace(s) }
func num(d object, k string) int {
	// JSON numbers are float64. Scanning their formatted exponent notation
	// as an integer used to turn 2147483647 (never connected) into 2.
	switch v := d[k].(type) {
	case float64:
		if i := int(v); float64(i) == v {
			return i
		}
	case int:
		return v
	default:
		if i, err := strconv.Atoi(fmt.Sprint(v)); err == nil {
			return i
		}
	}
	return 0
}
func yes(v any) bool {
	switch fmt.Sprint(v) {
	case "true", "1", "yes", "up", "connected":
		return true
	}
	return false
}
func listOf(v any) []object {
	a, _ := v.([]any)
	out := []object{}
	for _, it := range a {
		if o, ok := it.(object); ok {
			out = append(out, o)
		}
	}
	return out
}
func filterConfig(raw string) (map[string]string, []string) {
	blocks := map[string]string{}
	current := ""
	choices := []string{"default"}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		f := strings.Fields(line)
		if line == "!" || line == "exit" {
			current = ""
			continue
		}
		if len(f) == 2 && f[0] == "interface" {
			current = f[1]
		}
		if len(f) >= 3 && f[0] == "ip" && f[1] == "policy" && pol.MatchString(f[2]) {
			current = f[2]
			if _, exists := blocks[current]; !exists {
				choices = append(choices, current)
			}
		}
		if current != "" {
			blocks[current] += line + "\n"
		}
	}
	sort.Strings(choices[1:])
	return blocks, choices
}
func singlePeer(block string) string {
	var peer string
	for _, line := range strings.Split(block, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "wireguard" && f[1] == "peer" {
			if peer != "" || keyBytes(f[2]) == nil {
				return ""
			}
			peer = f[2]
		}
	}
	return peer
}
func usesInterface(block, id string) bool {
	for _, ln := range strings.Split(block, "\n") {
		f := strings.Fields(ln)
		if len(f) >= 3 && f[0] == "permit" && f[1] == "global" && f[2] == id {
			return true
		}
	}
	return false
}

var version5 = regexp.MustCompile("(^|[ ])5[.][0-9]")

type state struct {
	access       accessInventory
	allPolicies  []string
	resettable   map[string]bool
	gateways     []string
	managementID string
	publicKeys   map[string]string
	report
	cfg            string
	blocks         map[string]string
	protectedFound bool
}

func (s state) lookup(id string) *link {
	for _, v := range s.Links {
		if v.ID == id {
			return &v
		}
	}
	return nil
}
func (s state) client(mac string) *clientRow {
	for _, v := range s.Clients {
		if v.Mac == mac {
			return &v
		}
	}
	return nil
}
func readState(a api, q command) (state, error) {
	s := state{publicKeys: map[string]string{}, resettable: map[string]bool{}}
	v, e := a.get("version")
	if e != nil {
		return s, e
	}
	s.Model = txt(v, "model")
	if s.Model == "" {
		s.Model = txt(v, "device")
	}
	s.OS = txt(v, "title")
	if s.OS == "" {
		s.OS = txt(v, "release")
	}
	if s.Model == "" || s.OS == "" || q.Model != "" && s.Model != q.Model {
		return s, errors.New("Не удалось подтвердить модель роутера.")
	}
	sys, e := a.get("system")
	if e != nil {
		return s, e
	}
	s.Uptime = num(sys, "uptime")
	s.Health = healthText(sys)
	var internet any
	if q.Op == "read" || q.Op == "control" {
		if status, err := a.get("internet/status"); err == nil {
			v := status["internet"]
			if v == nil {
				v = status["connected"]
			}
			internet = v
			s.Health += "\nИнтернет · " + internetText(v)
		} else if err == limited {
			return s, err
		}
	}
	ifaces, e := a.get("interface")
	if e != nil {
		return s, e
	}
	hosts, e := a.get("ip/hotspot")
	if e != nil {
		return s, e
	}
	if q.Op != "read" {
		reader, ok := a.(interface{ config() (string, error) })
		if !ok {
			return s, noAuth
		}
		s.cfg, e = reader.config()
		if e != nil {
			if q.Op != "control" {
				return s, e
			}
			q.Op = "read"
			s.cfg = ""
			s.Message = "Доступен только просмотр. Не удалось прочитать конфигурацию роутера."
		}
		s.blocks, s.allPolicies = filterConfig(s.cfg)
	}
	for id, it := range ifaces {
		obj, ok := it.(object)
		if !ok {
			continue
		}
		if yes(obj["defaultgw"]) {
			s.gateways = append(s.gateways, id)

		}
		name := txt(obj, "description")
		typ := strings.ToLower(txt(obj, "type") + " " + id)
		vpn := false
		for _, prefix := range []string{"wireguard", "openvpn", "l2tp", "ipsec", "sstp", "pptp", "ikev2", "zerotier", "openconnect"} {
			vpn = vpn || strings.Contains(typ, prefix)
		}
		if !vpn {
			continue
		}
		item := link{ID: id, Name: name, IP: txt(obj, "address"), MTU: num(obj, "mtu"), Active: yes(obj["connected"]), Enabled: yes(obj["state"])}
		if obj["connected"] == nil && q.Op == "read" {
			item.Active = yes(obj["link"])
		}
		if item.Name == "" {
			item.Name = id
		}
		wg, _ := obj["wireguard"].(object)
		s.publicKeys[id] = txt(wg, "public-key")
		peers := listOf(wg["peer"])
		item.Detailed = peerText(peers)
		if len(peers) > 0 {
			item.Active = false
			for _, p := range peers {
				item.Active = item.Active || yes(p["online"])
			}
		}
		item.Status = tunnelStatus(item, obj, peers)
		if hint := exchangeHint(item, peers); hint != "" {
			item.Detailed = strings.TrimSpace(item.Detailed + "\n" + hint)
		}
		b := s.blocks[id]
		match := item.IP == q.Router || strings.Contains(b, "ip address "+q.Router+" ")
		mgmt := match || strings.HasPrefix(strings.ToLower(name), "домсеть") || strings.HasPrefix(strings.ToLower(name), "domset") || strings.Contains(b, "ip access-group DS_")
		if match && wire.MatchString(id) && b != "" {
			s.protectedFound = true
			s.managementID = id
		}
		item.Protected = mgmt || !wire.MatchString(id) || yes(obj["defaultgw"]) || strings.Contains(b, "wireguard listen-port") || len(peers) > 1 || q.Op != "read" && (b == "" || singlePeer(b) == "")
		for _, line := range strings.Split(b, "\n") {
			if strings.HasPrefix(line, "endpoint ") {
				value := strings.TrimPrefix(line, "endpoint ")
				if validEndpoint(value) {
					item.Endpoint = value
				}
			}
		}
		if item.Endpoint == "" {
			item.Protected = true
		}
		item.CascadeKey = cascadeKey(item, b, q.Host, q.Router)
		item.ServerIPv4 = publicPeer(item)
		s.Links = append(s.Links, item)
	}
	sort.Slice(s.Links, func(i, j int) bool { return s.Links[i].ID < s.Links[j].ID })
	registered := map[string]bool{}
	for _, line := range strings.Split(s.cfg, "\n") {
		f := strings.Fields(strings.ToLower(line))
		if len(f) >= 3 && f[0] == "known" && f[1] == "host" {
			for _, word := range f[2:] {
				if macPattern.MatchString(word) {
					registered[word] = true
				}
			}
		}
		if len(f) >= 3 && f[0] == "host" && (f[2] == "permit" || f[2] == "policy") {
			registered[f[1]] = true
		}
	}
	for _, h := range listOf(hosts["host"]) {
		c := clientRow{Mac: strings.ToLower(txt(h, "mac")), IP: txt(h, "ip"), Name: txt(h, "name"), Policy: txt(h, "policy"), Active: yes(h["active"])}
		c.IPv6Global = c.Active && scan6(h, 0) == v6Global
		c.Connection = clientConnection(h)
		iface, _ := h["interface"].(object)
		c.Segment = txt(iface, "description")
		if c.Segment == "" {
			c.Segment = txt(iface, "name")
		}
		if c.Segment == "" {
			c.Segment = "Сегмент неизвестен"
		}
		c.Mesh = yes(h["mesh"]) || yes(h["extender"])
		c.Vendor = txt(h, "vendor")
		if c.Vendor == "" {
			c.Vendor = txt(h, "manufacturer")
		}
		c.Kind = txt(h, "device-type")
		_, hasPolicy := h["policy"].(string)
		c.CanInspect = hasPolicy && canInspect(c) && c.IP != q.Router && !yes(h["router"]) && !yes(h["self"]) && (q.Profile != nil || q.Management != "")
		if c.Name == "" {
			c.Name = txt(h, "hostname")
		}
		if c.Name == "" {
			c.Name = "Устройство"
		}
		if c.Policy == "" {
			c.Policy = "default"
		}
		c.Protected = !macPattern.MatchString(c.Mac) || !hasPolicy || (!pol.MatchString(c.Policy) && c.Policy != "default") || c.IP == q.Router || yes(h["router"]) || yes(h["mesh"]) || yes(h["system"]) || yes(h["self"]) || yes(h["extender"]) || strings.Contains(strings.ToLower(c.Name), "keenetic")
		if v, ok := h["registered"]; (ok && !yes(v)) || (!ok && !registered[c.Mac]) {
			c.Protected = true
		}
		// A saved policy belongs to a registered MAC, even when it has no lease.
		// This exception applies only to restoring the default on retirement.
		s.resettable[c.Mac] = !c.Protected && c.Mac != "00:00:00:00:00:00"
		if ip, err := netip.ParseAddr(c.IP); err != nil || !ip.Is4() || !ip.IsPrivate() || strings.HasPrefix(c.Mac, "00:00:00:00:00:00") {
			c.Protected = true
			if c.Active {
				s.resettable[c.Mac] = false
			}
		}

		s.Clients = append(s.Clients, c)
	}
	sort.Slice(s.Clients, func(i, j int) bool { return s.Clients[i].Mac < s.Clients[j].Mac })
	if q.Op != "read" {
		s.buildPolicyChoices(ifaces)
		s.Writable = s.protectedFound && version5.MatchString(s.OS) && (q.Profile != nil || q.Management != "")
		for i, c := range s.Clients {
			if _, exists := s.PolicyLabels[c.Policy]; !exists {
				s.Clients[i].Protected = true
			}
			for _, l := range s.Links {
				if !l.Protected && exclusive(s.blocks[c.Policy], l.ID) {
					s.Clients[i].ExpectedExit = l.ID
				}
				if l.Protected && usesInterface(s.blocks[c.Policy], l.ID) {
					s.Clients[i].Protected = true
				}
			}
		}
		s.prepareAccess(q, listOf(hosts["host"]), ifaces)
		sort.Strings(s.gateways)
		var stable []string
		for _, id := range s.allPolicies {
			stable = append(stable, id, strings.Join(policyExits(s.blocks[id]), "\n"))
		}
		for i, t := range s.Links {
			s.Links[i].CanCreatePolicy = s.canMakePolicy(t)
			plan, reason := s.planRemoval(t)
			s.Links[i].DeleteBlock, s.Links[i].InPolicy = reason, len(plan.policies) > 0
			s.Links[i].DeleteNotice = plan.notice()
			s.Links[i].StartBlock = s.startBlock(t)
			s.Links[i].CanRecover, s.Links[i].Recovery = s.recoveryHint(t)
			stable = append(stable, reason, s.Links[i].StartBlock, s.Links[i].DeleteNotice)
			stable = append(stable, plan.detach...)
			stable = append(stable, plan.prune...)
		}
		// Fingerprint only the specific settings concerned, never a secret or full config.
		for _, t := range s.Links {
			stable = append(stable, fmt.Sprintf("%q %q %q %d %v %v %q %q", t.ID, t.Name, t.IP, t.MTU, t.Enabled, t.Protected, t.Endpoint, singlePeer(s.blocks[t.ID])))
		}
		for _, c := range s.Clients {
			stable = append(stable, fmt.Sprintf("%q %q %q %q %v", c.Mac, c.Name, c.IP, c.Policy, c.Protected), s.accessProof(c.Mac))
		}
		d, _ := json.Marshal([]any{q.Host, q.Router, s.Model, s.OS, stable, s.PolicyLabels, s.Policies, s.gateways})
		s.Revision = fmt.Sprintf("%x", sha256.Sum256(d))
	}
	if q.Profile == nil {
		s.Overview = summarizeSite(s.Links, s.Clients, internet)
	}
	if q.trace != nil {
		q.trace.compare(ifaces, s.Uptime)
	}
	if q.trace != nil {
		s.sample = makeFrame(s, ifaces, hosts)
	}
	s.WAN = wan4(ifaces)
	s.activePoints, s.pointsKnown = activeAPs(ifaces)
	s.IPv6 = detect6(ifaces, listOf(hosts["host"]))
	return s, nil
}
func network(p netip.Prefix) string {
	return p.Addr().String() + " " + net.IP(net.CIDRMask(p.Bits(), 32)).String()
}
func setup(id, name string, c config) []string {
	a := "interface " + id + " "
	b := a + "wireguard peer " + c.Peer
	lines := []string{a + "down", a + "description " + name, a + "security-level public", a + "ip address " + network(c.Prefix), a + fmt.Sprintf("ip mtu %d", c.MTU), a + "wireguard private-key " + c.Key}
	if len(c.ASC) > 0 {
		lines = append(lines, a+"wireguard asc "+strings.Join(c.ASC, " "))
	}
	lines = append(lines, b, b+" endpoint "+c.Endpoint)
	if c.PSK != "" {
		lines = append(lines, b+" preshared-key "+c.PSK)
	}
	for _, r := range c.Routes {
		p, _ := netip.ParsePrefix(r)
		lines = append(lines, b+" allow-ips "+network(p))
	}
	if c.Keep > 0 {
		lines = append(lines, b+fmt.Sprintf(" keepalive-interval %d", c.Keep))
	}
	return lines
}
func bind(mac, p string) string {
	if p == "default" {
		return "no ip hotspot host " + mac + " policy"
	}
	return "ip hotspot host " + mac + " policy " + p
}
func operate(a api, q command) (report, error) {
	s, e := readState(a, q)
	if e != nil {
		return report{}, e
	}
	if q.Op == "read" || q.Op == "control" {
		return s.report, nil
	}
	if !q.Confirm || s.Revision != q.Revision || s.Model != q.Model {
		return report{}, stale
	}
	if !s.protectedFound || !version5.MatchString(s.OS) {
		return report{}, errors.New("Для записи необходима ОС 5.x и подтверждённый адрес интерфейса VPN управления.")
	}
	if q.Profile == nil && q.Management == "" {
		return report{}, errors.New("Изменения доступны через отдельный VPN управления.")
	}
	id := q.ID
	item := s.lookup(id)
	prefix := "interface " + id + " "
	var lines, undo []string
	var verify func(state) bool
	var c config
	switch q.Op {
	case "recoverVPN":
		return recoverVPN(a, s, q)
	case "schedule", "clearSchedule":
		return changeWindow(a, s, q)
	case "blockInternet", "restoreInternet":
		return changeInternet(a, s, q)
	case "retire":
		if item == nil {
			return report{}, blocked
		}
		return retire(a, s, q, *item)
	case "create":
		c, e = clientConfig(q)
		if e != nil {
			return report{}, e
		}
		if !safeName.MatchString(q.Name) || strings.HasPrefix(strings.ToLower(q.Name), "domset") {
			return report{}, errors.New("Имя до 31 знака. Используйте буквы, цифры, дефис или подчёркивание.")
		}
		if err := conflict(s, c, q.Name); err != nil {
			return report{}, err
		}
		if strings.Contains(s.cfg, "ip address "+c.IP+" ") || (c.native == nil && strings.Contains(s.cfg, "wireguard peer "+c.Peer)) || strings.Contains(s.cfg, "description "+q.Name+"\n") {
			return report{}, errors.New("Имя, адрес или пир уже используется. Проверьте конфигурацию.")
		}
		routerIP, err := netip.ParseAddr(q.Router)
		if err != nil || c.Prefix.Contains(routerIP) || strings.HasPrefix(strings.ToLower(q.Name), "домсеть") {
			return report{}, blocked
		}
		for _, line := range strings.Split(s.cfg, "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || f[0] != "ip" || f[1] != "address" {
				continue
			}
			existing, e := netip.ParseAddr(f[2])
			mask := net.ParseIP(f[3]).To4()
			if e != nil || !existing.Is4() || mask == nil {
				continue
			}
			bits, width := net.IPMask(mask).Size()
			if width == 32 && bits != 0 && c.Prefix.Overlaps(netip.PrefixFrom(existing, bits)) {
				return report{}, errors.New("Адресная сеть пересекается с настроенным интерфейсом. Проверьте адрес и маску.")
			}
		}
		id = ""
		for n := 0; n < 64; n++ {
			candidate := fmt.Sprintf("Wireguard%d", n)
			if s.lookup(candidate) == nil && s.blocks[candidate] == "" && !strings.Contains(s.cfg, candidate) {
				id = candidate
				break
			}
		}
		if id == "" {
			return report{}, blocked
		}
		if c.native != nil {
			return createNative(a, s, q, id, c)
		}
		if e = a.apply([]string{"interface " + id}); e != nil {
			return report{}, errors.New("Не подтверждено создание интерфейса. Обновите состояние перед повтором.")
		}
		lines = setup(id, q.Name, c)
		undo = []string{"no interface " + id}
		verify = func(t state) bool {
			v := t.lookup(id)
			b := t.blocks[id]
			if v == nil || v.Name != q.Name || v.Enabled || v.MTU != c.MTU || v.Protected ||
				singlePeer(b) != c.Peer || v.Endpoint != c.Endpoint ||
				!strings.Contains(b, "ip address "+network(c.Prefix)+"\n") || strings.Contains(b, "ip global") ||
				(c.Keep > 0 && !strings.Contains(b, fmt.Sprintf("keepalive-interval %d\n", c.Keep))) {
				return false
			}
			for _, r := range c.Routes {
				p, _ := netip.ParsePrefix(r)
				if !strings.Contains(b, "allow-ips "+network(p)+"\n") {
					return false
				}
			}
			if q.Cascade != nil && (v.CascadeKey == "" || !t.preserved(s, id)) {
				return false
			}
			return len(c.ASC) == 0 || strings.Contains(b, "wireguard asc ")
		}
	case "start", "stop", "delete", "edit":
		if item == nil || item.Protected || !wire.MatchString(id) {
			return report{}, blocked
		}
		switch q.Op {
		case "start", "stop":
			want := q.Op == "start"
			if want && item.StartBlock != "" {
				return report{}, errors.New(item.StartBlock)
			}
			if want == item.Enabled {
				return report{}, stale
			}
			on, off := "up", "down"
			if !want {
				on, off = off, on
			}
			lines = []string{prefix + on}
			undo = []string{prefix + off}
			verify = func(t state) bool {
				v := t.lookup(id)
				return v != nil && v.Enabled == want && !v.Protected && singlePeer(s.blocks[id]) == singlePeer(t.blocks[id])
			}
		case "edit":
			if item.Enabled || q.MTU < 576 || q.MTU > 1500 || item.MTU < 576 || item.MTU > 1500 {
				return report{}, errors.New("Выключите туннель. MTU должен быть от 576 до 1500.")
			}
			if q.Cascade != nil {
				if item.CascadeKey == "" || q.Endpoint != item.Endpoint || q.MTU != item.MTU || item.Active {
					return report{}, cascadeBlocked
				}
				q.Endpoint, e = cascadeEndpoint(item.Endpoint, *q.Cascade)
				if e != nil {
					return report{}, e
				}
			}
			if q.MTU != item.MTU {
				lines = []string{prefix + fmt.Sprintf("ip mtu %d", q.MTU)}
				undo = []string{prefix + fmt.Sprintf("ip mtu %d", item.MTU)}
			}
			peer := singlePeer(s.blocks[id])
			if q.Endpoint == "" {
				q.Endpoint = item.Endpoint
			}
			if q.Endpoint != item.Endpoint {
				if !validEndpoint(q.Endpoint) || !validEndpoint(item.Endpoint) || peer == "" {
					return report{}, errors.New("Укажите корректное имя сервера или IPv4 и порт через двоеточие.")
				}
				path := prefix + "wireguard peer " + peer + " endpoint "
				lines = append(lines, path+q.Endpoint)
				undo = append(undo, path+item.Endpoint)
			}
			if len(lines) == 0 {
				return report{}, errors.New("Параметры не изменились.")
			}
			verify = func(t state) bool {
				v := t.lookup(id)
				if v == nil || v.Protected || v.Enabled || v.MTU != q.MTU || v.Endpoint != q.Endpoint || singlePeer(t.blocks[id]) != peer {
					return false
				}
				if q.Cascade != nil {
					expected := strings.Replace(s.blocks[id], "\nendpoint "+item.Endpoint+"\n", "\nendpoint "+q.Endpoint+"\n", 1)
					return v.CascadeKey != "" && !v.Active && t.blocks[id] == expected && len(t.Links) == len(s.Links) && t.unchangedOutside(s, id)
				}
				return true
			}
		case "delete":
			if why, _ := s.deleteBlock(*item); why != "" {
				return report{}, errors.New(why)
			}
			lines = []string{"no interface " + id}
			verify = func(t state) bool { return t.lookup(id) == nil && t.blocks[id] == "" }
		}
	case "assignVPN":
		return assignVPN(a, s, q)
	case "assignGroup":
		return assignGroup(a, s, q)
	case "assign":
		c := s.client(q.Mac)
		if c == nil || c.Protected || !macPattern.MatchString(q.Mac) || c.Policy == q.Policy {
			return report{}, blocked
		}
		if !slices.Contains(s.Policies, q.Policy) || (!pol.MatchString(q.Policy) && q.Policy != "default") {
			return report{}, stale
		}
		for _, l := range s.Links {
			if l.Protected && usesInterface(s.blocks[q.Policy], l.ID) {
				return report{}, blocked
			}
		}
		lines = []string{bind(q.Mac, q.Policy)}
		undo = []string{bind(q.Mac, c.Policy)}
		verify = func(t state) bool {
			row := t.client(q.Mac)
			return row != nil && !row.Protected && row.IP == c.IP && row.Policy == q.Policy
		}
	default:
		return report{}, blocked
	}
	err := a.apply(lines)
	after, readErr := readState(a, q)
	if readErr != nil {
		return report{}, errors.New("Ответ потерян. Сохранение не выполнялось. Обновите объект и проверьте изменения.")
	}
	if errors.Is(err, transient) {
		// No command replay or compensating write after an ambiguous response.
		again, checkErr := readState(a, q)
		if checkErr != nil || !after.protectedFound || !again.protectedFound ||
			after.managementID != s.managementID || again.managementID != s.managementID ||
			after.Revision != again.Revision || !verify(after) || !verify(again) {
			return report{}, errors.New("Ответ потерян. Изменение не подтверждено. Обновите состояние перед повтором.")
		}
		after, err = again, nil
	}
	if err != nil || !after.protectedFound || !verify(after) {
		if after.Revision == s.Revision && q.Op != "create" {
			return report{}, errors.New("Команда не применена. Проверьте права и настройки роутера.")
		}
		if q.Op == "assign" && !verify(after) {
			return report{}, errors.New("Назначение не подтверждено. Проверьте политику устройства.")
		}
		if item != nil && q.Op != "delete" && q.Op != "create" {
			updated := after.lookup(id)
			if q.Cascade != nil && (updated == nil || updated.Enabled || updated.Active || updated.Endpoint != q.Endpoint || s.managementID != after.managementID) {
				return report{}, errors.New("Состояние туннеля изменилось. Сохранение и повторная запись не выполнялись. Проверьте адрес подключения.")
			}
			if updated == nil || updated.Protected || singlePeer(s.blocks[id]) != singlePeer(after.blocks[id]) {
				return report{}, errors.New("Подключение изменилось. Проверьте его вручную.")
			}
		}
		if len(undo) > 0 && after.protectedFound {
			if q.Op == "create" && after.lookup(id) != nil && after.lookup(id).Name != q.Name {
				return report{}, errors.New("Не подтверждено имя нового интерфейса. Проверьте его вручную.")
			}
			if a.apply(undo) == nil {
				if again, er := readState(a, q); er == nil && again.Revision == s.Revision {
					return report{}, errors.New("Изменение не подтверждено. Прежнее состояние восстановлено.")
				}
			}
		}
		return report{}, errors.New("Проверка не прошла. Обновите состояние и проверьте роутер вручную.")
	}
	if a.apply([]string{"system configuration save"}) != nil {
		return report{}, errors.New("Изменение обнаружено, сохранение не подтверждено. Проверьте роутер.")
	}
	after.Message = "Изменения проверены и сохранены"
	return after.cascadeResult(q, id), nil
}
