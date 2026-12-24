package main

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// No dial, SSH, router operations or stored credentials in this path.
type onboarding struct{ Mode, Server, Port, Segment string }
type reserveProfile struct{ Router, Config string }

func onboard(q command) (report, error) {
	if q.Confirm || q.Token != "" || q.User != "" || q.Management != "" || q.Profile != nil || q.Standby != nil || len(q.NewPassword) > 0 || q.Onboard == nil {
		return report{}, blocked
	}
	p := *q.Onboard
	if q.Op == "importLocalProfile" && (p.Mode == "vpn" || p.Mode == "awg" || p.Mode == "domset") {
		// Decode the caller's own file for local Keychain insertion. Ignore names in comments.
		s, e := inspectManagement(q.File, "")
		if p.Mode == "domset" {
			s, e = inspectHub(q.File, "")
		}
		if e != nil {
			return report{}, e
		}
		if p.Mode == "awg" && !s.Amnezia {
			return report{}, errors.New("У выбранного файла нет параметров AmneziaWG. Выберите VPN управления.")
		}
		c, e := parseConfig(q.File)
		if e != nil {
			return report{}, e
		}
		profile, e := validatedManagement(Profile{Router: s.Router, Host: "offline.invalid"}, c)
		if e != nil {
			return report{}, e
		}
		return report{Imported: &profile}, nil
	}
	if q.Op != "onboard" || q.File != "" {
		return report{}, blocked
	}
	var text string
	switch p.Mode {
	case "lan":
		text = "Подключитесь к сети своего роутера. Сверьте имя сертификата HTTPS в локальной панели. Для просмотра в своей сети VPS не требуется."
	case "vpn", "awg":
		text = "Нужен отдельный клиентский .conf для этого устройства. В AllowedIPs укажите только адрес панели /32. Сверьте имя HTTPS на самом роутере. Общий профиль для выхода в интернет не подходит."
		if p.Mode == "awg" {
			text = "Проверьте наличие параметров AmneziaWG.\n" + text
		}
	case "vps", "hub":
		server, e := netip.ParseAddr(p.Server)
		if e != nil || !publicDestination(p.Server) || server.String() != p.Server {
			return report{}, errors.New("Укажите публичный IPv4 узла без порта. Частный адрес и CGNAT для узла не подходят.")
		}
		port, e := strconv.ParseUint(p.Port, 10, 16)
		if e != nil || port < 1024 || strconv.Itoa(int(port)) != p.Port {
			return report{}, errors.New("Выберите отдельный порт UDP от 1024 до 65535.")
		}
		n, e := strconv.Atoi(p.Segment)
		if e != nil || n < 1 || n > 254 || strconv.Itoa(n) != p.Segment {
			return report{}, errors.New("Номер сети должен быть от 1 до 254.")
		}
		base := fmt.Sprintf("10.176.%d.", n)
		text = fmt.Sprintf("Узел %s:%d · UDP\nПанель %s2 · клиент %s3\nСверьте, что сеть %s0/24 свободна на обоих концах.\n", p.Server, port, base, base, base)
		if p.Mode == "vps" {
			text += fmt.Sprintf("В комплекте DomSet Hub для Linux VPS сначала проверьте свободный порт\nsudo ./domset-hub check %s %d %d\nПроверьте сети и UDP-порт Docker. Затем выполните prepare для WireGuard или prepare-awg для AmneziaWG с теми же параметрами без sudo. Запуск узла требует отдельного подтверждения на VPS.", p.Server, port, n)
		} else {
			text += fmt.Sprintf("Создайте комплект на доверенном компьютере с утилитой ДомСети\n./domset-hub central %s %d %d\nНа центральном Keenetic подключите hub.conf. Разрешите пересылку только от клиентов к панели по TCP 443. Закройте прочие направления.", p.Server, port, n)
		}
		text += "\nНа объекте импортируйте router.conf без маршрута по умолчанию. Проверьте правила межсетевого экрана и локальный доступ. Для клиента выберите client.conf. Не открывайте веб-панель в интернете."
	default:
		return report{}, blocked
	}
	return report{Message: text}, nil
}

// Spend the existing retry budget only on a second previously enrolled tunnel.
func eligibleReserve(q command, r *reserveProfile, t *pollTrace) bool {
	if r == nil || q.Op != "read" || q.Profile != nil || q.PrivateRead || q.FirstLogin || q.Confirm ||
		q.Pin == "" || strings.TrimSpace(q.Model) == "" || q.Management == "" || len(q.NewPassword) > 0 ||
		t.connected || t.verified || t.replied || t.authUncertain || !t.vpn || r.Config == q.Management {
		return false
	}
	a, err := inspectManagement(q.Management, "")
	if err != nil || a.Router != q.Router {
		return false
	}
	b, err := inspectManagement(r.Config, "")
	if err != nil || b.Router != r.Router {
		return false
	}
	primary, _ := parseConfig(q.Management)
	next, _ := parseConfig(r.Config)
	return primary.Key != next.Key
}

// inspectHub handles only local files. The panel hostname, pinned key and
// login remain bound to the existing site, regardless of comments in the file.
func inspectHub(file, previous string) (managementSetup, error) {
	var zero managementSetup
	if len(file) > 65536 {
		return zero, tooLarge
	}
	s, e := inspectManagement(file, "")
	if e != nil {
		return zero, e
	}
	c, e := parseConfig(file)
	if e != nil || len(c.DNS) > 0 || c.dual || !publicDestination(s.Server) {
		return zero, badFile
	}
	ip := c.Prefix.Addr().As4()
	port, e := strconv.ParseUint(s.Port, 10, 16)
	if e != nil || port < 1024 || ip[0] != 10 || ip[1] != 176 || ip[2] == 0 || ip[2] == 255 || ip[3] < 3 || ip[3] > 254 || s.Router != fmt.Sprintf("10.176.%d.2", ip[2]) {
		return zero, errors.New("Выберите клиентский .conf DomSet Hub для этого устройства. Проверьте номер сети и адрес панели.")
	}
	if previous != "" {
		old, e := parseConfig(previous)
		if e != nil || old.Key == c.Key || old.Peer == c.Peer || old.PSK == c.PSK || old.Endpoint == c.Endpoint {
			return zero, errors.New("Для Hub нужен отдельный узел или порт и отдельные ключи. Прежний VPN сохранён.")
		}
		if _, e = inspectManagement(previous, ""); e != nil {
			return zero, e
		}
	}
	return s, nil
}
