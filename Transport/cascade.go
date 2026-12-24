package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Amnezia Cloud Hosting forwards an externally assigned UDP socket to the
// existing AWG listener. The SSH/TCP mapping belongs to a different service.
var badCascade = errors.New("Введите публичный IPv4 и UDP-порт Каскада через двоеточие. Скопируйте левую часть строки UDP из кабинета Amnezia.")
var wrongCascade = errors.New("Правая часть строки UDP не совпадает с сервером профиля. Проверьте выбранный VPS и порт AmneziaWG.")
var cascadeBlocked = errors.New("Каскад доступен для клиентского туннеля AmneziaWG. Проверьте профиль и текущий адрес.")

func cascadeEndpoint(from, raw string) (string, error) {
	if !validEndpoint(from) {
		return "", cascadeBlocked
	}
	if len(raw) > 160 || strings.ContainsAny(raw, "\r\n\t\x00") {
		return "", badCascade
	}
	raw = strings.TrimSpace(strings.ReplaceAll(raw, "->", "→"))
	for _, label := range []string{"UDP-порт (VPN):", "UDP (VPN):", "UDP:"} {
		if strings.HasPrefix(raw, label) {
			raw = strings.TrimSpace(strings.TrimPrefix(raw, label))
			break
		}
	}
	left, right, pair := strings.Cut(raw, "→")
	addr, err := netip.ParseAddrPort(strings.TrimSpace(left))
	if err != nil || addr.Port() == 0 || !publicDestination(addr.Addr().String()) ||
		strings.HasPrefix(addr.Addr().String(), "192.88.99.") {
		return "", badCascade
	}
	host, _, _ := net.SplitHostPort(from)
	if host == addr.Addr().String() {
		return "", errors.New("Этот адрес уже указан в профиле. Убедитесь, что выбрали адрес VPN Каскада.")
	}
	if pair {
		// Never resolve a name locally or silently ignore a mismatched destination.
		target := strings.TrimSpace(right)
		if !validEndpoint(target) || !strings.EqualFold(target, from) {
			return "", wrongCascade
		}
	}
	return addr.String(), nil
}

func previewCascade(q command) (report, error) {
	if q.Cascade == nil || q.Confirm || q.File != "" || q.Host != "" || q.Router != "" ||
		q.Profile != nil || q.Management != "" || q.PrivateRead || q.Token != "" ||
		q.User != "" || q.Pin != "" || q.Digest != "" || q.V4Key != "" || len(q.NewPassword) > 0 {
		return report{}, blocked
	}
	to, err := cascadeEndpoint(q.Endpoint, *q.Cascade)
	if err != nil {
		return report{}, err
	}
	return report{Message: fmt.Sprintf("Каскад Amnezia\nРоутер → %s (UDP) → %s\nПроверьте, что выбрана строка UDP (VPN). Изменится только точка подключения. Выход в интернет останется через VPS.", to, q.Endpoint)}, nil
}

func clientConfig(q command) (config, error) {
	c, err := parseConfig(q.File)
	if err != nil || q.Cascade == nil {
		return c, err
	}
	if len(c.ASC) == 0 || q.Endpoint != c.Endpoint {
		return config{}, cascadeBlocked
	}
	to, err := cascadeEndpoint(c.Endpoint, *q.Cascade)
	if err != nil {
		return config{}, err
	}
	c.Endpoint = to
	if c.native != nil {
		c.native["endpoint"] = to
	}
	return c, nil
}

// A return address is local to this object, interface, peer and exact relay.
// A reused interface number or an out-of-band endpoint change must not match.
func cascadeKey(t link, block, host, router string) string {
	if t.Protected || !wire.MatchString(t.ID) || !validEndpoint(t.Endpoint) ||
		!strings.Contains("\n"+block, "\nwireguard asc ") {
		return ""
	}
	peer := singlePeer(block)
	if peer == "" {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join([]string{host, router, t.ID, t.IP, peer, t.Endpoint}, "\x00"))))
}

func (s state) cascadeResult(q command, id string) report {
	r := s.report
	if q.Cascade != nil {
		if t := s.lookup(id); t != nil {
			r.CascadeSavedKey = t.CascadeKey
			r.Message = "Каскад Amnezia сохранён. Туннель выключен. Для проверки включите его и проверьте обмен с сервером."
		}
	}
	return r
}
