package main

// Parse an export locally. No commands, includes, URLs or scripts from an export are executed.
import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxFile = 512 << 10

type config struct {
	native                       map[string]string
	dual                         bool
	high                         int
	Key, Peer, PSK, Endpoint, IP string
	Prefix                       netip.Prefix
	MTU, Keep                    int
	Routes, DNS                  []string
	ASC                          []string
	Options                      map[string]string
}

var badFile = errors.New("Нужен один клиентский профиль WireGuard или AmneziaWG. Проверьте разделы Interface и Peer.")
var tooLarge = errors.New("Файл слишком большой или повреждён.")
var digits = regexp.MustCompile("^[0-9]{1,10}$")
var domain = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.-]{0,251}[A-Za-z0-9]$")
var packet = regexp.MustCompile("^(<(0x[0-9a-fA-F]+|[a-zA-Z]{1,5}( [0-9]{1,5})?)>)+$")

func keyBytes(s string) []byte {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != 32 || bytes.Equal(b, make([]byte, 32)) || base64.StdEncoding.EncodeToString(b) != s {
		return nil
	}
	return b
}
func extractFile(b []byte, depth int) (string, error) {
	if depth > 6 || len(b) > maxFile {
		return "", tooLarge
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	if len(b) > 6 && b[4] == 0x78 && binary.BigEndian.Uint32(b[:4]) <= maxFile {
		z, e := zlib.NewReader(bytes.NewReader(b[4:]))
		if e != nil {
			return "", badFile
		}
		defer z.Close()
		plain, e := io.ReadAll(io.LimitReader(z, maxFile+1))
		if e != nil || uint32(len(plain)) != binary.BigEndian.Uint32(b[:4]) {
			return "", tooLarge
		}
		return extractFile(plain, depth+1)
	}
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return "", badFile
	}
	s := strings.TrimSpace(string(b))
	if strings.HasPrefix(s, "vpn://") {
		t := strings.TrimRight(strings.TrimPrefix(s, "vpn://"), "=")
		raw, e := base64.RawURLEncoding.Strict().DecodeString(t)
		if e != nil {
			return "", badFile
		}
		return extractFile(raw, depth+1)
	}
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[{") {
		var root any
		if json.Unmarshal([]byte(s), &root) != nil {
			return "", badFile
		}
		var candidates []string
		forbidden := false
		var scan func(any, int)
		scan = func(v any, d int) {
			if d > 12 {
				forbidden = true
				return
			}
			switch x := v.(type) {
			case map[string]any:
				for k, item := range x {
					switch strings.ToLower(k) {
					case "password", "sshkey", "ssh_key", "servercredentials", "credentials", "sshprivatekey", "sshpassword":
						forbidden = true
					case "config", "last_config", "lastconfig", "wgconfig", "awg", "wireguard", "wg", "amneziawg", "containers", "profiles", "configs":
						scan(item, d+1)
					}
				}
			case []any:
				for _, item := range x {
					scan(item, d+1)
				}
			case string:
				if strings.HasPrefix(strings.TrimSpace(x), "{") {
					var embedded any
					if json.Unmarshal([]byte(x), &embedded) != nil {
						forbidden = true
						return
					}
					scan(embedded, d+1)
				} else if strings.Contains(strings.ToLower(x), "[interface]") || strings.HasPrefix(x, "vpn://") {
					candidates = append(candidates, x)
				}
			}
		}
		scan(root, 0)
		if forbidden || len(candidates) != 1 {
			return "", errors.New("Экспортируйте один клиентский профиль без данных администратора сервера.")
		}
		return extractFile([]byte(candidates[0]), depth+1)
	}
	return s, nil
}
func integer(s string, min, max int) (int, error) {
	n, e := strconv.ParseUint(s, 10, 32)
	if e != nil || !digits.MatchString(s) || int(n) < min || int(n) > max {
		return 0, badFile
	}
	return int(n), nil
}
func validEndpoint(value string) bool {
	h, pt, e := net.SplitHostPort(value)
	if e != nil || !domain.MatchString(h) || strings.Contains(h, "..") || !strings.Contains(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	_, e = integer(pt, 1, 65535)
	return e == nil
}
func parseConfig(raw string) (config, error) {
	var c config
	s, e := extractFile([]byte(raw), 0)
	if e != nil {
		return c, e
	}
	m := map[string]string{}
	section := 0
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(strings.SplitN(ln, "#", 2)[0])
		if ln == "" || strings.HasPrefix(ln, ";") {
			continue
		}
		if strings.EqualFold(ln, "[Interface]") && section == 0 {
			section = 1
			continue
		}
		if strings.EqualFold(ln, "[Peer]") && section == 1 {
			section = 2
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if !ok || section == 0 || v == "" || len(v) > 2048 || m[k] != "" {
			return c, badFile
		}
		switch k {
		case "publickey", "endpoint", "allowedips", "persistentkeepalive", "presharedkey":
			if section != 2 {
				return c, badFile
			}
		case "headerprotectionkey", "contentpaddingaddition", "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts", "randomtrailers", "disablecookies", "privatekey", "address", "mtu", "dns", "listenport", "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5":
			if section != 1 {
				return c, badFile
			}
		default:
			return c, errors.New("В файле есть неподдерживаемые параметры. Скрипты и неизвестные поля запрещены.")
		}
		m[k] = v
	}
	if section != 2 || keyBytes(m["privatekey"]) == nil || keyBytes(m["publickey"]) == nil || m["privatekey"] == m["publickey"] || m["presharedkey"] != "" && keyBytes(m["presharedkey"]) == nil {
		return c, badFile
	}
	c.Key = m["privatekey"]
	c.Peer = m["publickey"]
	c.PSK = m["presharedkey"]
	if m["listenport"] != "" {
		return c, errors.New("Уберите ListenPort из клиентского профиля. Открывать порт на роутере не требуется.")
	}
	c.Endpoint = m["endpoint"]
	if !validEndpoint(c.Endpoint) {
		return c, badFile
	}
	ip := m["address"]
	if !strings.Contains(ip, "/") {
		ip += "/32"
	}
	c.Prefix, e = netip.ParsePrefix(ip)
	if e != nil || !c.Prefix.Addr().Is4() || !c.Prefix.Addr().IsPrivate() || c.Prefix.Bits() < 8 {
		return c, errors.New("Укажите один частный IPv4-адрес интерфейса с префиксом.")
	}
	c.IP = c.Prefix.Addr().String()
	c.MTU = 1280
	if m["mtu"] != "" {
		c.MTU, e = integer(m["mtu"], 576, 1500)
		if e != nil {
			return c, e
		}
	}
	if e = prepareNative(&c, m); e != nil {
		return c, e
	}
	if m["persistentkeepalive"] != "" && c.native != nil {
		c.Keep, c.high, e = parseBounds(m["persistentkeepalive"])
		if e != nil {
			return c, e
		}
	} else if m["persistentkeepalive"] != "" {
		c.Keep, e = integer(m["persistentkeepalive"], 0, 65535)
		if e != nil {
			return c, e
		}
	}
	for _, r := range strings.Split(m["allowedips"], ",") {
		p, e := netip.ParsePrefix(strings.TrimSpace(r))
		if e != nil || p != p.Masked() || len(c.Routes) >= 32 {
			return c, badFile
		}
		if !p.Addr().Is4() {
			if c.native != nil && !c.dual && p.String() == "::/0" {
				c.dual = true
				continue
			}
			return c, errors.New("В профиле есть IPv6. Эта версия не меняет IPv6-маршруты. Нужен отдельный профиль IPv4.")
		}
		c.Routes = append(c.Routes, p.String())
	}
	if len(c.Routes) == 0 {
		return c, badFile
	}
	if m["dns"] != "" {
		for _, d := range strings.Split(m["dns"], ",") {
			ip, e := netip.ParseAddr(strings.TrimSpace(d))
			if e != nil {
				return c, badFile
			}
			c.DNS = append(c.DNS, ip.String())
		}
	}
	c.Options = map[string]string{}
	extended := m["s3"] != "" || m["s4"] != ""
	for k, v := range m {
		if regexp.MustCompile("^(jc|jmin|jmax|[sh][1-4]|i[1-5])$").MatchString(k) {
			c.Options[k] = v
			if strings.HasPrefix(k, "i") || strings.Contains(v, "-") {
				extended = true
			}
		}
	}
	if len(c.Options) > 0 {
		for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"} {
			parts := strings.Split(m[k], "-")
			if len(parts) > 2 || len(parts) > 1 && !strings.HasPrefix(k, "h") {
				return c, badFile
			}
			var prev uint64
			for i, x := range parts {
				n, e := strconv.ParseUint(x, 10, 32)
				if e != nil || !digits.MatchString(x) || i > 0 && n <= prev || (!strings.HasPrefix(k, "h") && n > 1500) {
					return c, badFile
				}
				prev = n
			}
			c.ASC = append(c.ASC, m[k])
		}
		lo, _ := strconv.Atoi(m["jmin"])
		hi, _ := strconv.Atoi(m["jmax"])
		if lo > hi {
			return c, badFile
		}
		if extended {
			for _, k := range []string{"s3", "s4"} {
				v := m[k]
				if v == "" {
					v = "0"
				}
				if _, e = integer(v, 0, 1500); e != nil {
					return c, badFile
				}
				c.ASC = append(c.ASC, v)
			}
			last := 0
			for i := 1; i <= 5; i++ {
				if m[fmt.Sprintf("i%d", i)] != "" {
					last = i
				}
			}
			for i := 1; i <= last; i++ {
				v := m[fmt.Sprintf("i%d", i)]
				if !packet.MatchString(v) || len(v) > 512 {
					return c, badFile
				}
				c.ASC = append(c.ASC, "\""+v+"\"")
			}
		}
	}
	return c, nil
}
func (c config) summary() string {
	kind := "WireGuard"
	if len(c.ASC) > 0 {
		kind = "AmneziaWG"
	}
	if len(c.ASC) > 9 {
		kind += " · ASC+"
	}
	keep := fmt.Sprint(c.Keep)
	if c.native != nil {
		kind = "AmneziaWG 3.1"
		if c.high > c.Keep {
			keep += fmt.Sprintf("–%d", c.high)
		}
	}
	s := fmt.Sprintf("%s · %s\n%s · MTU %d · Keepalive %s с\nAllowedIPs IPv4: %s", kind, c.Endpoint, c.Prefix, c.MTU, keep, strings.Join(c.Routes, ", "))
	if c.dual {
		s += "\nAllowedIPs IPv6: ::/0"
	}
	if c.native != nil && len(c.DNS) > 0 {
		s += "\nDNS только для нового интерфейса · " + strings.Join(c.DNS, ", ")
	} else if len(c.DNS) > 0 {
		s += "\nСерверы DNS из файла не применяются."
	}
	return s + "\nТуннель создаётся выключенным. Основной маршрут и политики останутся прежними."
}
