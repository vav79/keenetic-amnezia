package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// A catalogue is a plan, never an identity. There is deliberately no field
// for trust pins, credentials, per-client addresses, receipts or commands.
type location struct{ Label, Lat, Lon string }
type tag struct{ Alias, Room, Kind, Vendor string }
type draft struct {
	Match                                int `json:",omitempty"` // 1-based position in local preview, never trusted from archive
	Name, Host, Router, HubHost, HubPort string
	Upstream                             bool
	First, Hub                           int
	Place                                location
	Inventory                            map[string]tag
}
type catalogue struct {
	FillMissing bool
	Password    string
	Archive     string
	Plans       []draft
	Existing    []draft
}

const prefix37 = "DOMSET1."
const maxArchiveSize = 512 * 1024

var badArchive = errors.New("Не удалось открыть файл. Проверьте пароль, версию и целостность архива.")
var badPlan = errors.New("Проверьте название, адреса, координаты и подписи объектов. Изменений нет.")

func plain(s string, max int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= max && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }) < 0
}
func validDomain(s string) bool {
	if s == "" {
		return true
	}
	if !hostPattern.MatchString(s) || !strings.Contains(s, ".") {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
	}
	return true
}
func coord(s string, limit float64) bool {
	f, err := strconv.ParseFloat(strings.ReplaceAll(s, ",", "."), 64)
	return len(s) <= 20 && err == nil && math.Abs(f) <= limit
}
func validDraft(d draft) bool {
	p := d.Place
	if !plain(d.Name, 70) || strings.TrimSpace(d.Name) == "" || !plain(p.Label, 80) || !validDomain(d.Host) || !validDomain(d.HubHost) || d.First < 0 || d.First > 2 || d.Hub < 0 || d.Hub > 3 || len(d.Inventory) > 512 {
		return false
	}
	if (p.Lat != "" || p.Lon != "") && (!coord(p.Lat, 90) || !coord(p.Lon, 180)) {
		return false
	}
	if d.Router != "" {
		a, e := netip.ParseAddr(d.Router)
		if e != nil || !a.Is4() || !a.IsPrivate() {
			return false
		}
	}
	if d.HubPort != "" {
		p, e := strconv.ParseUint(d.HubPort, 10, 16)
		if e != nil || p == 0 {
			return false
		}
	}
	for mac, t := range d.Inventory {
		if !macPattern.MatchString(mac) || mac == "00:00:00:00:00:00" || !strings.ContainsRune("02468ace", rune(mac[1])) || !plain(t.Alias, 64) || !plain(t.Room, 64) || !plain(t.Kind, 64) || !plain(t.Vendor, 64) {
			return false
		}
	}
	return true
}
func box37(password string, salt []byte) (cipher.AEAD, error) {
	pw := []byte(password)
	defer clear(pw)
	key := argon2.IDKey(pw, salt, 3, 64*1024, 4, 32)
	defer clear(key)
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func open37(password, file string) ([]draft, error) {
	if len(file) > maxArchiveSize || !strings.HasPrefix(file, prefix37) {
		return nil, badArchive
	}
	body := file[len(prefix37):]
	raw, e := base64.RawURLEncoding.Strict().DecodeString(body)
	if e != nil || len(raw) < 16+12+16 || strings.ContainsAny(body, "\r\n") {
		return nil, badArchive
	}
	a, e := box37(password, raw[:16])
	if e != nil {
		return nil, badArchive
	}
	buf, e := a.Open(nil, raw[16:28], raw[28:], []byte(prefix37))
	if e != nil {
		return nil, badArchive
	}
	defer clear(buf)
	var v []draft
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	if dec.Decode(&v) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, badArchive
	}
	return v, nil
}
func transfer(q command) (report, error) {
	t := q.Catalogue
	if t == nil || q.Confirm || q.Profile != nil || q.Management != "" || q.Token != "" || len(q.NewPassword) > 0 {
		return report{}, badPlan
	}
	defer func() { t.Password = "" }()
	if len(t.Password) > 512 || !utf8.ValidString(t.Password) || utf8.RuneCountInString(strings.TrimSpace(t.Password)) < 14 || len(utf16.Encode([]rune(t.Password))) > 128 {
		return report{}, errors.New("Задайте отдельный пароль файла от 14 до 128 знаков.")
	}
	plans := t.Plans
	if q.Op == "importPlans" {
		if len(plans) > 0 {
			return report{}, badArchive
		}
		var e error
		plans, e = open37(t.Password, t.Archive)
		if e != nil {
			return report{}, e
		}
	} else if q.Op != "exportPlans" || t.Archive != "" {
		return report{}, badPlan
	}
	if len(plans) < 1 || len(plans) > 128 {
		return report{}, errors.New("Выберите от 1 до 128 объектов для одного файла.")
	}
	for i := range plans {
		d := &plans[i]
		if d.Match != 0 || !validDraft(*d) {
			return report{}, badPlan
		}
		d.Name = strings.TrimSpace(d.Name)
		d.Host = strings.ToLower(d.Host)
		if d.Inventory == nil {
			d.Inventory = map[string]tag{}
		}
		if d.HubPort == "" {
			d.HubPort = "51820"
		}
	}
	if q.Op == "exportPlans" {
		buf, e := json.Marshal(plans)
		defer clear(buf)
		if e != nil || len(buf) > 390000 {
			return report{}, errors.New("Архив слишком большой. Экспортируйте меньше объектов.")
		}
		salt, nonce := make([]byte, 16), make([]byte, 12)
		if _, e = rand.Read(salt); e != nil {
			return report{}, badArchive
		}
		if _, e = rand.Read(nonce); e != nil {
			return report{}, badArchive
		}
		a, e := box37(t.Password, salt)
		if e != nil {
			return report{}, badArchive
		}
		raw := a.Seal(append(salt, nonce...), nonce, buf, []byte(prefix37))
		return report{Archive: prefix37 + base64.RawURLEncoding.EncodeToString(raw)}, nil
	}
	r := report{}
	names, hosts := map[string]bool{}, map[string]bool{}
	mark := func(d draft) bool {
		n, h := strings.ToLower(strings.TrimSpace(d.Name)), strings.ToLower(strings.TrimSpace(d.Host))
		if names[n] || h != "" && hosts[h] {
			return false
		}
		names[n] = true
		hosts[h] = true
		return true
	}
	for _, v := range t.Existing {
		names[strings.ToLower(strings.TrimSpace(v.Name))] = true
		hosts[strings.ToLower(strings.TrimSpace(v.Host))] = true
	}
	var lines []string
	updates := 0
	handled := map[int]bool{}
	for _, d := range plans {
		if t.FillMissing && d.Host != "" {
			// Only unique exact names + DNS host pairs may receive missing annotations.
			i := -1
			for j, existing := range t.Existing {
				if strings.EqualFold(existing.Host, d.Host) {
					if i != -1 || existing.Name != d.Name {
						i = -1
						break
					}
					i = j
				}
			}
			if _, err := netip.ParseAddr(d.Host); err != nil && i >= 0 && !handled[i] {
				handled[i] = true
				old := t.Existing[i]
				if old.Place.Label != "" {
					d.Place.Label = ""
				}
				if old.Place.Lat != "" || old.Place.Lon != "" {
					d.Place.Lat = ""
					d.Place.Lon = ""
				}
				for mac := range old.Inventory {
					delete(d.Inventory, strings.ToLower(mac))
				}
				if len(d.Inventory) > 0 || d.Place != (location{}) {
					d.Match = i + 1
					updates++
					r.Plans = append(r.Plans, d)
					lines = append(lines, fmt.Sprintf("• Дополнить · %s · %s · новых подписей %d", d.Name, d.Host, len(d.Inventory)))
				}
				continue
			}
		}
		if !mark(d) {
			continue
		}
		r.Plans = append(r.Plans, d)
		lines = append(lines, fmt.Sprintf("• %s  ·  %s  ·  подписей %d", d.Name, d.Host, len(d.Inventory)))
	}
	r.Message = fmt.Sprintf("Новых планов %d. Дополнить %d. Пропущено совпадений %d.\n", len(r.Plans)-updates, updates, len(plans)-len(r.Plans)) + strings.Join(lines, "\n") + "\nНовые планы без автовхода. Сверьте адреса перед подключением. У действующих объектов добавятся только отсутствующие подписи, группы и координаты."
	return r, nil
}
