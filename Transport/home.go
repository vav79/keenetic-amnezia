package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Home Assistant is a separate, user-selected HTTPS origin. It has no access to
// router credentials, router API clients, tunnel routes or a system proxy.
type homeInput struct {
	Origin, Secret, Site, ID, Desired, Proof string
	At                                       int64
}
type homeItem struct {
	ID, Name, Value, Proof string
	At                     int64
}
type haState struct {
	ID         string `json:"entity_id"`
	State      string `json:"state"`
	Changed    string `json:"last_changed"`
	Updated    string `json:"last_updated"`
	Attributes struct {
		Title string `json:"friendly_name"`
	} `json:"attributes"`
}

var homeID = regexp.MustCompile(`^(light|switch|fan)\.[a-z0-9_]{1,160}$`)
var haHost = regexp.MustCompile(`^[a-zA-Z0-9_.:\-]+$`)
var haBearer = regexp.MustCompile(`^[a-zA-Z0-9._~+/\-=]{16,}$`)
var haReadError = errors.New("Не удалось прочитать Home Assistant по HTTPS. Проверьте адрес, доступность сети и сертификат.")
var haUnknown = errors.New("Команда отправлена, результат не подтверждён. Прочитайте состояния заново. Повторной команды не было.")
var haChanged = errors.New("Состояние или сеанс изменились. Прочитайте список и выберите действие заново.")

func (in homeInput) describe(s haState, at int64) homeItem {
	title := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, s.Attributes.Title)
	if len([]rune(title)) > 96 {
		title = string([]rune(title)[:96])
	}
	if title == "" {
		title = s.ID
	}
	v := homeItem{ID: s.ID, Name: title, Value: "Нет данных", At: at}
	if (s.State == "on" || s.State == "off") && s.Changed != "" {
		v.Value = s.State
		v.Proof = fingerprint([]any{in.Site, in.Origin, s.ID, s.State, title, s.Changed, s.Updated, at})
	}
	return v
}
func homeOperation(q command) (report, error) { return homeWithRoots(q, nil) }

// Only the isolated HTTPS fixture supplies custom roots. The subprocess protocol cannot set these.
func homeWithRoots(q command, roots *x509.CertPool) (report, error) {
	in := q.Home
	if in == nil || q.Profile != nil || q.Management != "" || q.Host != "" || q.Router != "" || q.Token != "" || q.User != "" || q.Digest != "" || q.V4Key != "" || q.Pin != "" || q.File != "" || len(q.NewPassword) != 0 || in.Site == "" || len(in.Site) > 512 || q.Confirm != (q.Op == "homeSwitch") {
		return report{}, blocked
	}
	u, err := url.Parse(in.Origin)
	if err != nil || u.Scheme != "https" || !haHost.MatchString(u.Hostname()) || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || strings.ContainsAny(in.Origin, "?#@%\\") || len(in.Origin) > 512 || u.Path != "" && u.Path != "/" || strings.HasSuffix(u.Host, ":") {
		return report{}, errors.New("Укажите только HTTPS-адрес Home Assistant с портом при необходимости. Без пути, логина и параметров.")
	}
	if len(in.Secret) > 4096 || !haBearer.MatchString(in.Secret) {
		return report{}, errors.New("Введите отдельный токен Home Assistant.")
	}
	origin := "https://" + u.Host
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	client := &http.Client{Timeout: 9 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(path string, body []byte, result any) error {
		method := http.MethodGet
		if body != nil {
			method = http.MethodPost
		}
		req, e := http.NewRequestWithContext(ctx, method, origin+"/api/"+path, bytes.NewReader(body))
		if e != nil {
			return haReadError
		}
		req.Header.Set("Authorization", "Bearer "+in.Secret)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, e := client.Do(req)
		if e != nil {
			return haReadError
		}
		defer resp.Body.Close()
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return errors.New("Home Assistant отклонил вход или не дал нужных прав.")
		}
		if resp.StatusCode != 200 {
			return haReadError
		}
		if result == nil {
			return nil
		}
		const limit = 8 << 20
		raw, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		defer clear(raw)
		if e != nil || len(raw) > limit || json.Unmarshal(raw, result) != nil {
			return errors.New("Список Home Assistant неполный или формат не поддерживается.")
		}
		return nil
	}
	now := time.Now().Unix()
	if q.Op == "homeRead" {
		var rows []haState
		if err := fetch("states", nil, &rows); err != nil {
			return report{}, err
		}
		items := []homeItem{}
		seen := map[string]bool{}
		for _, s := range rows {
			if !homeID.MatchString(s.ID) {
				continue
			}
			if seen[s.ID] || len(items) >= 500 {
				return report{}, errors.New("Список содержит повторы или более 500 управляемых объектов. Управление приостановлено.")
			}
			seen[s.ID] = true
			items = append(items, in.describe(s, now))
		}
		sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
		return report{Home: items, Message: fmt.Sprintf("Home Assistant · объектов %d · %s", len(items), time.Now().Format("15:04:05"))}, nil
	}
	if !homeID.MatchString(in.ID) || in.At > now || in.At < now-120 || len(in.Proof) != 64 || (in.Desired != "on" && in.Desired != "off") {
		return report{}, haChanged
	}
	var prior, after haState
	if err := fetch("states/"+in.ID, nil, &prior); err != nil {
		return report{}, err
	}
	if prior.ID != in.ID || in.describe(prior, in.At).Proof != in.Proof || prior.State == in.Desired || time.Now().Unix()-in.At > 120 {
		return report{}, haChanged
	}
	body, _ := json.Marshal(map[string]string{"entity_id": in.ID})
	domain, _, _ := strings.Cut(in.ID, ".")
	if err := fetch("services/"+domain+"/turn_"+in.Desired, body, nil); err != nil {
		return report{}, haUnknown
	}
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(600 * time.Millisecond)
		}
		if err := fetch("states/"+in.ID, nil, &after); err != nil || after.ID != in.ID {
			return report{}, haUnknown
		}
		if after.State == in.Desired {
			return report{Home: []homeItem{in.describe(after, time.Now().Unix())}, Message: "Home Assistant подтвердил состояние " + in.ID + ". Обновите список перед следующим действием."}, nil
		}
	}
	return report{}, haUnknown
}
