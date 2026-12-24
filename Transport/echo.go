package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

func localExit(q command) (report, error) {
	if !q.Confirm || q.Profile != nil || q.Management != "" || q.Host != "" || q.Token != "" || q.User != "" || q.Digest != "" || q.V4Key != "" || q.File != "" {
		return report{}, blocked
	}
	fail := errors.New("Не удалось определить внешний IPv4 этого устройства. Проверьте доступность api.ipify.org.")
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	}}
	client := http.Client{Timeout: 8 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Get("https://api.ipify.org/")
	if e != nil {
		return report{}, fail
	}
	defer res.Body.Close()
	data, e := io.ReadAll(io.LimitReader(res.Body, 64))
	ip := strings.TrimSpace(string(data))
	if e != nil || len(data) >= 64 || res.StatusCode != 200 || !publicDestination(ip) {
		return report{}, fail
	}
	return report{Message: "Внешний IPv4 этого устройства · " + ip + "\n" + time.Now().Format("15:04:05") + " · api.ipify.org. Для проверки конкретного туннеля сопоставьте маршрут этого же устройства по Wi-Fi. Другие клиенты могут иметь другой адрес."}, nil
}
