package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptrace"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Only observations made by this client. No VPS management connection or SSH login.
type pollTrace struct {
	vpn, handshake, connected, verified, replied, timeout, authUncertain bool
	previous                                                             string
	counters, notice                                                     string
}
type observation struct {
	OK, VPN                     bool
	Attempts, Millis            int
	Path, First, Notice, Reason string
}

func (p *pollTrace) path(ok bool) string {
	client := "Частная сеть"
	if p.vpn {
		if !(p.handshake || p.connected || p.verified || p.replied || ok) {
			return "До VPS · обмен не подтверждён\nПанель · нет данных"
		}
		client = "До VPS · VPN на связи"
	}
	result := "Панель · нет ответа"
	switch {
	case ok:
		result = "Панель · HTTPS и вход подтверждены"
	case p.replied:
		result = "Панель · HTTPS отвечает, опрос не завершён"
	case p.verified:
		result = "Панель · TLS установлен, нет полного ответа"
	case p.connected:
		result = "Панель · TCP установлен, TLS не подтверждён"
	case p.timeout:
		result = "Панель · тайм-аут TCP до начала TLS"
	}
	return client + "\n" + result
}

// One fresh session at most. Do not retry commands, enrollment or a login
// submission for which the application never received an HTTP response.
func monitored(q command, run func(command) (report, error), pause func(time.Duration)) report {
	if (q.Op != "read" && q.Op != "control") || q.Confirm {
		r, e := run(q)
		if e != nil {
			return report{Error: e.Error()}
		}
		return r
	}
	reserve := q.Standby
	q.Standby = nil
	start := time.Now()
	visit := &observation{VPN: q.Management != "" || q.Profile != nil}
	for {
		visit.Attempts++
		tr := &pollTrace{vpn: visit.VPN, previous: q.PreviousCounters}
		q.trace = tr
		r, err := run(q)
		if err != nil && errors.Is(err, transient) && !tr.authUncertain && !q.FirstLogin && len(q.NewPassword) == 0 &&
			visit.Attempts == 1 && (q.Pin != "" || q.Profile != nil) {
			visit.First = tr.path(false)
			if eligibleReserve(q, reserve, tr) {
				q.Management, q.Router = reserve.Config, reserve.Router
				visit.First = "Основной VPN недоступен. " + visit.First
			} else {
				reserve = nil
			}
			pause(1500 * time.Millisecond)
			continue
		}
		visit.OK = err == nil
		visit.Millis = int(time.Since(start).Milliseconds())
		visit.Path = tr.path(visit.OK)
		if err != nil {
			r = report{Error: err.Error()}
			if errors.Is(err, missingStartV4) {
				r.AuthIssue = "ndw4-no-challenge"
			}
			visit.Reason = checkReason(err, tr)
		} else {
			visit.Notice = tr.notice
			if visit.Attempts == 2 && reserve != nil {
				if r.Pin != q.Pin || r.Model != q.Model {
					return report{Error: pinError.Error()}
				}
				r.ReserveUsed = true
				r.Writable = false
				r.Revision = ""
				visit.Notice = strings.TrimSpace("Опрос через резервный VPN. Изменения доступны только по основному пути. " + visit.Notice)
				r.Message = visit.Notice
			}
			r.CounterState = tr.counters
			if r.sample != nil {
				if r.Security != nil && !r.Security.Partial {
					r.sample.Security = r.Security.Detail
				}
				r.Pulse = observe37(*r.sample, q.PreviousPulse, time.Now())
			}
		}
		r.Check = visit
		return r
	}
}

// Callbacks can outlive Do. Only their atomic values are read on its return.
func connectionTrace() (*httptrace.ClientTrace, *atomic.Bool) {
	established := &atomic.Bool{}
	return &httptrace.ClientTrace{
		TLSHandshakeStart: func() { established.Store(true) },
		GotConn:           func(httptrace.GotConnInfo) { established.Store(true) },
	}, established
}

type vpnCount struct {
	ID, Tag string
	RX, TX  uint64
}
type counterSnapshot struct {
	Uptime int
	Links  []vpnCount
}

// Only compare active, single-peer WireGuard interfaces. Hash the identity to
// avoid saving peer keys, profile names or endpoints in the comparison data.
func (p *pollTrace) compare(interfaces object, uptime int) {
	if len(interfaces) == 0 {
		return
	}
	now := counterSnapshot{Uptime: uptime}
	for id, raw := range interfaces {
		row, _ := raw.(object)
		if !wire.MatchString(id) || !yes(row["state"]) {
			continue
		}
		wg, _ := row["wireguard"].(object)
		peers := listOf(wg["peer"])
		if len(peers) != 1 || knownDown(peers[0]["enabled"]) {
			continue
		}
		peer := peers[0]
		rx, e := counter(peer["rxbytes"])
		tx, f := counter(peer["txbytes"])
		if e != nil || f != nil {
			continue
		}
		desc := txt(row, "description")
		hash := sha256.Sum256([]byte(strings.Join([]string{id, desc, txt(wg, "public-key"), txt(peer, "public-key")}, "\x00")))
		now.Links = append(now.Links, vpnCount{id, fmt.Sprintf("%x", hash[:16]), rx, tx})
	}
	sort.Slice(now.Links, func(i, j int) bool { return now.Links[i].ID < now.Links[j].ID })
	b, _ := json.Marshal(now)
	p.counters = string(b)
	var old counterSnapshot
	if len(p.previous) > 128000 || json.Unmarshal([]byte(p.previous), &old) != nil {
		return
	}
	if now.Uptime > 0 && old.Uptime > now.Uptime {
		p.notice = "Время работы уменьшилось. Возможна перезагрузка роутера."
		return
	}
	var reset []string
	for _, c := range now.Links {
		for _, prev := range old.Links {
			if prev.ID == c.ID && prev.Tag == c.Tag && (prev.RX > c.RX || prev.TX > c.TX) {
				reset = append(reset, c.ID)
				break
			}
		}
	}
	if len(reset) > 0 {
		p.notice = "Возможный сброс счётчиков VPN · " + strings.Join(reset, ", ")
	}
}

func checkReason(err error, p *pollTrace) string {
	switch {
	case errors.Is(err, limited):
		return "Панель ограничила частоту запросов (HTTP 429)"
	case strings.Contains(err.Error(), "HTTP 401"):
		return "Роутер отклонил вход (HTTP 401)"
	case strings.Contains(err.Error(), "HTTP 403"):
		return "Доступ запрещён (HTTP 403)"
	case strings.Contains(err.Error(), "сертификат") || strings.Contains(err.Error(), "Сертификат"):
		return "Сертификат не подтверждён"
	case p.authUncertain:
		return "Вход не подтверждён. Повтор остановлен."
	case errors.Is(err, transient) && p.replied:
		return "Связь прервалась во время опроса"
	case !p.replied && !p.connected && !p.timeout && !p.handshake:
		return "Не удалось подтвердить подключение"
	}
	return ""
}
