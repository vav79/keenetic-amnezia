package main

import (
	"bytes"
	"context"
	"crypto/md5" // Digest length for the router account protocol
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/netip"
	"os"
	"strings"
	"time"
)

type command struct {
	Onboard       *onboarding
	Standby       *reserveProfile
	Cascade       *string `json:",omitempty"`
	FirstLogin    bool    // first password enrollment: no automatic repeat of the session
	ExplicitNDW2  bool    // explicit per-site preference, never selected on failure
	Frame         *frame37
	PreviousPulse string
	Catalogue     *catalogue
	Home          *homeInput
	CollectUPnP   bool
	PreviousUPnP  []portEvent
	Selected      []string
	Issued        int64
	V4Key         string
	NewPassword   []byte // ephemeral enrollment only, never part of a stored Site

	PreviousCounters                                                                                                      string
	trace                                                                                                                 *pollTrace
	DeviceIPs                                                                                                             []string
	AccessRecords                                                                                                         map[string]string
	PrivateRead                                                                                                           bool
	ExpectedIP                                                                                                            string
	Op, Host, Router, Token, Pin, Model, Management, File, Name, ID, Mac, Policy, Revision, User, Realm, Digest, Endpoint string
	Profile                                                                                                               *Profile
	MTU                                                                                                                   int
	Confirm                                                                                                               bool
}
type link struct {
	CascadeKey                            string `json:",omitempty"`
	CanRecover                            bool
	Recovery                              string
	Status                                string
	ChoiceName                            string
	InPolicy                              bool
	DeleteBlock, DeleteNotice, StartBlock string
	Detailed, ServerIPv4                  string
	CanCreatePolicy                       bool
	ID, Name, Endpoint, IP                string
	Active, Enabled, Protected            bool
	MTU                                   int
}
type clientRow struct {
	Window                                          string
	CanSchedule                                     bool
	Segment, Vendor, Kind                           string
	Mesh                                            bool
	ExpectedExit                                    string
	IPv6Global                                      bool
	Internet, AccessOp, AccessReceipt, AccessPolicy string
	Connection                                      string
	CanInspect                                      bool
	Mac, Name, IP, Policy                           string
	Active, Protected                               bool
}
type report struct {
	Imported                     *Profile         `json:",omitempty"`
	ReserveUsed                  bool             `json:",omitempty"`
	CascadeFrom, CascadeSavedKey string           `json:",omitempty"`
	AuthIssue                    string           `json:",omitempty"`
	Setup                        *managementSetup `json:",omitempty"`
	sample                       *frame37
	Pulse                        *pulse37      `json:",omitempty"`
	Plans                        []draft       `json:",omitempty"`
	Archive                      string        `json:",omitempty"`
	Home                         []homeItem    `json:",omitempty"`
	Review                       *visitAudit   `json:",omitempty"`
	UPnP                         *portHistory  `json:",omitempty"`
	Hardening                    *securityPlan `json:",omitempty"`
	Scheme, Enrollment           string        `json:",omitempty"`

	Check                                    *observation `json:",omitempty"`
	CounterState                             string       `json:",omitempty"`
	WAN                                      *wanInfo
	Security                                 *securityInfo
	activePoints                             []string
	pointsKnown                              bool
	IPv6                                     *ipv6Info     `json:",omitempty"`
	Overview                                 *siteOverview `json:",omitempty"`
	Snapshot                                 string
	Realm                                    string `json:",omitempty"`
	Health                                   string
	Route                                    *routeCheck `json:",omitempty"`
	Dual                                     bool
	Writable                                 bool
	PolicyLabels                             map[string]string
	Error, Message, Pin, Model, OS, Revision string
	Links                                    []link
	Clients                                  []clientRow
	Policies                                 []string
	Uptime                                   int
}
type object = map[string]any
type api interface {
	get(string) (object, error)
	apply([]string) error
}
type routerAPI struct {
	enrollment string

	trace             *pollTrace
	handshake         func() bool
	recoverBeforeRead bool
	failedRecovery    error
	reopen            func(string) (*routerAPI, error)
	retries           int
	hc                *http.Client
	host, token       string
	close             func()
	pin               string
}

func init() {
	if len(os.Args) == 2 && os.Args[1] == "--control" {
		time.AfterFunc(110*time.Second, func() { os.Exit(1) })
		func() {
			defer func() {
				if recover() != nil {
					json.NewEncoder(os.Stdout).Encode(report{Error: "Ошибка формата"})
				}
			}()
			var q command
			if json.NewDecoder(io.LimitReader(os.Stdin, 3500000)).Decode(&q) != nil {
				json.NewEncoder(os.Stdout).Encode(report{Error: "Неверные параметры"})
				return
			}
			result := monitored(q, execute, time.Sleep)
			json.NewEncoder(os.Stdout).Encode(result)
		}()
		os.Exit(0)
	}
}
func execute(q command) (report, error) {
	if q.Op == "onboard" || q.Onboard != nil || q.Op == "importLocalProfile" {
		return onboard(q)
	}
	if q.Op == "previewCascade" {
		return previewCascade(q)
	}
	if q.Cascade != nil {
		if q.Op != "create" && q.Op != "edit" {
			return report{}, blocked
		}
		if _, err := cascadeEndpoint(q.Endpoint, *q.Cascade); err != nil {
			return report{}, err
		}
	}
	if q.ExplicitNDW2 && (q.Token != "" || q.V4Key != "" || len(q.NewPassword) > 0 ||
		(q.Profile != nil && (q.Op == "probeAccount" || len(q.Profile.TLSPin) == 0 || q.Model == "")) ||
		(q.Op != "probeAccount" && (q.User == "" || q.Digest == "" || q.Realm == ""))) {
		clear(q.NewPassword)
		return report{}, blocked
	}
	if q.Op == "observe" && q.Frame != nil && !q.Confirm {
		return report{Pulse: observe37(*q.Frame, q.PreviousPulse, time.Now())}, nil
	}
	if q.Frame != nil {
		return report{}, blocked
	}
	if q.Op == "exportPlans" || q.Op == "importPlans" {
		return transfer(q)
	}
	if q.Catalogue != nil {
		return report{}, badPlan
	}
	if q.Op == "homeRead" || q.Op == "homeSwitch" {
		return report{}, errors.New("Home Assistant отложен до следующей версии.")
	}
	if q.Home != nil {
		return report{}, blocked
	}
	var r report
	if len(q.NewPassword) != 0 {
		defer clear(q.NewPassword)
		if q.Op != "read" || q.Pin == "" || q.Profile != nil || q.V4Key != "" || q.Digest != "" || q.Token != "" || q.User == "" || q.Confirm {
			return r, blocked
		}
	}
	if q.V4Key != "" && (q.Token != "" || q.Digest != "" || q.User == "") {
		return r, blocked
	}
	if q.Op == "externalIPv4" {
		return localExit(q)
	}
	if q.Op == "preview" || q.Op == "create" {
		c, e := clientConfig(q)
		if e != nil {
			return r, e
		}
		if q.Op == "preview" {
			r = report{Message: c.summary(), Dual: c.dual}
			if len(c.ASC) > 0 {
				r.CascadeFrom = c.Endpoint
			}
			return r, nil
		}
	}
	if q.Op == "inspectHub" {
		if q.Confirm || q.Profile != nil || q.PrivateRead || q.User != "" || q.Token != "" || q.Pin != "" || q.Digest != "" || q.Host != "" || q.Router != "" || q.Standby != nil || len(q.NewPassword) != 0 || q.Management == "" {
			return r, blocked
		}
		s, e := inspectHub(q.File, q.Management)
		if e != nil {
			return r, e
		}
		return report{Setup: &s}, nil
	}
	if q.Op == "inspectManagement" {
		if q.Confirm || q.Profile != nil || q.PrivateRead || q.User != "" || q.Token != "" || q.Management != "" || q.Pin != "" || q.Digest != "" || q.Host != "" || q.Router != "" {
			return r, blocked
		}
		setup, err := inspectManagement(q.File, windowsHints)
		if err != nil {
			return r, err
		}
		return report{Setup: &setup}, nil
	}
	if q.Op == "previewManagement" {
		if q.Management == "" {
			return r, missingManagement
		}
		_, e := profileOf(q)
		if e != nil {
			return r, e
		}
		return report{Message: "Профиль управления проверен"}, nil
	}
	switch q.Op {
	case "trafficSummary":
		if q.Confirm || q.Model == "" || q.PrivateRead || (q.Profile == nil && q.Pin == "") {
			return r, blocked
		}
	case "securityAudit", "applySecurity":
		if err := securityRequest(q); err != nil {
			return r, err
		}
	case "route":
		if !routeAllowed(q) {
			return r, blocked
		}
	case "probePanel":
		if q.User != "" || q.Realm != "" || q.Token != "" || q.Digest != "" || q.V4Key != "" || q.Confirm || q.Profile != nil || q.ExplicitNDW2 {
			return r, blocked
		}
	case "probeAccount":
		if q.Token != "" || q.Digest != "" || q.V4Key != "" || q.Confirm || q.Profile != nil {
			return r, blocked
		}
	case "recoverVPN", "schedule", "clearSchedule", "blockInternet", "restoreInternet", "control", "read", "create", "start", "stop", "delete", "retire", "edit", "assign", "assignVPN", "assignGroup":
	default:
		return r, blocked
	}
	// Never let an empty remote profile silently select the system routing table.
	if q.PrivateRead {
		if q.Management != "" || q.Profile != nil || (q.Op != "read" && q.Op != "control" && q.Op != "securityAudit" && q.Op != "probeAccount" && q.Op != "probePanel") {
			return r, blocked
		}
	} else if q.Management == "" && q.Profile == nil {
		return r, missingManagement
	}
	if q.Op != "trafficSummary" && q.Op != "read" && q.Op != "control" && q.Op != "route" && q.Op != "securityAudit" && q.Op != "probeAccount" && q.Op != "probePanel" && (q.Pin == "" && q.Profile == nil || !q.Confirm || q.Revision == "" || q.Model == "") {
		return r, errors.New("Подтвердите действие после проверки объекта.")
	}
	started := time.Now()
	a, e := connect(q)
	if e != nil {
		return r, e
	}
	defer func() { a.close() }()
	if q.Op == "probePanel" {
		return a.probePanel()
	}
	// A recovery uses the same management profile, destination and HTTPS pin.
	// Never fall back to another entry point when the tunnel drops.
	a.reopen = func(pin string) (*routerAPI, error) {
		next := q
		if pin != "" {
			next.Pin = pin
		}
		fresh, err := connect(next)
		if err != nil {
			return nil, err
		}
		if next.Token == "" && next.Op != "probeAccount" {
			if err = fresh.signIn(next); err != nil {
				fresh.close()
				return nil, err
			}
		}
		return fresh, nil
	}
	if q.trace != nil || len(q.NewPassword) > 0 {
		a.reopen = nil
	}
	if q.Op == "probeAccount" {
		return a.selectAccountScheme(q.ExplicitNDW2)
	}
	if q.Token == "" {
		if e = a.signIn(q); e != nil {
			if q.trace != nil || q.Op == "securityAudit" || q.Op == "applySecurity" || !errors.Is(e, transient) {
				return r, e
			}
			if e = a.reconnect(); e != nil {
				return r, e
			}
		}
	}
	if q.Op == "control" && q.Profile == nil && q.Management == "" {
		q.Op = "read"
	}
	if q.Op == "securityAudit" || q.Op == "applySecurity" {
		result, err := runSecurity(a, q)
		// Optional telemetry belongs only to a successful read. Never fetch
		// logs during a write, and never allow telemetry to trigger a write.
		if err == nil && q.Op == "securityAudit" && q.CollectUPnP {
			result.UPnP = a.portHistory(q.PreviousUPnP, time.Since(started))
		}
		return result, err
	}
	if q.Op == "trafficSummary" {
		v, err := a.get("version")
		if err != nil {
			return report{}, err
		}
		if txt(v, "model") != q.Model && !(txt(v, "model") == "" && txt(v, "device") == q.Model) {
			return report{}, stale
		}
		return a.readTraffic()
	}
	if q.Op == "route" {
		return observeRoute(a, q)
	}
	if q.Op != "read" {
		if addresses, err := net.InterfaceAddrs(); err == nil {
			for _, address := range addresses {
				if host, _, err := net.ParseCIDR(address.String()); err == nil && host.To4() != nil && !host.IsLoopback() {
					q.DeviceIPs = append(q.DeviceIPs, host.String())
				}
			}
		}
	}
	r, e = operate(a, q)
	if e == nil && r.IPv6 != nil {
		tables := a.readIPv6()
		r.finish6(tables)
		if q.Op == "read" || q.Op == "control" {
			data := auditData{}
			if !tables.stop {
				data = a.readAudit()
			}
			r.Security = data.summarize(r.activePoints, r.pointsKnown)
			if r.Overview != nil && r.Security.Findings > 0 {
				r.Overview.Attention = true
			}
		}
	}
	r.Pin = a.pin
	if e == nil && q.Profile == nil && r.Model != "" {
		r.Snapshot = snapshotText(r)
		if len(q.NewPassword) > 0 {
			if a.enrollment == "" || q.Pin != a.pin || (q.Model != "" && q.Model != r.Model) {
				return report{}, noAuth
			}
			r.Enrollment = a.enrollment
			r.Scheme = protocol4
		}
	}
	return r, e
}
func profileOf(q command) (Profile, error) {
	p := Profile{Host: q.Host, Router: q.Router}
	if q.Profile != nil {
		p = *q.Profile
		if p.Host != q.Host || p.Router != q.Router || len(p.TLSPin) == 0 {
			return p, badFile
		}
		return p, nil
	}
	if q.Management == "" {
		return p, nil
	}
	c, e := parseConfig(q.Management)
	if e != nil {
		return p, e
	}
	return validatedManagement(p, c)
}
func validatedManagement(p Profile, c config) (Profile, error) {
	if c.native != nil {
		return p, errors.New("Расширенный профиль доступен только для импорта на роутер.")
	}
	if c.dual || c.Prefix.Bits() != 32 || len(c.Routes) != 1 || c.Routes[0] != p.Router+"/32" || c.IP == p.Router {
		return p, errors.New("Для управления нужны адрес клиента /32 и только IP роутера /32 в AllowedIPs.")
	}
	p.Client = c.IP
	p.PrivateKey = keyBytes(c.Key)
	p.PeerKey = keyBytes(c.Peer)
	p.Endpoint = c.Endpoint
	p.PSK = keyBytes(c.PSK)
	p.Options = c.Options
	if p.PSK == nil {
		return p, errors.New("В профиле управления требуется PresharedKey.")
	}
	for k := range p.Options {
		if strings.HasPrefix(k, "i") {
			return p, errors.New("Для служебного профиля нужны параметры без пакетов I1–I5.")
		}
	}
	_, e := p.vpnSettings()
	if e != nil {
		return p, errors.New("Некорректный профиль управления. Нужен IPv4-адрес сервера.")
	}
	return p, nil
}
func connect(q command) (*routerAPI, error) {
	target, e := netip.ParseAddr(q.Router)
	if e != nil || !target.Is4() || !target.IsPrivate() || !domain.MatchString(q.Host) || !strings.Contains(q.Host, ".") || strings.Contains(q.Host, "..") {
		return nil, errors.New("Укажите имя HTTPS-сертификата и частный IPv4 роутера.")
	}
	if q.Token == "" && q.Profile == nil && q.Op != "probeAccount" && q.Op != "probePanel" && (q.User == "" || (q.V4Key == "" && len(q.NewPassword) == 0 && (q.Realm == "" || q.Digest == "")) || q.Pin == "") {
		return nil, noAuth
	}
	if q.Token != "" && (len(q.Token) > 4096 || strings.ContainsAny(q.Token, "\r\n\t ")) {
		return nil, badFile
	}
	p, e := profileOf(q)
	if e != nil {
		return nil, e
	}
	a := &routerAPI{host: q.Host, token: q.Token, trace: q.trace}
	var dev *device.Device
	tr := &http.Transport{MaxConnsPerHost: 1, MaxResponseHeaderBytes: 32768, DisableCompression: true}
	tr.TLSClientConfig = &tls.Config{ServerName: q.Host, MinVersion: tls.VersionTLS12, VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
			return pinError
		}
		hash := sha256.Sum256(s.PeerCertificates[0].RawSubjectPublicKeyInfo)
		pin := base64.StdEncoding.EncodeToString(hash[:])
		if q.Pin != "" && q.Pin != pin || a.pin != "" && a.pin != pin {
			return pinError
		}
		if q.Profile != nil {
			if err := p.verify(s); err != nil {
				return err
			}
		}
		a.pin = pin
		return nil
	}}
	dst := netip.AddrPortFrom(target, 443)
	if q.Management != "" || q.Profile != nil {
		ipc, err := p.vpnSettings()
		if err != nil {
			return nil, badFile
		}
		tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(p.Client)}, nil, 1280)
		if err != nil {
			return nil, errors.New("Не удалось создать клиент VPN.")
		}
		dev = device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		a.handshake = func() bool { return handshook(dev) }
		if dev.IpcSet(ipc) != nil || dev.Up() != nil {
			dev.Close()
			return nil, errors.New("Ошибка профиля VPN управления.")
		}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != q.Host+":443" {
				return nil, pinError
			}
			return stack.DialContextTCPAddrPort(ctx, dst)
		}
	} else {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != q.Host+":443" {
				return nil, pinError
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", dst.String())
		}
	}
	a.close = func() {
		tr.CloseIdleConnections()
		if dev != nil {
			dev.Close()
		}
	}
	a.hc = &http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if q.Token == "" {
		a.hc.Jar, _ = cookiejar.New(nil)
	}
	return a, nil
}

var transient = errors.New("Связь с роутером прервалась. Обновите состояние перед повтором.")

// Distinguish a local deadline from HTTP errors without exposing request
// addresses or changing how existing callers handle transient failures.
var requestTimedOut = fmt.Errorf("%w", transient)

func (a *routerAPI) reconnect() error {
	if a.reopen == nil || a.retries >= 2 {
		return transient
	}
	a.retries++
	a.close()
	a.close = func() {}
	time.Sleep(time.Duration(a.retries) * 500 * time.Millisecond)
	next, err := a.reopen(a.pin)
	if err != nil {
		a.failedRecovery = err
		return err
	}
	a.hc, a.close = next.hc, next.close
	if next.pin != "" {
		a.pin = next.pin
	}
	return nil
}

func (a *routerAPI) send(path string, body any) (*http.Response, []byte, error) {
	// Explicit allowlist. In particular, POST /rci/ also carries destructive
	// operations, so retrying the general transport here is unsafe.
	items, _ := body.([]object)
	readOnly := body == nil && strings.HasPrefix(path, "/rci/show/") ||
		path == "/rci/" && len(items) == 1 && len(items[0]) == 1 && items[0]["parse"] == "show running-config"
	if a.failedRecovery != nil {
		return nil, nil, a.failedRecovery
	}
	if readOnly && a.recoverBeforeRead {
		a.recoverBeforeRead = false
		if err := a.reconnect(); err != nil {
			return nil, nil, err
		}
	}
	r, b, err := a.sendOnce(path, body)
	if !readOnly && path == "/rci/" && errors.Is(err, transient) && a.reopen != nil {
		a.recoverBeforeRead = true
	}
	if readOnly && errors.Is(err, transient) && a.reopen != nil {
		if err = a.reconnect(); err != nil {
			return nil, nil, err
		}
		return a.sendOnce(path, body)
	}
	return r, b, err
}

func (a *routerAPI) sendOnce(path string, body any) (*http.Response, []byte, error) {
	method := "GET"
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
		method = "POST"
	}
	req, e := http.NewRequest(method, "https://"+a.host+path, bytes.NewReader(raw))
	if e != nil {
		return nil, nil, badFile
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.token != "" {
		req.Header.Set("X-NDMA-TKN", a.token)
	}
	if auditPath(path) || strings.HasPrefix(path, "/rci/show/ipv6/") {
		ctx, cancel := context.WithTimeout(req.Context(), sectionTimeout(path))
		defer cancel()
		req = req.WithContext(ctx)
	}
	trace, tcp := connectionTrace()
	if a.trace != nil {
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	}
	res, e := a.hc.Do(req)
	if p := a.trace; p != nil {
		p.connected = p.connected || tcp.Load()
		p.verified = p.verified || a.pin != ""
		p.replied = p.replied || res != nil
		p.timeout = errors.Is(e, context.DeadlineExceeded)
		if e != nil && p.vpn && !p.verified && a.handshake != nil {
			p.handshake = a.handshake()
		}
		if path == "/auth" && body != nil && (e != nil || res == nil || res.StatusCode >= 400) {
			p.authUncertain = true
		}
	}
	if e != nil {
		var te *tls.CertificateVerificationError
		if errors.Is(e, pinError) || errors.As(e, &te) {
			return nil, nil, errors.New("Сертификат HTTPS или ключ панели не прошёл проверку.")
		}
		if errors.Is(e, context.DeadlineExceeded) {
			return nil, nil, requestTimedOut
		}
		return nil, nil, transient
	}
	defer res.Body.Close()
	if res.StatusCode == 429 {
		return nil, nil, limited
	}
	if res.StatusCode == 403 && strings.EqualFold(strings.TrimSpace(res.Header.Get("X-Detail")), "Access Denied (0x14)") {
		return nil, nil, errors.New("Удалённый доступ запрещён (HTTP 403, 0x14). Проверьте путь к панели.")
	}
	// With token login a fresh transport first completes TLS on its first
	// read. Remember that verified key even if the original dial timed out.
	if a.pin == "" && res.TLS != nil && len(res.TLS.PeerCertificates) > 0 && len(res.TLS.VerifiedChains) > 0 {
		sum := sha256.Sum256(res.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
		a.pin = base64.StdEncoding.EncodeToString(sum[:])
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, 8000001))
	if res.StatusCode == http.StatusOK && errors.Is(e, context.DeadlineExceeded) {
		clear(data)
		return nil, nil, requestTimedOut
	}
	if e != nil && (res.StatusCode == 401 || res.StatusCode == 403) {
		return nil, nil, panelStatus(res.StatusCode, path == "/auth")
	}
	if e != nil || res.StatusCode == 408 || res.StatusCode == 502 || res.StatusCode == 503 || res.StatusCode == 504 {
		return nil, nil, transient
	}
	if len(data) > 8000000 {
		return nil, nil, errors.New("Ответ RCI повреждён.")
	}
	return res, data, nil
}

var missingManagement = errors.New("Сначала выберите служебный файл .conf для VPN управления.")
var noAuth = errors.New("Не удалось подтвердить вход. Проверьте способ авторизации и данные объекта.")
var limited = errors.New("Панель временно ограничила запросы (HTTP 429). Повторите проверку позже.")

// Single unauthenticated GET over the selected transport. Never accept a redirect,
// a public (unprotected) panel, or an unverified TLS identity as a login prompt.
func (a *routerAPI) probePanel() (report, error) {
	if a.token != "" {
		return report{}, blocked
	}
	res, _, err := a.sendOnce("/auth", nil)
	if err != nil {
		return report{}, err
	}
	if res.StatusCode != http.StatusUnauthorized {
		return report{}, panelStatus(res.StatusCode, true)
	}
	if a.pin == "" {
		return report{}, pinError
	}
	return report{Pin: a.pin}, nil
}

func panelStatus(code int, login bool) error {
	switch code {
	case 401:
		return errors.New("Панель не приняла данные входа (HTTP 401). Проверьте учётную запись или срок действия токена.")
	case 403:
		return errors.New("Панель запретила доступ (HTTP 403). Проверьте права пользователя и доступ через выбранное подключение.")
	case 429:
		return limited
	case 400:
		if login {
			return errors.New("Панель отклонила запрос входа (HTTP 400). Проверьте способ авторизации.")
		}
	}
	return fmt.Errorf("Неожиданный ответ панели (HTTP %d). Проверьте адрес и версию ОС роутера.", code)
}

func (a *routerAPI) signIn(q command) error {
	useV4 := len(q.NewPassword) > 0 || q.V4Key != ""
	if q.ExplicitNDW2 && useV4 {
		return blocked
	}
	if q.User == "" || !useV4 && len(q.Digest) != md5.Size*2 || a.token != "" {
		return noAuth
	}
	r, _, e := a.send("/auth", nil)
	// A fresh management tunnel may still be establishing connectivity.
	// Only the credential-free challenge GET can be repeated here.
	if q.Op == "securityAudit" && q.Profile != nil && !q.Confirm && errors.Is(e, transient) {
		r, _, e = a.sendOnce("/auth", nil)
	}
	if e != nil {
		return e
	}
	if r.StatusCode != 401 {
		return panelStatus(r.StatusCode, true)
	}
	if q.ExplicitNDW2 && !offersNDW2(r.Header) {
		return noExplicitNDW2
	}
	if useV4 {
		offered, e := advertised(r.Header)
		if e != nil {
			return e
		}
		if !offered || len(r.Cookies()) == 0 {
			return staleV4
		}
		key, err := a.loginV4(v4Input{User: q.User, V4Key: q.V4Key, NewPassword: q.NewPassword})
		if err == nil && len(q.NewPassword) > 0 {
			a.enrollment = key
		}
		return err
	}
	// Legacy saved NDW2 records have no password for a new key derivation.
	nonce := r.Header.Get("X-NDM-Challenge")
	if r.StatusCode != 401 || r.Header.Get("X-NDM-Realm") != q.Realm || nonce == "" || len(r.Cookies()) == 0 {
		return noAuth
	}
	proof := fmt.Sprintf("%x", sha256.Sum256([]byte(nonce+q.Digest)))
	r, _, e = a.send("/auth", object{"login": q.User, "password": proof})
	if e != nil {
		return e
	}
	if r.StatusCode != 200 && r.StatusCode != 204 {
		return panelStatus(r.StatusCode, true)
	}
	return nil
}
func (a *routerAPI) get(name string) (object, error) {
	var v object
	r, b, e := a.send("/rci/show/"+name, nil)
	if e != nil {
		return nil, e
	}
	if r.StatusCode != 200 {
		return nil, panelStatus(r.StatusCode, false)
	}
	// Do not round large WireGuard byte counters through float64.
	decoder := json.NewDecoder(bytes.NewReader(b))
	if (name == "interface" || name == "ip/hotspot") && a.trace != nil {
		decoder.UseNumber()
	}
	if decoder.Decode(&v) != nil || decoder.Decode(new(any)) != io.EOF || v == nil || v["error"] != nil {
		return nil, errors.New("Неполный ответ RCI.")
	}
	return v, nil
}
func okRCI(x any) bool {
	switch d := x.(type) {
	case []any:
		for _, i := range d {
			if !okRCI(i) {
				return false
			}
		}
	case object:
		for k, v := range d {
			if k == "error" || ((k == "status" || k == "level") && (v == "error" || v == "critical" || v == "failed")) || !okRCI(v) {
				return false
			}
		}
	}
	return true
}
func (a *routerAPI) parse(commands []string) ([]any, error) {
	items := []object{}
	for _, cmd := range commands {
		items = append(items, object{"parse": cmd})
	}
	r, b, e := a.send("/rci/", items)
	if e != nil {
		return nil, e
	}
	if r.StatusCode != 200 {
		return nil, panelStatus(r.StatusCode, false)
	}
	var result []any
	if json.Unmarshal(b, &result) != nil || len(result) != len(commands) || !okRCI(result) {
		return nil, errors.New("Команда отклонена. Проверьте права, версию ОС и компоненты.")
	}
	return result, nil
}
func (a *routerAPI) apply(lines []string) error { _, e := a.parse(lines); return e }
func (a *routerAPI) config() (string, error) {
	r, e := a.parse([]string{"show running-config"})
	if e != nil {
		return "", e
	}
	var text strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch val := v.(type) {
		case string:
			text.WriteString(val)
			text.WriteByte('\n')
		case []any:
			for _, item := range val {
				walk(item)
			}
		case object:
			for _, item := range val {
				walk(item)
			}
		}
	}
	walk(r)
	if !strings.Contains(text.String(), "interface ") {
		return "", noAuth
	}
	return text.String(), nil
}
