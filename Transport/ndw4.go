package main

// NDW4 interactive as implemented by the Netcraze web configurator.
// Wire format: https://github.com/Eralde/rci-tools/blob/master/docs/AUTH.md
// No URL, profile, token or network access in the protocol state machine.
import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

var (
	missingStartV4 = errors.New("NDW4 · Шаг 1. Панель ответила HTTP 401 без X-NDM-Data. Проверка пароля не началась. Повторного входа не было.")
	missingProofV4 = errors.New("NDW4 · Шаг 2. Панель ответила HTTP 401 без подписи. Вход не подтверждён. Повторной отправки не было.")
	noExplicitNDW2 = errors.New("Панель не подтвердила поддержку NDW2. Вход остановлен. Выберите автоматический режим.")
	badV4          = errors.New("NDW4 · Неполный или некорректный ответ панели. Повторный вход остановлен.")
	deniedV4       = errors.New("NDW4 · Панель отклонила вход. Проверьте учётную запись.")
	signatureV4    = errors.New("NDW4 · Подпись ответа роутера не подтверждена. Вход остановлен.")
	staleV4        = errors.New("Параметры входа изменились. Введите пароль заново через настройки автовхода.")
	uncertainV4    = errors.New("NDW4 · Ответ на вход не получен. Повторной отправки не было.")
	schemeV4       = regexp.MustCompile(`(?i)(?:^|,)\s*x-ndw4-interactive(?:\s+|$)`)
	authEndpoint   = regexp.MustCompile(`(?i)(?:^|\s)endpoint\s*=\s*"/auth"(?:\s|$)`)
)

const protocol4 = "NDW4"

// DomSet only permits the router's fixed /auth resource. Never follow a
// server-supplied path, and never retry with the other scheme after a failure.
func advertised(h http.Header) (bool, error) {
	for _, field := range h.Values("WWW-Authenticate") {
		for _, part := range strings.Split(field, ",") {
			if schemeV4.MatchString(part) {
				if !authEndpoint.MatchString(part) {
					return false, badV4
				}
				return true, nil
			}
		}
	}
	return false, nil
}

// A manual choice is honored only for a method actually offered on the
// verified connection. A mere substring in an attribute is not a scheme.
func offersNDW2(h http.Header) bool {
	if h.Get("X-NDM-Realm") == "" || len(h.Get("X-NDM-Realm")) > 512 || h.Get("X-NDM-Challenge") == "" || len(h.Get("X-NDM-Challenge")) > 256 {
		return false
	}
	for _, line := range h.Values("WWW-Authenticate") {
		quoted, escaped := false, false
		start := 0
		for i := 0; i <= len(line); i++ {
			if i == len(line) || (!quoted && line[i] == ',') {
				if !quoted {
					fields := strings.Fields(line[start:i])
					if len(fields) > 0 && strings.EqualFold(fields[0], "x-ndw2-interactive") {
						return true
					}
				}
				start = i + 1
				continue
			}
			if escaped {
				escaped = false
				continue
			}
			if quoted && line[i] == '\\' {
				escaped = true
				continue
			}
			if line[i] == '"' {
				quoted = !quoted
			}
		}
	}
	return false
}

type v4Input struct {
	User        string
	NewPassword []byte
	V4Key       string
}
type v4Frame struct {
	Status int
	Data   string
}
type v4Step struct {
	Body   map[string]string `json:",omitempty"`
	Result string            `json:",omitempty"`
	Code   string            `json:",omitempty"`
}
type v4Challenge struct {
	Salt, Nonce, Signature string
	Iter, Memcost          json.RawMessage
	Error, E               json.RawMessage
}
type v4Exchange func(map[string]string) (v4Frame, error)

func v4Number(raw json.RawMessage, lo, hi uint32) (string, uint32, error) {
	s := string(raw)
	if len(s) > 1 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if len(s) > 9 || len(s) == 0 {
		return "", 0, badV4
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return "", 0, badV4
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n < uint64(lo) || n > uint64(hi) {
		return "", 0, badV4
	}
	return s, uint32(n), nil
}
func v4Bytes(text string, n int) ([]byte, error) {
	if strings.ContainsAny(text, "\r\n") {
		return nil, badV4
	}
	b, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(b) != n {
		return nil, badV4
	}
	return b, nil
}
func v4Read(f v4Frame, want int) (v4Challenge, error) {
	var d v4Challenge
	if f.Status == 429 {
		return d, limited
	}
	if f.Status == 403 || want == 200 && f.Status == 401 {
		return d, deniedV4
	}
	if f.Status != want || len(f.Data) > 8192 {
		return d, badV4
	}
	if want == 200 && f.Data == "" {
		return d, nil
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(f.Data)
	if err != nil || json.Unmarshal(raw, &d) != nil {
		return d, badV4
	}
	for _, v := range []json.RawMessage{d.Error, d.E} {
		switch string(v) {
		case "", `""`, "null", "false", "0":
		default:
			return d, deniedV4
		}
	}
	return d, nil
}

func ndw4(in v4Input, exchange v4Exchange) (string, error) {
	defer clear(in.NewPassword)
	if !utf8.ValidString(in.User) || in.User == "" || strings.Contains(in.User, ":") || len(in.User) > 256 || strings.IndexFunc(in.User, unicode.IsControl) >= 0 ||
		(in.V4Key == "") == (len(in.NewPassword) == 0) || len(in.NewPassword) > 4096 || len(in.V4Key) > 256 {
		return "", badV4
	}
	var random [16]byte
	if _, e := rand.Read(random[:]); e != nil {
		return "", badV4
	}
	enc := base64.StdEncoding.EncodeToString
	nonce := enc(random[:])
	send := func(fields map[string]string, want int) (v4Challenge, error) {
		frame, e := exchange(fields)
		if e != nil {
			return v4Challenge{}, e
		}
		if frame.Status == http.StatusUnauthorized && want == http.StatusUnauthorized && frame.Data == "" {
			if _, sentProof := fields["proof"]; sentProof {
				return v4Challenge{}, missingProofV4
			}
			return v4Challenge{}, missingStartV4
		}
		return v4Read(frame, want)
	}
	c, e := send(map[string]string{"login": in.User, "nonce": nonce}, 401)
	if e != nil {
		return "", e
	}
	if len(c.Nonce) <= len(nonce) || len(c.Nonce) > 512 || !strings.HasPrefix(c.Nonce, nonce) || strings.IndexFunc(c.Nonce, unicode.IsControl) >= 0 {
		return "", badV4
	}
	salt, e := v4Bytes(c.Salt, 16)
	if e != nil {
		return "", e
	}
	it, iterations, e := v4Number(c.Iter, 1, 64)
	if e != nil {
		return "", e
	}
	mem, memory, e := v4Number(c.Memcost, 8, 262144)
	if e != nil {
		return "", e
	}
	// Cap total work as well as each parameter on untrusted input.
	if uint64(memory)*uint64(iterations) > 1048576 {
		return "", badV4
	}
	binding := fmt.Sprintf("%s.%d.%d.", c.Salt, iterations, memory)
	var key []byte
	if in.V4Key != "" {
		if !strings.HasPrefix(in.V4Key, binding) {
			return "", staleV4
		}
		key, e = v4Bytes(strings.TrimPrefix(in.V4Key, binding), 64)
		if e != nil {
			return "", staleV4
		}
	} else {
		key = argon2.IDKey(in.NewPassword, salt, iterations, memory, 1, 64)
		clear(in.NewPassword)
	}
	defer clear(key)
	transcript := fmt.Sprintf("login1=%s,nonce1=%s;iter2=%s,memcost2=%s,nonce2=%s,salt2=%s;login3=%s,nonce3=%s", in.User, nonce, it, mem, c.Nonce, c.Salt, in.User, c.Nonce)
	mac := func(k []byte, message string) []byte {
		h := hmac.New(func() hash.Hash { return sha3.New512() }, k)
		h.Write([]byte(message))
		return h.Sum(nil)
	}
	client := mac(key, "NDW4 Interactive Client Key")
	defer clear(client)
	server := mac(key, "NDW4 Interactive Server Key")
	defer clear(server)
	stored := sha3.Sum512(client)
	defer clear(stored[:])
	prove := func(m string) string {
		b := mac(stored[:], m)
		defer clear(b)
		for i := range b {
			b[i] ^= client[i]
		}
		return enc(b)
	}
	s, e := send(map[string]string{"login": in.User, "nonce": c.Nonce, "proof": prove(transcript)}, 401)
	if e != nil {
		return "", e
	}
	sig, e := v4Bytes(s.Signature, 64)
	if e != nil || !hmac.Equal(sig, mac(server, transcript)) {
		return "", signatureV4
	}
	_, e = send(map[string]string{"login": in.User, "nonce": c.Nonce, "signature-proof": prove(transcript + ";signature4=" + s.Signature)}, 200)
	if e != nil {
		return "", e
	}
	return binding + enc(key), nil
}

func (a *routerAPI) loginV4(in v4Input) (string, error) {
	// /auth is never replayed on an ambiguous response.
	key, err := ndw4(in, func(body map[string]string) (v4Frame, error) {
		r, _, err := a.sendOnce("/auth", body)
		if errors.Is(err, transient) {
			return v4Frame{}, uncertainV4
		}
		if err != nil {
			return v4Frame{}, err
		}
		return v4Frame{r.StatusCode, r.Header.Get("X-NDM-Data")}, nil
	})
	if err == nil && a.trace != nil {
		a.trace.authUncertain = false
	}
	return key, err
}

// Offline adapter for Swift. The caller owns TLS, VPN, cookies and the
// /auth allowlist. Only private pipes connect the two processes.
func v4Worker(reader io.Reader, writer io.Writer) {
	d := json.NewDecoder(io.LimitReader(reader, 65536))
	out := json.NewEncoder(writer)
	var in v4Input
	if d.Decode(&in) != nil {
		return
	}
	key, e := ndw4(in, func(post map[string]string) (v4Frame, error) {
		var frame v4Frame
		if out.Encode(v4Step{Body: post}) != nil || d.Decode(&frame) != nil {
			return frame, badV4
		}
		return frame, nil
	})
	if e == nil {
		out.Encode(v4Step{Result: key})
		return
	}
	code := "invalid"
	switch e {
	case missingStartV4:
		code = "missing-start"
	case missingProofV4:
		code = "missing-proof"
	case staleV4:
		code = "stale"
	case signatureV4:
		code = "signature"
	case deniedV4:
		code = "denied"
	case limited:
		code = "limited"
	}
	out.Encode(v4Step{Code: code})
}
func init() {
	if len(os.Args) == 2 && os.Args[1] == "--ndw4" {
		time.AfterFunc(80*time.Second, func() { os.Exit(1) })
		v4Worker(bufio.NewReader(os.Stdin), os.Stdout)
		os.Exit(0)
	}
}
