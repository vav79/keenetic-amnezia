package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func managementFixture() string {
	return strings.Replace(strings.Replace(testConf(), "vpn.example.org", "203.0.113.1", 1), "0.0.0.0/0", "10.77.1.2/32", 1)
}
func encryptedHint(t *testing.T, conf string, l managementLabel) string {
	t.Helper()
	saltNonce := make([]byte, 28)
	rand.Read(saltNonce)
	a, e := labelCipher(conf, saltNonce[:16])
	if e != nil {
		t.Fatal(e)
	}
	data, e := json.Marshal(l)
	if e != nil {
		t.Fatal(e)
	}
	return base64.RawURLEncoding.EncodeToString(a.Seal(saltNonce, saltNonce[16:28], data, nil))
}
func TestWindowsProfileIdentification(t *testing.T) {
	file := managementFixture()
	l := managementLabel{Name: "Офис", Host: "office.example.org", Upstream: true}
	key := encryptedHint(t, file, l)
	other := encryptedHint(t, file+"#other", managementLabel{Name: "Дача", Host: "home.example.org"})
	index := other + "." + key
	if strings.Contains(index, l.Name) || strings.Contains(index, l.Host) {
		t.Fatal("clear label")
	}
	for _, s := range []string{file, "\ufeff" + strings.ReplaceAll(file, "\n", "\r\n"), strings.TrimRight(file, "\n")} {
		got, err := inspectManagement(s, index)
		if err != nil || !got.Recognized || got.Name != l.Name || got.Host != l.Host || got.Router != "10.77.1.2" || got.Client != "10.77.1.30" || got.Server != "203.0.113.1" || got.Port != "51234" || !got.Upstream {
			t.Fatal("bad result", err)
		}
	}
	for _, s := range []string{file + "# HTTPS = evil.example.org", strings.Replace(file, "203.0.113.1", "203.0.113.2", 1), strings.Replace(file, testKey(21), testKey(55), 1), strings.Replace(file, testKey(22), testKey(55), 1), strings.Replace(file, ".30/32", ".11/32", 1)} {
		got, err := inspectManagement(s, index)
		if err != nil || got.Recognized || got.Name != "" || got.Host != "" {
			t.Fatal("rebound unrecognized file")
		}
	}
	if _, err := inspectManagement(file, key+"."+key); err == nil {
		t.Fatal("ambiguous hint")
	}
	if _, err := inspectManagement(file, encryptedHint(t, file, managementLabel{Name: "Fake", Host: "http://malformed/"})); err == nil {
		t.Fatal("invalid host")
	}
}
func TestWindowsProfileInspection(t *testing.T) {
	file := managementFixture()
	result := monitored(command{Op: "inspectManagement", File: file}, execute, func(time.Duration) { t.Fatal("retried") })
	if result.Error != "" || result.Setup == nil || result.Setup.Recognized || result.Setup.Host != "" || result.Check != nil || result.Setup.Router != "10.77.1.2" {
		t.Fatal("inspection failed")
	}
	b, _ := json.Marshal(result)
	for _, key := range []string{testKey(21), testKey(22), testKey(23), "[Interface]", "PrivateKey", "PresharedKey"} {
		if strings.Contains(string(b), key) {
			t.Fatal("secret in report")
		}
	}
	for _, s := range []string{"", "bogus", file + "PostUp = bad\n", file + "[Peer]\n", strings.Replace(file, ".2/32", ".2/24", 1), strings.Replace(file, ".30/32", ".30/24", 1), strings.Replace(file, ".30/32", ".2/32", 1), strings.Replace(file, "10.77.1.2/32", "0.0.0.0/0", 1), strings.Replace(file, "10.77.1.2/32", "8.8.8.8/32", 1), strings.Replace(file, "10.77.1.2/32", "10.77.1.2/32,10.77.1.3/32", 1), strings.Replace(file, "PresharedKey="+testKey(23), "", 1)} {
		got, err := execute(command{Op: "inspectManagement", File: s})
		if err == nil || got.Setup != nil {
			t.Fatal("invalid file accepted")
		}
	}
	for _, q := range []command{{File: file, Confirm: true}, {File: file, User: "user"}, {File: file, Pin: "pin"}, {File: file, Token: "token"}, {File: file, PrivateRead: true}, {File: file, Management: file}, {File: file, Host: "malformed.example"}, {File: file, Router: "10.77.1.2"}, {File: file, NewPassword: []byte("dummy")}} {
		q.Op = "inspectManagement"
		if r, e := execute(q); e == nil || r.Setup != nil {
			t.Fatal("unwanted side input")
		}
	}
}
