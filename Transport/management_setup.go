package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
)

// Optional ciphertext only. The standard build has no private site directory.
var windowsHints string

type managementSetup struct {
	Router, Client, Server, Port  string
	Name, Host                    string
	Upstream, Recognized, Amnezia bool
}

type managementLabel struct {
	Name, Host string
	Upstream   bool
}

const labelContext = "DomSet/management-file/label/v1"

func labelCipher(file string, salt []byte) (cipher.AEAD, error) {
	// Bind to the entire high-entropy VPN profile. Only encoding of line endings
	// and a UTF-8 BOM are allowed to change when a file is copied to Windows.
	data := []byte(strings.TrimRight(strings.ReplaceAll(strings.TrimPrefix(file, "\ufeff"), "\r\n", "\n"), "\n"))
	defer clear(data)
	key, err := hkdf.Key(sha256.New, data, salt, labelContext, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (l managementLabel) valid() bool {
	if !plain(l.Name, 70) || strings.TrimSpace(l.Name) == "" || !validDomain(l.Host) || l.Host == "" || strings.ToLower(l.Host) != l.Host {
		return false
	}
	_, e := netip.ParseAddr(l.Host)
	return e != nil
}

// Neither names suggested by the filesystem nor comments in the .conf are
// authorities for HTTPS. With no match, return only the parsed network fields.
func inspectManagement(file, hints string) (managementSetup, error) {
	var out managementSetup
	if file == "" {
		return out, missingManagement
	}
	c, err := parseConfig(file)
	if err != nil {
		return out, err
	}
	if len(c.Routes) != 1 || !strings.HasSuffix(c.Routes[0], "/32") {
		return out, errors.New("Выберите профиль управления с одним адресом панели /32 в AllowedIPs.")
	}
	router := strings.TrimSuffix(c.Routes[0], "/32")
	// This reserved name is only used for local validation. No dial or DNS lookup.
	if _, err = validatedManagement(Profile{Host: "offline.invalid", Router: router}, c); err != nil {
		return out, err
	}
	out.Router, out.Client = router, c.IP
	out.Amnezia = len(c.ASC) > 0
	out.Server, out.Port, _ = net.SplitHostPort(c.Endpoint)
	if hints == "" {
		return out, nil
	}
	for _, v := range strings.Split(hints, ".") {
		blob, e := base64.RawURLEncoding.Strict().DecodeString(v)
		if e != nil || len(blob) < 16+12+16 || len(blob) > 2048 {
			return managementSetup{}, badFile
		}
		a, e := labelCipher(file, blob[:16])
		if e != nil {
			return managementSetup{}, badFile
		}
		msg, e := a.Open(nil, blob[16:28], blob[28:], nil)
		if e != nil {
			continue
		}
		var l managementLabel
		e = json.Unmarshal(msg, &l)
		clear(msg)
		if e != nil || !l.valid() || out.Recognized {
			return managementSetup{}, badFile
		}
		out.Recognized = true
		out.Name, out.Host, out.Upstream = l.Name, l.Host, l.Upstream
	}
	return out, nil
}
