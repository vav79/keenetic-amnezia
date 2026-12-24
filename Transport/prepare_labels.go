//go:build domset_provision

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
)

// Offline build utility. This entry point is excluded from all distributed clients.
// The ZIP reader sends one bounded JSON array over a private pipe.
func init() {
	if len(os.Args) != 2 || os.Args[1] != "--make-windows-hints" {
		return
	}
	var records []struct {
		File, Router, Client string
		Label                managementLabel
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
	if e != nil || json.Unmarshal(raw, &records) != nil || len(records) == 0 || len(records) > 32 {
		os.Exit(2)
	}
	clear(raw)
	var sealed []string
	hosts := make(map[string]bool)
	for _, x := range records {
		s, err := inspectManagement(x.File, "")
		if err != nil || s.Router != x.Router || s.Client != x.Client || !x.Label.valid() || hosts[x.Label.Host] {
			os.Exit(3)
		}
		hosts[x.Label.Host] = true
		b := make([]byte, 28)
		rand.Read(b)
		a, e := labelCipher(x.File, b[:16])
		if e != nil {
			os.Exit(4)
		}
		plain, e := json.Marshal(x.Label)
		if e != nil {
			os.Exit(5)
		}
		b = a.Seal(b, b[16:28], plain, nil)
		clear(plain)
		sealed = append(sealed, base64.RawURLEncoding.EncodeToString(b))
	}
	payload := strings.Join(sealed, ".")
	for _, x := range records {
		s, e := inspectManagement(x.File, payload)
		if e != nil || !s.Recognized || s.Host != x.Label.Host || s.Name != x.Label.Name || s.Upstream != x.Label.Upstream {
			os.Exit(6)
		}
	}
	os.Stdout.WriteString(payload)
	os.Exit(0)
}
