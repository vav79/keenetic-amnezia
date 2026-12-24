package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

var invalid = errors.New("проверьте параметры, права и состояние комплекта")
var conflict = errors.New("порт, сеть или комплект уже заняты. Действующие каналы оставлены без изменений")
var alias = regexp.MustCompile("^[a-z][a-z0-9_-]{0,29}$")

type peer struct {
	ID          int
	Public, PSK []byte
}
type layout struct {
	Amnezia             bool `json:",omitempty"`
	Server              string
	Port, Segment, Next int
	Key                 []byte
	Peers               map[string]peer
}

func (l layout) ip(id int) string { return fmt.Sprintf("10.176.%d.%d", l.Segment, id) }
func (l layout) paramsOK() bool {
	ip, e := netip.ParseAddr(l.Server)
	if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || l.Port < 1024 || l.Port > 65535 || l.Segment < 1 || l.Segment > 254 {
		return false
	}
	for _, network := range []string{"0.0.0.0/8", "100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(network).Contains(ip) {
			return false
		}
	}
	return true
}
func (l layout) valid() bool {
	if !l.paramsOK() || len(l.Key) != 32 || l.Next < 4 || l.Next > 255 || l.Peers["router"].ID != 2 {
		return false
	}
	seen := map[int]bool{}
	keys := map[string]bool{}
	for name, p := range l.Peers {
		if !alias.MatchString(name) || p.ID < 2 || p.ID >= l.Next || seen[p.ID] || len(p.Public) != 32 || len(p.PSK) != 32 || keys[string(p.Public)] {
			return false
		}
		seen[p.ID] = true
		keys[string(p.Public)] = true
	}
	return true
}
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func (l *layout) add(name string) (string, error) {
	if !alias.MatchString(name) || name == "hub" || name == "router" && l.Next != 2 || l.Next > 254 || l.Peers[name].ID != 0 {
		return "", invalid
	}
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return "", invalid
	}
	server, e := ecdh.X25519().NewPrivateKey(l.Key)
	if e != nil {
		return "", invalid
	}
	p := peer{l.Next, k.PublicKey().Bytes(), make([]byte, 32)}
	rand.Read(p.PSK)
	l.Peers[name] = p
	l.Next++
	routes := l.ip(2) + "/32"
	if p.ID == 2 {
		routes = l.ip(0) + "/24"
	}
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\nMTU = 1280\n"+l.profileOptions()+"\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s:%d\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		b64(k.Bytes()), l.ip(p.ID), b64(server.PublicKey().Bytes()), b64(p.PSK), l.Server, l.Port, routes), nil
}
func (l layout) central() string {
	var s strings.Builder
	fmt.Fprintf(&s, "[Interface]\nAddress = %s/32\nPrivateKey = %s\nListenPort = %d\nMTU = 1280\n"+l.profileOptions(), l.ip(1), b64(l.Key), l.Port)
	for _, name := range []string{"router", "client"} {
		p := l.Peers[name]
		fmt.Fprintf(&s, "\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n", b64(p.Public), b64(p.PSK), l.ip(p.ID))
	}
	return s.String()
}
func create(path, body string) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return conflict
	}
	defer f.Close()
	if _, e = f.WriteString(body); e != nil || f.Sync() != nil {
		return invalid
	}
	return f.Close()
}
func (l layout) save(dir string) error {
	if !l.valid() {
		return invalid
	}
	b, e := json.Marshal(l)
	if e != nil {
		return invalid
	}
	tmp := filepath.Join(dir, ".pending")
	if e = create(tmp, string(b)); e != nil {
		return e
	}
	if os.Rename(tmp, filepath.Join(dir, "server.json")) != nil {
		return invalid
	}
	return nil
}
func prepare(dir string, l layout, central bool) error {
	if !l.paramsOK() {
		return invalid
	}
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return invalid
	}
	l.Next = 2
	l.Key = k.Bytes()
	l.Peers = map[string]peer{}
	if os.Mkdir(dir, 0700) != nil {
		return conflict
	}
	for _, name := range []string{"router", "client"} {
		text, e := l.add(name)
		if e != nil {
			return e
		}
		if e = create(filepath.Join(dir, name+".conf"), text); e != nil {
			return e
		}
	}
	if central {
		return create(filepath.Join(dir, "hub.conf"), l.central())
	}
	return l.save(dir)
}
func load(dir string) (layout, error) {
	var l layout
	path := filepath.Join(dir, "server.json")
	for _, name := range []string{dir, path} {
		s, e := os.Lstat(name)
		if e != nil || s.Mode().Perm()&0077 != 0 || s.Mode()&os.ModeSymlink != 0 || int(s.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return l, invalid
		}
		if name == path && (!s.Mode().IsRegular() || s.Size() > 100000) {
			return l, invalid
		}
	}
	b, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(b, &l) != nil || !l.valid() {
		return l, invalid
	}
	return l, nil
}
func change(dir, name string, issue bool) error {
	if !alias.MatchString(name) || name == "router" || name == "hub" {
		return invalid
	}
	lock, e := os.Open(dir)
	if e != nil {
		return invalid
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return conflict
	}
	l, e := load(dir)
	if e != nil {
		return e
	}
	if issue {
		data, e := l.add(name)
		if e != nil {
			return e
		}
		path := filepath.Join(dir, name+".conf")
		if e = create(path, data); e != nil {
			return e
		}
		if e = l.save(dir); e != nil {
			os.Remove(path)
			return e
		}
		return nil
	}
	if l.Peers[name].ID < 3 {
		return invalid
	}
	delete(l.Peers, name)
	return l.save(dir)
}

func (l layout) profileOptions() string {
	if l.Amnezia {
		return awgProfile
	}
	return ""
}
func (l layout) vpnOptions() string {
	if l.Amnezia {
		return awgIPC
	}
	return ""
}

const awgIPC = "jc=4\njmin=40\njmax=80\ns1=52\ns2=64\nh1=131000011\nh2=231000011\nh3=331000011\nh4=431000011\n"

const awgProfile = "Jc = 4\nJmin = 40\nJmax = 80\nS1 = 52\nS2 = 64\nH1 = 131000011\nH2 = 231000011\nH3 = 331000011\nH4 = 431000011\n"
