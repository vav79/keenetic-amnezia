package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var unavailable = errors.New("не удалось подтвердить состояние локального Docker. Запуск остановлен")

type inventory struct {
	Server                    string
	Port, Segment, Containers int
	At                        int64
	Checked                   bool
}
type mapping struct{ HostPort string }
type container struct {
	ID    string
	Ports []struct {
		PublicPort int
		Type       string
	}
}
type hostOptions struct{ PortBindings map[string][]mapping }
type network struct {
	IPAM struct{ Config []struct{ Subnet string } }
}

var dockerID = regexp.MustCompile("^[0-9a-f]{64}$")

func dockerRead(path string, dst any) error { return readSocket("/var/run/docker.sock", path, dst) }
func readSocket(sock, path string, dst any) error {
	// Fixed local Unix socket. Never use DOCKER_HOST, SSH or a remote context.
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}
	client := http.Client{Timeout: 4 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := client.Get("http://localhost/v1.45/" + path)
	if e != nil {
		return unavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(dst) != nil {
		return unavailable
	}
	return nil
}
func audit(l layout, get func(string, any) error, subnets []netip.Prefix) (inventory, error) {
	var zero inventory
	if !l.paramsOK() {
		return zero, invalid
	}
	var list []container
	if get("containers/json?all=1", &list) != nil || list == nil {
		return zero, unavailable
	}
	for _, c := range list {
		for _, p := range c.Ports {
			if p.Type == "udp" && p.PublicPort == l.Port {
				return zero, conflict
			}
		}
		if !dockerID.MatchString(c.ID) {
			return zero, unavailable
		}
		var details struct{ HostConfig *hostOptions }
		if get("containers/"+c.ID+"/json", &details) != nil || details.HostConfig == nil {
			return zero, unavailable
		}
		for k, bindings := range details.HostConfig.PortBindings {
			if !strings.HasSuffix(k, "/udp") {
				continue
			}
			for _, v := range bindings {
				if v.HostPort == "" {
					continue
				}
				a, b, ran := strings.Cut(v.HostPort, "-")
				if !ran {
					b = a
				}
				lo, e := strconv.Atoi(a)
				hi, err := strconv.Atoi(b)
				if e != nil || err != nil || hi < lo {
					return zero, unavailable
				}
				if l.Port >= lo && l.Port <= hi {
					return zero, conflict
				}
			}
		}
	}
	var nets []network
	if get("networks", &nets) != nil || nets == nil {
		return zero, unavailable
	}
	for _, network := range nets {
		for _, config := range network.IPAM.Config {
			if config.Subnet == "" {
				continue
			}
			n, e := netip.ParsePrefix(config.Subnet)
			if e != nil {
				return zero, unavailable
			}
			subnets = append(subnets, n)
		}
	}
	planned := netip.MustParsePrefix(l.ip(0) + "/24")
	for _, n := range subnets {
		if n.Overlaps(planned) {
			return zero, conflict
		}
	}
	return inventory{l.Server, l.Port, l.Segment, len(list), time.Now().Unix(), true}, nil
}
func inspect(l layout) (inventory, error) {
	addrs, e := net.InterfaceAddrs()
	if e != nil {
		return inventory{}, unavailable
	}
	var prefixes []netip.Prefix
	for _, a := range addrs {
		if n, e := netip.ParsePrefix(a.String()); e == nil {
			prefixes = append(prefixes, n)
		}
	}
	v, e := audit(l, dockerRead, prefixes)
	if e != nil {
		return inventory{}, e
	}
	// A live bind remains the final arbiter on startup.
	for _, proto := range []string{"udp4", "udp6"} {
		sock, e := net.ListenPacket(proto, fmt.Sprintf(":%d", l.Port))
		if e != nil {
			return inventory{}, conflict
		}
		sock.Close()
	}
	return v, nil
}
func (v inventory) matches(l layout) bool {
	age := time.Now().Unix() - v.At
	return v.Checked && age >= 0 && age < 30 && v.Server == l.Server && v.Port == l.Port && v.Segment == l.Segment
}
