package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func update(d *device.Device, l, next layout) error {
	if !next.valid() || l.Amnezia != next.Amnezia || l.Server != next.Server || l.Port != next.Port || l.Segment != next.Segment || !bytes.Equal(l.Key, next.Key) || next.Next < l.Next {
		return invalid
	}
	for name, old := range l.Peers {
		p, ok := next.Peers[name]
		if ok && p.ID == old.ID && bytes.Equal(p.Public, old.Public) && bytes.Equal(p.PSK, old.PSK) {
			continue
		}
		if name == "router" {
			return invalid
		}
		if d.IpcSet(fmt.Sprintf("public_key=%x\nremove=true\n", old.Public)) != nil {
			return invalid
		}
	}
	for name, p := range next.Peers {
		if bytes.Equal(l.Peers[name].Public, p.Public) {
			continue
		}
		if d.IpcSet(peerSettings(next, p)) != nil {
			return invalid
		}
	}
	return nil
}
func run(dir string) error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("запускайте узел от отдельного непривилегированного пользователя")
	}
	l, e := load(dir)
	if e != nil {
		return e
	}
	var receipt inventory
	if json.NewDecoder(io.LimitReader(os.Stdin, 512)).Decode(&receipt) != nil || !receipt.matches(l) {
		return unavailable
	}
	// Prefer the actual public source on multi-homed VPS hosts. Existing
	// NAT deployments may only have a private local address.
	bind := conn.NewDefaultBind()
	addresses, e := net.InterfaceAddrs()
	if e != nil {
		return unavailable
	}
	public := netip.MustParseAddr(l.Server)
	for _, a := range addresses {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr() == public {
			bind = &endpointBind{ip: public}
			break
		}
	}
	d, e := startRelay(l, bind)
	if e != nil {
		return e
	}
	defer d.Close()
	fmt.Fprintln(os.Stderr, "Узел запущен. Для остановки нажмите Ctrl+C.")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-sig:
			return nil
		case <-tick.C:
			n, e := load(dir)
			if e != nil || update(d, l, n) != nil {
				return invalid
			}
			l = n
		}
	}
}
func cli(a []string) error {
	if len(a) == 4 && (a[0] == "check" || a[0] == "prepare" || a[0] == "prepare-awg" || a[0] == "central") {
		p, e := strconv.Atoi(a[2])
		n, err := strconv.Atoi(a[3])
		l := layout{Amnezia: a[0] == "prepare-awg", Server: a[1], Port: p, Segment: n}
		if e != nil || err != nil || !l.paramsOK() {
			return invalid
		}
		if a[0] == "check" {
			result, e := inspect(l)
			if e != nil {
				return e
			}
			fmt.Fprintln(os.Stderr, "Проверка пройдена. Контейнеров проверено", result.Containers)
			return json.NewEncoder(os.Stdout).Encode(result)
		}
		if os.Geteuid() == 0 {
			return invalid
		}
		dir := fmt.Sprintf("domset-%d", n)
		if e = prepare(dir, l, a[0] == "central"); e != nil {
			return e
		}
		fmt.Println("Создан закрытый каталог", dir)
		return nil
	}
	if len(a) == 3 && a[0] == "run" && a[2] == "--confirm" {
		return run(a[1])
	}
	if len(a) == 4 && a[3] == "--confirm" && (a[0] == "issue" || a[0] == "revoke") && os.Geteuid() != 0 {
		if err := change(a[1], a[2], a[0] == "issue"); err != nil {
			return err
		}
		fmt.Println("Список обновлён. Работающий узел перечитает его в течение секунды.")
		return nil
	}
	return fmt.Errorf("check | prepare | prepare-awg | central <IPv4> <UDP> <номер сети>\nrun <каталог> --confirm\nissue | revoke <каталог> <имя> --confirm")
}
func main() {
	if e := cli(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
