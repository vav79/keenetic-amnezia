package main

import (
	"strings"
	"testing"
	"time"
)

func TestPulse37(t *testing.T) {
	start := time.Unix(1600000000, 0)
	f := frame37{Uptime: 1000, HasDevices: true, HasVPN: true, Security: "a", Devices: []readingPoint{{ID: phone, Name: "Phone", RX: "134", TX: "42", Status: "online"}}, VPN: []readingPoint{{ID: "Wireguard1", Tag: "one", Status: "На связи", RX: "9223372036854775808", TX: "2"}}}
	p := observe37(f, "", start)
	if len(p.Events) > 0 || strings.Contains(p.Usage, "За интервал") {
		t.Fatal("baseline")
	}
	f.Devices = append(f.Devices, readingPoint{ID: mesh, Name: "Laptop", Status: "online"})
	f.Devices[0].RX = "235"
	f.VPN[0].Status = "Нет обмена"
	f.VPN[0].RX = "9223372036854775811"
	f.Uptime += 100
	f.Security = "b"
	p = observe37(f, p.Memory, start.Add(100*time.Second))
	if len(p.Events) != 3 || !strings.Contains(p.Usage, "RX 101 Б") || !strings.Contains(p.Usage, "RX 3 Б") || !strings.Contains(p.Usage, "нет счётчиков") {
		t.Fatal(p.Usage, p.Latest)
	}
	f.Security = ""
	f.Devices[0].RX = "5"
	f.VPN[0].Tag = "other"
	p = observe37(f, p.Memory, start.Add(105*time.Second))
	if p.Latest != "" || strings.Contains(p.Usage, "За интервал") {
		t.Fatal("reset/duplicate")
	}
	p = observe37(frame37{}, p.Memory, start.Add(111*time.Second))
	p = observe37(f, p.Memory, start.Add(112*time.Second))
	if p.Latest != "" || len(p.Events) != 3 {
		t.Fatal("partial data")
	}
}
func TestTrafficSummary(t *testing.T) {
	x := trafficSummary([]any{object{"show": object{"host": []any{object{"name": "TV", "rxbytes": 128, "password": "TESTSECRET"}, object{"name": "TV", "rxbytes": "2048"}}}}, object{"host": []any{object{"name": "TV", "txbytes": 512}}}})
	if strings.Contains(x, "TESTSECRET") || strings.Count(x, "TV") != 3 || !strings.Contains(x, "128 Б") || !strings.Contains(x, "512 Б") {
		t.Fatal(x)
	}
	if !strings.Contains(trafficSummary(nil), "Нет данных") {
		t.Fatal("empty")
	}
}
