package main

import (
	"fmt"
	"strings"
)

// RRD samples are not lifetime counters. Keep the two independent lists in
// router order. A displayed host name alone cannot identify a device by MAC.
func trafficSummary(reply []any) string {
	keys := []string{"rxbytes", "txbytes"}
	var lines []string
	for i, key := range keys {
		lines = append(lines, []string{"Приём · RX", "Передача · TX"}[i])
		n := 0
		var walk func(any, int)
		walk = func(v any, depth int) {
			if depth > 10 || n >= 32 {
				return
			}
			switch x := v.(type) {
			case []any:
				for _, val := range x {
					walk(val, depth+1)
				}
			case object:
				if _, ok := x[key]; ok {
					name := deviceTitle(txt(x, "name"))
					mac := strings.ToLower(txt(x, "mac"))
					if macPattern.MatchString(mac) {
						name += " · …" + mac[12:]
					}
					bytes, err := counter(x[key])
					if err == nil && name != "" && bytes <= 1<<53-1 {
						lines = append(lines, fmt.Sprintf("%s · %s", name, dataVolume(bytes)))
						n++
					}
					return
				}
				for _, child := range x {
					walk(child, depth+1)
				}
			}
		}
		if i < len(reply) {
			walk(reply[i], 0)
		}
		if n == 0 {
			lines = append(lines, "Нет данных")
		}
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n") + "Выборка роутера по зарегистрированным устройствам. Период определяет прошивка. Совпадающие имена не объединены."
}
func (a *routerAPI) readTraffic() (report, error) {
	items, e := a.parse([]string{"show ip hotspot summary rxbytes count 32", "show ip hotspot summary txbytes count 32"})
	if e != nil {
		return report{}, e
	}
	return report{Message: trafficSummary(items)}, nil
}
