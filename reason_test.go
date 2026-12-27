package main

import (
	"testing"

	"github.com/trustovyi/system-kill-switch/geoip"
)

func TestFailReason(t *testing.T) {
	for text, want := range map[string]string{
		"": "",
		"служба System Kill Switch не работает. Запустите установщик ещё раз":   "service_off",
		"фильтр Windows: сеанс: 0x000006d9":                                     "firewall_service",
		"фильтр Windows: правило: 0x00000005":                                   "no_rights",
		"не найден nft — установите пакет nftables (sudo apt install nftables)": "no_nft",
		"pfctl -E: exit status 1": "pf",
		"правила применились неправильно — Закрыты все сетевые адаптеры": "not_applied",
		geoip.ErrMissing.Error(): "no_list",
		"New-NetFirewallRule : The specified interface was not found on the system. 192.0.2.10": "unknown",
	} {
		if got := failReason(text); got != want {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
}
