package main

import (
	"testing"

	"github.com/trustovyi/system-kill-switch/geoip"
)

func TestFailReason(t *testing.T) {
	for text, want := range map[string]string{
		"":                          "",
		winFirewallOff + ": Public": "firewall_off",
		"New-NetFirewallRule : There are no more endpoints available from the endpoint mapper.": "firewall_service",
		"New-NetFirewallRule : Access is denied.":                                               "no_rights",
		"не найден nft — установите пакет nftables (sudo apt install nftables)":                 "no_nft",
		"pfctl -E: exit status 1": "pf",
		"правила применились неправильно — Закрыты все сетевые адаптеры": "not_applied",
		geoip.ErrMissing.Error(): "no_list",
		"exec: \"powershell.exe\": executable file not found in %PATH%":                         "no_powershell",
		"New-NetFirewallRule : The specified interface was not found on the system. 192.0.2.10": "unknown",
	} {
		if got := failReason(text); got != want {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
}
