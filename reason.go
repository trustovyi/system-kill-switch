package main

import (
	"strings"

	"github.com/trustovyi/system-kill-switch/geoip"
)

// failReason names the cause for the window. The raw error can hold addresses and paths,
// so the window gets a code and has its own text for each one.
func failReason(err string) string {
	if err == "" {
		return ""
	}
	low := strings.ToLower(err)
	has := func(parts ...string) bool {
		for _, p := range parts {
			if strings.Contains(low, strings.ToLower(p)) {
				return true
			}
		}
		return false
	}
	switch {
	case has(winFirewallOff, "Брандмауэр Windows выключен"):
		return "firewall_off"
	case has("0x800706d9", "0x80070422", "no more endpoints", "mpssvc", "service cannot be started"):
		return "firewall_service"
	case has("access is denied", "0x80070005", "permission denied", "operation not permitted", "отказано в доступе"):
		return "no_rights"
	case has("disabled by your administrator", "group policy", "групповой политик", "constrainedlanguage"):
		return "policy"
	case has("не найден nft"):
		return "no_nft"
	case has("фильтр pf выключен", "pfctl"):
		return "pf"
	case has("правила применились неправильно", "защита закрывает не все"):
		return "not_applied"
	case has(geoip.ErrMissing.Error(), geoip.ErrInvalid.Error()):
		return "no_list"
	case has("не удалось получить ни одного ip", "не знаю адрес vpn-сервера", "нет ни подписки"):
		return "no_servers"
	case has("executable file not found", "powershell"):
		return "no_powershell"
	}
	return "unknown"
}
