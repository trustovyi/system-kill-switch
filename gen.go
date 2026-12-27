package main

import (
	"fmt"
	"net/netip"
	"strings"
)

const nftTable = "systemkillswitch"

func join(a []netip.Prefix) string {
	s := make([]string, len(a))
	for i, x := range a {
		s[i] = fmtPrefix(x)
	}
	return strings.Join(s, ", ")
}

// ---------------- Linux: nftables ----------------

// GenNft — атомарный скрипт для `nft -f -`: удаляет старую таблицу и создаёт новую.
func GenNft(p Plan) string {
	var b strings.Builder
	// трюк: создать пустую таблицу и удалить — чтобы delete не падал, если таблицы нет
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", nftTable, nftTable)
	fmt.Fprintf(&b, "table inet %s {\n", nftTable)
	for _, fam := range []struct {
		name, typ string
		v4        bool
	}{{"direct4", "ipv4_addr", true}, {"direct6", "ipv6_addr", false}} {
		if d := filter(p.Direct, fam.v4); len(d) > 0 {
			fmt.Fprintf(&b, "  set %s {\n    type %s; flags interval; auto-merge;\n    elements = { %s }\n  }\n", fam.name, fam.typ, join(d))
		}
	}
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority -10; policy accept;\n")
	b.WriteString("    oifname \"lo\" accept\n")
	for _, pat := range append(append([]string{}, linuxIfacePatterns...), p.ExtraIfces...) {
		fmt.Fprintf(&b, "    oifname %q accept\n", pat)
	}
	if v := p.v4(); len(v) > 0 {
		fmt.Fprintf(&b, "    ip daddr { %s } accept\n", join(v))
	}
	if v := p.v6(); len(v) > 0 {
		fmt.Fprintf(&b, "    ip6 daddr { %s } accept\n", join(v))
	}
	if len(filter(p.Direct, true)) > 0 {
		b.WriteString("    ip daddr @direct4 accept\n")
	}
	if len(filter(p.Direct, false)) > 0 {
		b.WriteString("    ip6 daddr @direct6 accept\n")
	}
	b.WriteString("    udp sport 68 udp dport 67 accept\n")
	b.WriteString("    ip daddr 255.255.255.255 accept\n")
	fmt.Fprintf(&b, "    ip6 daddr { %s } accept\n", strings.Join(alwaysV6, ", "))
	if p.AllowLAN {
		fmt.Fprintf(&b, "    ip daddr { %s } accept\n", strings.Join(lanV4, ", "))
		fmt.Fprintf(&b, "    ip6 daddr { %s } accept\n", strings.Join(lanV6, ", "))
	}
	b.WriteString("    counter reject with icmpx type admin-prohibited\n")
	b.WriteString("  }\n}\n")
	return b.String()
}

func GenNftOff() string {
	return fmt.Sprintf("table inet %s\ndelete table inet %s\n", nftTable, nftTable)
}

// ---------------- macOS: pf (anchor com.apple/systemkillswitch) ----------------

const pfAnchor = "com.apple/systemkillswitch"

func macIfaces(extra []string) []string {
	var out []string
	add := func(prefix string, n int) {
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("%s%d", prefix, i))
		}
	}
	add("utun", 24)
	add("ipsec", 8)
	add("ppp", 4)
	add("tun", 8)
	add("tap", 8)
	return append(out, extra...)
}

const pfDirectTable = "systemkillswitch_direct"

func GenPf(p Plan) string {
	var b strings.Builder
	if len(p.Direct) > 0 {
		fmt.Fprintf(&b, "table <%s> persist file %q\n", pfDirectTable, p.DirectFile)
	}
	// Loopback needs to pass in both directions without relying on PF state.
	b.WriteString("pass quick on lo0 all no state\n")
	for _, i := range macIfaces(p.ExtraIfces) {
		fmt.Fprintf(&b, "pass out quick on %s all no state\n", i)
	}
	if v := p.v4(); len(v) > 0 {
		fmt.Fprintf(&b, "pass out quick inet to { %s } no state\n", join(v))
	}
	if v := p.v6(); len(v) > 0 {
		fmt.Fprintf(&b, "pass out quick inet6 to { %s } no state\n", join(v))
	}
	if len(p.Direct) > 0 {
		fmt.Fprintf(&b, "pass out quick to <%s> no state\n", pfDirectTable)
	}
	b.WriteString("pass out quick inet proto udp from any port 68 to any port 67 no state\n")
	b.WriteString("pass out quick inet to 255.255.255.255 no state\n")
	fmt.Fprintf(&b, "pass out quick inet6 to { %s } no state\n", strings.Join(alwaysV6, ", "))
	if p.AllowLAN {
		fmt.Fprintf(&b, "pass out quick inet to { %s } no state\n", strings.Join(lanV4, ", "))
		fmt.Fprintf(&b, "pass out quick inet6 to { %s } no state\n", strings.Join(lanV6, ", "))
	}
	b.WriteString("block return out quick all\n")
	return b.String()
}

// ---------------- Windows: Брандмауэр Windows ----------------
// Блокирующие правила в Windows сильнее разрешающих, поэтому делаем
// «запретить на обычных адаптерах всё, КРОМЕ сервера VPN и локалки».
// Правило привязано к типу сети (Ethernet и Wi-Fi), а не к именам адаптеров: имя выключенного
// адаптера Windows в правило не принимает, а включённый позже остался бы без защиты.
// К типу Ethernet относятся и Bluetooth, USB-модемы, виртуальные адаптеры Hyper-V.
// Туннели WireGuard, Wintun и подключения VPN Windows имеют другой тип, через них трафик идёт.

const winGroup = "SystemKillSwitch"

func fmtRanges(rs []ipRange) string {
	s := make([]string, len(rs))
	for i, r := range rs {
		if r.lo == r.hi {
			s[i] = "'" + r.lo.String() + "'"
		} else {
			s[i] = "'" + r.lo.String() + "-" + r.hi.String() + "'"
		}
	}
	return strings.Join(s, ",")
}

// winExtra: физические адаптеры другого типа (встроенный сотовый модем). Типом их не закрыть,
// поэтому закрываем по имени. Без TCP/IP адаптер в интернет не ходит, и правило Windows не примет.
const winExtra = "@(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceType -notin 6,71 -and (Get-NetIPInterface -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue) })"

func GenWinOn(p Plan) string {
	allowed := p.allowedPrefixes()
	v4 := complement(allowed, true)
	v6 := complement(allowed, false)
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	b.WriteString("$off = Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name }\n")
	b.WriteString("if ($off) { Write-Error (\"" + winFirewallOff + ": \" + ($off -join ', ')) }\n")
	fmt.Fprintf(&b, "$old = @(Get-NetFirewallRule -Group '%s' -ErrorAction SilentlyContinue)\n", winGroup)
	b.WriteString("$nets = @(@{ InterfaceType = 'Wired' }, @{ InterfaceType = 'Wireless' })\n")
	b.WriteString("$extra = " + winExtra + "\n")
	b.WriteString("if ($extra.Count) { $nets += @{ InterfaceAlias = @($extra | ForEach-Object { $_.Name }) } }\n")
	// по 1000 диапазонов на правило — у брандмауэра Windows есть предел на размер одного правила
	for _, fam := range []struct {
		name string
		rs   []ipRange
		v4   bool
	}{{"IPv4", v4, true}, {"IPv6", v6, false}} {
		// Старые VPN (OpenVPN с TAP) выглядят как Ethernet: их адреса из запрета вычитаем.
		local := ""
		var tap []netip.Prefix
		for _, a := range p.TapAddrs {
			if a.Is4() == fam.v4 {
				tap = append(tap, singlePrefix(a))
			}
		}
		if len(tap) > 0 {
			local = fmt.Sprintf("if ($net.InterfaceType -eq 'Wired') { $net.LocalAddress = @(%s) }; ", fmtRanges(complement(tap, fam.v4)))
		}
		for i := 0; i < len(fam.rs); i += 1000 {
			j := i + 1000
			if j > len(fam.rs) {
				j = len(fam.rs)
			}
			fmt.Fprintf(&b, "foreach ($on in $nets) { $net = $on.Clone(); %sNew-NetFirewallRule -DisplayName 'System Kill Switch: block %s outside VPN #%d' -Description '%s' -Group '%s' -Direction Outbound -Action Block @net -RemoteAddress @(%s) | Out-Null }\n",
				local, fam.name, i/1000+1, tapMark(p.TapAddrs), winGroup, fmtRanges(fam.rs[i:j]))
		}
	}
	b.WriteString("if ($old.Count) { $old | Remove-NetFirewallRule }\n")
	return b.String()
}

const winFirewallOff = "Брандмауэр Windows выключен для профилей"

// tapMark goes into the description of the rules: which TAP addresses they were made for.
func tapMark(addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return "tap:" + strings.Join(s, " ")
}

// GenWinTap prints the addresses of TAP adapters, one per line, in a stable order. Drivers up to
// 9.23 call themselves Ethernet (type 6). Later ones, Wintun and WireGuard do not and need nothing.
func GenWinTap() string {
	return `Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceType -eq 6 -and -not $_.HardwareInterface -and $_.ComponentID -match 'tap|vpn' } |
  ForEach-Object { Get-NetIPAddress -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue } | ForEach-Object { ($_.IPAddress -split '%')[0] } |
  Where-Object { $_ -notlike 'fe80:*' -and $_ -notlike '169.254.*' } | Sort-Object -Unique
`
}

// GenWinRules prints the blocked ranges and which adapters they cover. The types come from the
// registry: the cmdlets ask about each rule separately and are slow.
func GenWinRules() string {
	return fmt.Sprintf(`$r = Get-NetFirewallRule -Group '%s' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' }
if (-not $r) { exit 1 }
$off = Get-NetFirewallProfile | Where-Object { -not $_.Enabled }
if ($off) { Write-Output 'FIREWALL_OFF'; exit 2 }
$r | Get-NetFirewallAddressFilter | ForEach-Object { $_.RemoteAddress }
$key = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
$raw = @($key.GetValueNames() | ForEach-Object { $key.GetValue($_) } | Where-Object { $_ -like '*|EmbedCtxt=%s|*' -and $_ -like '*|Active=TRUE|*' })
Write-Output ('#wired ' + @($raw -like '*|IFType=Lan|*').Count)
Write-Output ('#wireless ' + @($raw -like '*|IFType=Wireless|*').Count)
foreach ($a in %s) { if (-not @($raw -like ('*|IF=' + $a.InterfaceGuid + '|*')).Count) { Write-Output '#open' } }
Write-Output ('#mark ' + @($r)[0].Description)
Write-Output ('#now tap:' + (@(%s) -join ' '))
$free = @(($r | Select-Object -First 1).Description -replace '^tap:' -split ' ')
@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0', '0.0.0.0/1' -ErrorAction SilentlyContinue).ifIndex | Sort-Object -Unique |
  ForEach-Object { Get-NetAdapter -IncludeHidden -InterfaceIndex $_ -ErrorAction SilentlyContinue } |
  Where-Object { $_.InterfaceType -eq 6 -and -not $_.HardwareInterface -and $_.ComponentID -and $_.ComponentID -notmatch '^(ms_|vms_)' } |
  Where-Object { -not @((Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress | Where-Object { $_ -in $free }).Count } |
  ForEach-Object { Write-Output ('#closed ' + $_.Name) }
exit 0
`, winGroup, winGroup, winExtra, strings.TrimSpace(GenWinTap()))
}

func GenWinOff() string {
	return fmt.Sprintf("Get-NetFirewallRule -Group '%s' -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n", winGroup)
}

func GenWinActive() string {
	return fmt.Sprintf("if (Get-NetFirewallRule -Group '%s' -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }\n", winGroup)
}
