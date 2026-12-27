package main

import (
	"net/netip"
	"strings"
	"testing"
)

// Все адреса в тестах вымышленные: только 192.0.2.x и 2001:db8::.

func testPrefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func testWinPlan(t *testing.T, allowLAN bool) Plan {
	t.Helper()
	return Plan{
		Servers: testPrefixes(t,
			"192.0.2.10/32",
			"192.0.2.160/28",
			"2001:db8::10/128",
			"2001:db8:abcd::/48",
		),
		Direct: testPrefixes(t,
			"192.0.2.64/26",
			"192.0.2.200/32",
			"2001:db8:100::/48",
		),
		AllowLAN:   allowLAN,
		ExtraIfces: []string{"'; Remove-Item -Recurse C:\\; '"},
		DirectFile: "'; Write-Error pwned; '",
	}
}

func containsPrefix(all []netip.Prefix, p netip.Prefix) bool {
	want := p.Masked()
	for _, x := range all {
		if x.Masked() == want {
			return true
		}
	}
	return false
}

func rangesOverlapPrefix(rs []ipRange, p netip.Prefix) bool {
	r := prefixRange(p)
	for _, x := range rs {
		if !(r.hi.Less(x.lo) || x.hi.Less(r.lo)) {
			return true
		}
	}
	return false
}

func addrInRanges(rs []ipRange, a string) bool {
	x := netip.MustParseAddr(a)
	for _, r := range rs {
		if !x.Less(r.lo) && !r.hi.Less(x) {
			return true
		}
	}
	return false
}

func TestWindowsPlanAllowedPrefixes(t *testing.T) {
	p := testWinPlan(t, false)
	allowed := p.allowedPrefixes()

	for _, want := range append(append([]netip.Prefix{}, p.Servers...), p.Direct...) {
		if !containsPrefix(allowed, want) {
			t.Errorf("allowedPrefixes не содержит %s", want)
		}
	}
	for _, s := range append(append([]string{}, alwaysV4...), alwaysV6...) {
		if !containsPrefix(allowed, netip.MustParsePrefix(s)) {
			t.Errorf("allowedPrefixes не содержит обязательный %s", s)
		}
	}
	always := append(append([]string{}, alwaysV4...), alwaysV6...)
	for _, s := range append(append([]string{}, lanV4...), lanV6...) {
		if containsPrefix(allowed, netip.MustParsePrefix(s)) && !containsPrefix(testPrefixes(t, always...), netip.MustParsePrefix(s)) {
			t.Errorf("без AllowLAN в allowedPrefixes попал %s", s)
		}
	}

	p.AllowLAN = true
	allowed = p.allowedPrefixes()
	for _, s := range append(append([]string{}, lanV4...), lanV6...) {
		if !containsPrefix(allowed, netip.MustParsePrefix(s)) {
			t.Errorf("с AllowLAN в allowedPrefixes нет %s", s)
		}
	}
}

func TestWindowsComplementExactV4AndCoverage(t *testing.T) {
	p := Plan{
		Servers: testPrefixes(t, "192.0.2.10/32"),
		Direct:  testPrefixes(t, "192.0.2.128/26"),
	}
	allowed := p.allowedPrefixes()
	rs := complement(allowed, true)

	// 192.0.2.10 и 192.0.2.128/26 (192.0.2.128-191) и бродкаст исключены.
	// Всё остальное IPv4 — три диапазона без дыр и наложений.
	want := []ipRange{
		{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("192.0.2.9")},
		{netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.127")},
		{netip.MustParseAddr("192.0.2.192"), netip.MustParseAddr("255.255.255.254")},
	}
	if len(rs) != len(want) {
		t.Fatalf("получено %d диапазонов, ожидалось %d: %+v", len(rs), len(want), rs)
	}
	for i := range want {
		if rs[i] != want[i] {
			t.Errorf("диапазон %d = %+v, ожидался %+v", i, rs[i], want[i])
		}
	}

	for _, x := range []string{"192.0.2.10", "192.0.2.128", "192.0.2.191", "255.255.255.255"} {
		if addrInRanges(rs, x) {
			t.Errorf("разрешённый адрес %s попал в блокируемые диапазоны", x)
		}
	}
	for _, x := range []string{"192.0.2.9", "192.0.2.11", "192.0.2.127", "192.0.2.192"} {
		if !addrInRanges(rs, x) {
			t.Errorf("адрес %s вне allow не попал в блокируемые диапазоны", x)
		}
	}

	// Для плана с IPv6 и LAN проверяем, что allow не пересекается с блоком,
	// а адреса вне allow — блокируются.
	p2 := testWinPlan(t, true)
	allowed2 := p2.allowedPrefixes()
	v4 := complement(allowed2, true)
	v6 := complement(allowed2, false)
	for _, pref := range allowed2 {
		if pref.Addr().Is4() {
			if rangesOverlapPrefix(v4, pref) {
				t.Errorf("IPv4 allow %s пересекается с блокировкой", pref)
			}
		} else if rangesOverlapPrefix(v6, pref) {
			t.Errorf("IPv6 allow %s пересекается с блокировкой", pref)
		}
	}
	for _, x := range []string{"192.0.2.10", "192.0.2.100", "192.0.2.200"} {
		if addrInRanges(v4, x) {
			t.Errorf("IPv4 allow %s заблокирован", x)
		}
	}
	for _, x := range []string{"192.0.2.9", "192.0.2.201", "192.0.2.254"} {
		if !addrInRanges(v4, x) {
			t.Errorf("IPv4 %s вне allow не заблокирован", x)
		}
	}
	linkLocal := netip.MustParsePrefix(alwaysV6[0]).Addr().Next().String()
	for _, x := range []string{"2001:db8::10", "2001:db8:abcd::1", "2001:db8:100::1", linkLocal} {
		if addrInRanges(v6, x) {
			t.Errorf("IPv6 allow %s заблокирован", x)
		}
	}
	for _, x := range []string{"2001:db8::11", "2001:db8:200::1", "2001:db8:ffff::1"} {
		if !addrInRanges(v6, x) {
			t.Errorf("IPv6 %s вне allow не заблокирован", x)
		}
	}
	// Без LAN приватные сети тоже должны блокироваться.
	p3 := testWinPlan(t, false)
	v4noLAN := complement(p3.allowedPrefixes(), true)
	lanAddr := netip.MustParsePrefix(lanV4[0]).Addr().Next().String()
	if !addrInRanges(v4noLAN, lanAddr) {
		t.Errorf("без AllowLAN адрес %s не заблокирован", lanAddr)
	}
}

func TestWindowsRulesText(t *testing.T) {
	for _, lan := range []bool{false, true} {
		p := testWinPlan(t, lan)
		text := GenWin(p)
		if text != GenWin(p) || strings.Contains(text, "pwned") {
			t.Fatal("unexpected text")
		}
		rs := parseWinRanges(text)
		for _, pref := range p.allowedPrefixes() {
			if hits(rs, pref) {
				t.Errorf("allow %s is closed", pref)
			}
		}
		for _, x := range []string{"192.0.2.9", "192.0.2.254", "2001:db8::11", "2001:db8:ffff::1"} {
			if !addrInRanges(rs, x) {
				t.Errorf("%s is open", x)
			}
		}
		for _, x := range []string{"10.0.0.1", "192.168.0.1", "fc00::1"} {
			if addrInRanges(rs, x) == lan {
				t.Errorf("local %s, LAN %v", x, lan)
			}
		}
		if addrInRanges(rs, "fe80::1") {
			t.Error("neighbour discovery is closed")
		}
	}
}

func TestWindowsVerifyDirectChecksAllPrefixes(t *testing.T) {
	direct := testPrefixes(t,
		"192.0.2.0/28",
		"192.0.2.16/28",
		"192.0.2.32/28",
		"192.0.2.48/28",
	)
	// Блокируем именно вторую сеть (не первую, не среднюю по индексу и не последнюю).
	bad := "192.0.2.16-192.0.2.31\n"
	c := verifyDirectWindows(bad, direct)
	if c.OK {
		t.Fatal("verifyDirectWindows не заметил заблокированную сеть 192.0.2.16/28")
	}
	if !strings.Contains(c.Detail, "192.0.2.16/28") {
		t.Errorf("неожиданная деталь ошибки: %q", c.Detail)
	}

	p := testWinPlan(t, false)
	if c := verifyDirectWindows(GenWin(p), p.Direct); !c.OK {
		t.Fatalf("verifyDirectWindows rejected right rules: %s", c.Detail)
	}
}

func TestWindowsParseWinRangesIPv4IPv6(t *testing.T) {
	text := "192.0.2.0-192.0.2.9\n2001:db8::1-2001:db8::ff\n" // документационные диапазоны RFC 5737/3849
	rs := parseWinRanges(text)
	if len(rs) != 2 {
		t.Fatalf("ожидалось 2 диапазона, получено %d: %+v", len(rs), rs)
	}
	if rs[0].lo != netip.MustParseAddr("192.0.2.0") || rs[0].hi != netip.MustParseAddr("192.0.2.9") {
		t.Errorf("неверный IPv4-диапазон: %+v", rs[0])
	}
	if rs[1].lo != netip.MustParseAddr("2001:db8::1") || rs[1].hi != netip.MustParseAddr("2001:db8::ff") {
		t.Errorf("неверный IPv6-диапазон: %+v", rs[1])
	}
}

func TestCountryToggleKeepsExplicitExceptions(t *testing.T) {
	p := Plan{Servers: testPrefixes(t, "192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32"), AllowLAN: true}
	for _, on := range []bool{true, false, true} {
		p.Direct = nil
		if on {
			p.Direct = testPrefixes(t, "192.0.2.0/24")
		}
		nft, pf := GenNft(p), GenPf(p)
		blocked := complement(p.allowedPrefixes(), true)
		if strings.Contains(nft, "@direct4 accept") != on || strings.Contains(pf, "pass out quick to <"+pfDirectTable+">") != on || addrInRanges(blocked, "192.0.2.99") == on {
			t.Fatal("country exception mismatch")
		}
		for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
			if !strings.Contains(nft, ip) || !strings.Contains(pf, ip) || addrInRanges(blocked, ip) {
				t.Fatal("explicit exception lost")
			}
		}
		if !addrInRanges(blocked, "198.51.100.1") || !strings.Contains(pf, "block return out quick all") || !strings.Contains(nft, "counter reject") {
			t.Fatal("default block lost")
		}
	}
}

func TestWindowsAdaptersCheck(t *testing.T) {
	for text, want := range map[string]bool{
		"#wired 12\r\n#wireless 12\r\n":          true,
		"#wired 12\r\n#wireless 12\r\n#open\r\n": false,
		"#wired 12\n#wireless 6\n":               false,
		"#wired 0\n#wireless 0\n":                false, // rules of 1.0.4: by adapter name
		"":                                       false,
	} {
		if verifyWinAdapters(text).OK != want {
			t.Errorf("%q", text)
		}
	}
	rs := parseWinRanges("10.0.0.0-10.0.0.9 10.0.0.20-10.0.0.29 10.0.0.0-10.0.0.9")
	for p, want := range map[string]bool{"10.0.0.9/32": true, "10.0.0.10/32": false, "10.0.0.16/29": true, "10.0.0.30/32": false, "9.0.0.0/8": false} {
		if len(rs) != 2 || hits(rs, netip.MustParsePrefix(p)) != want {
			t.Errorf("%s", p)
		}
	}
}
