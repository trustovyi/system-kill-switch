package main

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Check — один пункт самопроверки, показывается в окне.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

func parsePrefixes(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, singlePrefix(a))
		}
	}
	return out
}

// verifyRules перечитывает правила из файрвола и сверяет с тем, что должно быть.
func verifyRules(applied, direct []netip.Prefix) []Check {
	text, err := backendRules()
	if err != nil || strings.TrimSpace(text) == "" {
		d := "правил System Kill Switch в файрволе нет"
		if err != nil {
			d = err.Error()
		}
		return []Check{{Name: "Правила загружены в файрвол", OK: false, Detail: d}}
	}
	checks := []Check{{Name: "Правила загружены в файрвол", OK: true}}

	var missing []string
	if goos() == "windows" {
		blocked := parseWinRanges(text)
		if len(blocked) == 0 {
			checks = append(checks, Check{Name: "Блокировка трафика мимо VPN", OK: false, Detail: "нет блокирующих диапазонов"})
		} else {
			checks = append(checks, Check{Name: "Блокировка трафика мимо VPN", OK: true})
		}
		checks = append(checks, verifyWinAdapters(text))
		for _, p := range applied {
			if hits(blocked, p) {
				missing = append(missing, fmtPrefix(p))
			}
		}
	} else {
		blockWord := "reject"
		if goos() == "darwin" {
			blockWord = "block"
		}
		checks = append(checks, Check{Name: "Блокировка трафика мимо VPN", OK: strings.Contains(text, blockWord)})
		var pfAllowed []netip.Prefix
		if goos() == "darwin" {
			pfAllowed, _ = pfAllowedPrefixes(text, nil)
		}
		var nftAllowed []ipRange
		if goos() == "linux" {
			nftAllowed = nftRanges(text)
		}
		for _, p := range applied {
			var allowed bool
			switch goos() {
			case "darwin":
				allowed = prefixAllowed(p, pfAllowed)
			case "linux":
				allowed = covered(nftAllowed, p)
			default:
				allowed = containsToken(text, fmtPrefix(p))
			}
			if !allowed {
				missing = append(missing, fmtPrefix(p))
			}
		}
	}
	c := Check{Name: fmt.Sprintf("Разрешённые IP на месте (%d)", len(applied)), OK: len(missing) == 0}
	if len(missing) > 0 {
		c.Detail = fmt.Sprintf("Отсутствуют разрешения для %d адресов", len(missing))
	}
	checks = append(checks, c)
	if len(direct) > 0 {
		checks = append(checks, verifyDirect(text, direct))
	}
	checks = append(checks, Check{Name: "Включится после перезагрузки", OK: schedulerInstalled()})
	return checks
}

// PF can combine IPv4 pass rules in an automatically generated table.
func pfAllowedPrefixes(text string, loadTable func(string) (string, error)) ([]netip.Prefix, error) {
	var allowed []netip.Prefix
	tables := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		if addresses, ok := strings.CutPrefix(line, "#sks_allow "); ok {
			allowed = append(allowed, parsePrefixes(strings.Fields(addresses))...)
			continue
		}
		if !strings.HasPrefix(line, "pass out quick ") {
			continue
		}
		_, destinations, ok := strings.Cut(line, " to ")
		if !ok {
			continue
		}
		if strings.HasPrefix(destinations, "{") {
			destinations, _, _ = strings.Cut(destinations, "}")
		} else {
			destinations, _, _ = strings.Cut(destinations, " ")
		}
		for _, token := range strings.FieldsFunc(destinations, func(r rune) bool {
			return r == ' ' || r == ',' || r == '{'
		}) {
			table, isTable := strings.CutPrefix(token, "<")
			if !isTable {
				allowed = append(allowed, parsePrefixes([]string{token})...)
				continue
			}
			table, closed := strings.CutSuffix(table, ">")
			if !closed || loadTable == nil || table == pfDirectTable || tables[table] {
				continue
			}
			tables[table] = true
			members, err := loadTable(table)
			if err != nil {
				return nil, err
			}
			for _, entry := range strings.Split(members, "\n") {
				// Only unconditional members count; a table with exclusions cannot
				// safely be treated as a union of its positive entries.
				if strings.HasPrefix(strings.TrimSpace(entry), "!") {
					return nil, fmt.Errorf("таблица PF %s содержит исключения", table)
				}
			}
			allowed = append(allowed, parsePrefixes(strings.Fields(members))...)
		}
	}
	return allowed, nil
}

func prefixAllowed(expected netip.Prefix, permitted []netip.Prefix) bool {
	for _, p := range permitted {
		if p.Bits() <= expected.Bits() && p.Contains(expected.Addr()) {
			return true
		}
	}
	return false
}

// containsToken — адрес встречается в тексте целиком (1.2.3.4 не должен совпасть с 11.2.3.45).
func containsToken(text, tok string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], tok)
		if j < 0 {
			return false
		}
		j += i
		before := j == 0 || !isAddrChar(text[j-1])
		end := j + len(tok)
		after := end == len(text) || !isAddrChar(text[end])
		if before && after {
			return true
		}
		i = j + 1
	}
}

func isAddrChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '.' || c == ':' || c == '/'
}

// parseWinRanges разбирает RemoteAddress правил Windows: «a-b», «a/len», «a».
func parseWinRanges(text string) []ipRange {
	var out []ipRange
	for _, f := range strings.Fields(text) {
		if lo, hi, ok := strings.Cut(f, "-"); ok {
			a, e1 := netip.ParseAddr(lo)
			b, e2 := netip.ParseAddr(hi)
			if e1 == nil && e2 == nil {
				out = append(out, ipRange{a.Unmap(), b.Unmap()})
			}
		} else if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, prefixRange(p))
		} else if a, err := netip.ParseAddr(f); err == nil {
			out = append(out, ipRange{a.Unmap(), a.Unmap()})
		}
	}
	// The same ranges come once for every kind of network.
	sort.Slice(out, func(i, j int) bool {
		if out[i].lo != out[j].lo {
			return out[i].lo.Less(out[j].lo)
		}
		return out[i].hi.Less(out[j].hi)
	})
	return slices.Compact(out)
}

// nftRanges: addresses the output chain lets through. nft joins neighbours, 1.2.3.4 and 1.2.3.5 come back as 1.2.3.4/31.
func nftRanges(text string) []ipRange {
	if i := strings.Index(text, "chain output"); i >= 0 {
		text = text[i:]
	}
	var out []ipRange
	for _, r := range parseWinRanges(strings.NewReplacer(",", " ", "{", " ", "}", " ").Replace(text)) {
		if n := len(out); n > 0 && out[n-1].hi.BitLen() == r.lo.BitLen() && (!out[n-1].hi.Less(r.lo) || out[n-1].hi.Next() == r.lo) {
			if out[n-1].hi.Less(r.hi) {
				out[n-1].hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// covered: one range of the sorted joined list holds the whole network.
func covered(rs []ipRange, p netip.Prefix) bool {
	r := prefixRange(p)
	i := sort.Search(len(rs), func(i int) bool { return !rs[i].hi.Less(r.hi) })
	return i < len(rs) && !r.lo.Less(rs[i].lo)
}

// hits: some range of the sorted list covers a part of p. This runs every minute over thousands of networks.
func hits(rs []ipRange, p netip.Prefix) bool {
	r := prefixRange(p)
	i := sort.Search(len(rs), func(i int) bool { return !rs[i].hi.Less(r.lo) })
	return i < len(rs) && !r.hi.Less(rs[i].lo)
}

// verifyWinAdapters: the rules cover Ethernet, Wi-Fi and every other physical adapter present now.
func verifyWinAdapters(text string) Check {
	c := Check{Name: "Закрыты все сетевые адаптеры"}
	wired, wireless := winMark(text, "#wired "), winMark(text, "#wireless ")
	c.OK = wired != "" && wired != "0" && wired == wireless && !strings.Contains(text, "#open")
	if !c.OK {
		c.Detail = "защита закрывает не все сетевые адаптеры"
	}
	return c
}

// tunnelMoved: a TAP adapter got another address, the rules have to be made again to let it through.
var tunnelMoved bool

// closedVPN: a VPN adapter with a route to the internet that the rules close, the window names it.
var closedVPN string

func winTapMoved(text string) bool { return winMark(text, "#mark ") != winMark(text, "#now ") }

func winMark(text, name string) string {
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, name); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func allOK(cs []Check) bool {
	for _, c := range cs {
		if !c.OK && !strings.HasPrefix(c.Name, "Включится после") {
			return false
		}
	}
	return true
}

func failedChecks(cs []Check) string {
	var s []string
	for _, c := range cs {
		if !c.OK && !strings.HasPrefix(c.Name, "Включится после") {
			s = append(s, c.Name+": "+c.Detail)
		}
	}
	return strings.Join(s, "; ")
}

func verifyDirectWindows(text string, direct []netip.Prefix) Check {
	c := Check{Name: fmt.Sprintf("Страны напрямую (%d сетей)", len(direct)), OK: true}
	blocked := parseWinRanges(text)
	for _, p := range direct {
		if hits(blocked, p) {
			c.OK, c.Detail = false, "заблокирована сеть "+fmtPrefix(p)
			return c
		}
	}
	return c
}

// verifyDirect — сети стран «напрямую» действительно разрешены.
func verifyDirect(text string, direct []netip.Prefix) Check {
	c := Check{Name: fmt.Sprintf("Страны напрямую (%d сетей)", len(direct)), OK: true}
	switch goos() {
	case "windows":
		return verifyDirectWindows(text, direct)
	case "darwin":
		var n int
		if i := strings.Index(text, "#direct_count "); i >= 0 {
			fmt.Sscanf(text[i:], "#direct_count %d", &n)
		}
		if !strings.Contains(text, "<"+pfDirectTable+">") || n < len(direct) {
			c.OK, c.Detail = false, fmt.Sprintf("в таблице pf %d сетей из %d", n, len(direct))
		}
	default:
		has4, has6 := len(filter(direct, true)) > 0, len(filter(direct, false)) > 0
		if (has4 && !strings.Contains(text, "@direct4")) || (has6 && !strings.Contains(text, "@direct6")) {
			c.OK, c.Detail = false, "нет правила для сетей стран"
		}
	}
	return c
}
