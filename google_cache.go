package main

import (
	_ "embed"
	"net/netip"
	"strings"
)

// Google keeps video servers inside the networks of Russian providers. By address they are Russian,
// so without this list they would open past the VPN. Made by scripts/google-cache.py.
//
//go:embed google-cache.txt
var googleCacheList string

var googleCache = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range strings.Fields(googleCacheList) {
		out = append(out, netip.MustParsePrefix(p))
	}
	return mergePrefixes(out)
}()

// without cuts the holes out of the networks. The parts around a hole stay.
func without(nets, holes []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, n := range nets {
		out = append(out, cut(n, holes)...)
	}
	return out
}

func cut(n netip.Prefix, holes []netip.Prefix) []netip.Prefix {
	var inside []netip.Prefix
	for _, h := range holes {
		if h.Overlaps(n) {
			if h.Bits() <= n.Bits() {
				return nil
			}
			inside = append(inside, h)
		}
	}
	if len(inside) == 0 {
		return []netip.Prefix{n}
	}
	low := netip.PrefixFrom(n.Addr(), n.Bits()+1)
	high := netip.PrefixFrom(prefixRange(low).hi.Next(), n.Bits()+1)
	return append(cut(low, inside), cut(high, inside)...)
}
