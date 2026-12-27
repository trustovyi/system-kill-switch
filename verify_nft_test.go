package main

import (
	"net/netip"
	"testing"
)

// The text is what nft prints back: neighbours joined, long sets on several lines.
func TestNftJoinedAddresses(t *testing.T) {
	rs := nftRanges(`table inet systemkillswitch {
	set direct4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { 77.88.0.0/18 }
	}
	chain output {
		type filter hook output priority filter - 10; policy accept;
		oifname "lo" accept
		ip daddr { 198.51.100.4/31, 198.51.100.9-198.51.100.11,
			 203.0.113.7 } accept
		ip6 daddr 2001:db8::1 accept
		ip daddr @direct4 accept
		udp sport 68 udp dport 67 accept
		counter packets 0 bytes 0 reject with icmpx admin-prohibited
	}
}`)
	for p, want := range map[string]bool{
		"198.51.100.4/32": true, "198.51.100.5/32": true, "198.51.100.10/32": true, "203.0.113.7/32": true, "2001:db8::1/128": true,
		"198.51.100.8/30": false, "198.51.100.6/32": false, "203.0.113.8/32": false, "2001:db8::2/128": false, "77.88.1.1/32": false,
	} {
		if covered(rs, netip.MustParsePrefix(p)) != want {
			t.Errorf("%s: want %v in %v", p, want, rs)
		}
	}
}
