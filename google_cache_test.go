package main

import (
	"net/netip"
	"testing"
)

func TestCutHoles(t *testing.T) {
	nets := testPrefixes(t, "10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/27", "2001:db8::/32")
	holes := testPrefixes(t, "10.0.0.64/27", "10.0.0.255/32", "10.0.2.0/24", "2001:db8:1:2::/64")
	got := without(nets, holes)
	allowed := func(a string) bool {
		for _, p := range got {
			if p.Contains(netip.MustParseAddr(a)) {
				return true
			}
		}
		return false
	}
	for a, want := range map[string]bool{"10.0.0.0": true, "10.0.0.63": true, "10.0.0.64": false, "10.0.0.95": false, "10.0.0.96": true,
		"10.0.0.254": true, "10.0.0.255": false, "10.0.1.7": true, "10.0.2.1": false, "2001:db8:1:2::c": false, "2001:db8:1:3::c": true, "2001:db8::1": true} {
		if allowed(a) != want {
			t.Errorf("%s: want %v", a, want)
		}
	}
}

// Real nodes of r1---sn-….googlevideo.com at Russian providers, checked on 2026-12-27.
func TestGoogleCacheIsNotRussian(t *testing.T) {
	if len(googleCache) < 400 {
		t.Fatalf("list too short: %d", len(googleCache))
	}
	russian := testPrefixes(t, "212.188.0.0/17", "178.176.0.0/14", "213.59.128.0/17", "2a02:2698::/32")
	left := without(russian, googleCache)
	for _, a := range []string{"212.188.37.140", "178.176.134.204", "213.59.210.12", "2a02:2698:1c00:1::c"} {
		for _, p := range left {
			if p.Contains(netip.MustParseAddr(a)) {
				t.Errorf("%s still goes past the VPN", a)
			}
		}
	}
	for _, p := range googleCache {
		if p.Addr().Is4() && p.Bits() != 27 || p.Addr().Is6() && p.Bits() != 64 {
			t.Errorf("unexpected size %s", p)
		}
	}
}
