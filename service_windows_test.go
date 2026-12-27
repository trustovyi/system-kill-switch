package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The tests work as the service itself.
func init() { inService = true }

func closedNow(t *testing.T, addr string) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		c.Close()
	}
	return errors.Is(err, windows.WSAEACCES)
}

// Everything but 192.0.2.0/24 is permitted: the test computer keeps its network.
func allButExample() []netip.Prefix {
	var out []netip.Prefix
	for _, v4 := range []bool{true, false} {
		target := netip.MustParsePrefix("2001:db8::/32")
		if v4 {
			target = netip.MustParsePrefix("192.0.2.0/24")
		}
		for bits := 1; bits <= target.Bits(); bits++ {
			b := target.Addr().As16()
			off := 0
			if v4 {
				off = 96
			}
			i := off + bits - 1
			b[i/8] ^= 1 << (7 - i%8)
			a := netip.AddrFrom16(b)
			if v4 {
				a = a.Unmap()
			}
			out = append(out, netip.PrefixFrom(a, bits).Masked())
		}
	}
	return out
}

func TestWindowsFilters(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("changes the filters of the computer")
	}
	const example = "192.0.2.1:443"
	if closedNow(t, example) {
		t.Fatal("closed before the test")
	}
	p := Plan{Servers: allButExample(), AllowLAN: true}
	for i := range 6000 {
		p.Direct = append(p.Direct, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 7), byte(i << 1)}), 32))
	}
	seen := readAdapters()
	t.Logf("closed types %v, open adapters %d", seen.closed, len(seen.open))
	for round := range 3 {
		start := time.Now()
		if err := backendOn(p); err != nil {
			t.Fatal(err)
		}
		t.Logf("round %d: %v, %d filters", round, time.Since(start), len(rules.session.filters))
		if !backendActive() || !closedNow(t, example) {
			t.Fatal("not closed")
		}
	}
	if cs := verifyRules(p.Servers, p.Direct); !allOK(cs) {
		t.Fatal(failedChecks(cs))
	}
	other, err := openWFP() // the overlap of an update
	if err != nil {
		t.Fatal(err)
	}
	if err := other.apply(p.allowedPrefixes(), seen.closed, seen.open); err != nil {
		t.Fatal(err)
	}
	if err := backendOff(); err != nil {
		t.Fatal(err)
	}
	if backendActive() || !closedNow(t, example) {
		t.Fatal("the second session does not hold alone")
	}
	other.close()
	if closedNow(t, example) {
		t.Fatal("still closed")
	}
}

func TestPrivateDir(t *testing.T) {
	if !isAdmin() {
		t.Skip("administrator required")
	}
	dir := filepath.Join(t.TempDir(), "service")
	for range 2 {
		if err := privateDir(dir); err != nil {
			t.Fatal(err)
		}
		if !ownedBySystem(dir) {
			t.Fatal("owner")
		}
		if err := writePublic(dir, "x", []byte("1")); err != nil {
			t.Fatal(err)
		}
	}
}
