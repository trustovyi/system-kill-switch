package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPfNeedsEnable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pf.token")
	if _, err := os.Stat(path); !pfNeedsEnable(nil, err, 0, "Status: Enabled") {
		t.Error("no token yet")
	}
	if err := os.WriteFile(path, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	token, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for _, c := range []struct {
		name string
		boot int64
		info string
		want bool
	}{
		{"same session, pf on", now - 60, "Status: Enabled for 0 days", false},
		{"same session, pf switched off", now - 60, "Status: Disabled", true},
		{"after a restart, pf off", now + 60, "Status: Disabled", true},
		{"after a restart, pf held on by another program", now + 60, "Status: Enabled", true},
	} {
		if got := pfNeedsEnable(token, nil, c.boot, c.info); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestAdaptersToRestart(t *testing.T) {
	global := []net.Addr{&net.IPNet{IP: net.IPv4(192, 168, 1, 5), Mask: net.CIDRMask(24, 32)}}
	local := []net.Addr{&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}}
	for _, c := range []struct {
		name  string
		flags net.Flags
		addrs []net.Addr
		want  bool
	}{{"en0", net.FlagUp, global, true}, {"en7", net.FlagUp, global, true}, {"en0", 0, global, false}, {"en0", net.FlagUp, local, false},
		{"utun4", net.FlagUp, global, false}, {"bridge100", net.FlagUp, global, false}, {"lo0", net.FlagUp, global, false}} {
		if adapterToRestart(net.Interface{Name: c.name, Flags: c.flags}, c.addrs) != c.want {
			t.Errorf("%+v", c)
		}
	}
}
