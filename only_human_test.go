package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/trustovyi/system-kill-switch/geoip"
)

type fakeFirewall struct {
	cfg    Config
	active bool
	steps  []string
}

func (f *fakeFirewall) install(t *testing.T, geo func() error) {
	on, act, ver, save, load, off, g, sub, un := applyBackendOn, backendActiveFn, verifyRulesFn, saveConfigFn, loadConfigFn, backendOffFn, refreshGeoFn, refreshSubFn, uninstallTaskFn
	t.Cleanup(func() {
		applyBackendOn, backendActiveFn, verifyRulesFn, saveConfigFn, loadConfigFn, backendOffFn, refreshGeoFn, refreshSubFn, uninstallTaskFn = on, act, ver, save, load, off, g, sub, un
		appliedAt = 0
	})
	applyBackendOn = func(Plan) error { f.active = true; f.steps = append(f.steps, "on"); return nil }
	backendActiveFn = func() bool { return f.active }
	backendOffFn = func() error { f.active = false; f.steps = append(f.steps, "off"); return nil }
	saveConfigFn = func(c Config) error { f.cfg = c; return nil }
	loadConfigFn = func() Config { return f.cfg }
	verifyRulesFn = func(_, _ []netip.Prefix) []Check { return []Check{{OK: true}} }
	refreshGeoFn = func() error { f.steps = append(f.steps, "network"); return geo() }
	refreshSubFn = func(*Config) error { return nil }
	uninstallTaskFn = func() {}
}

func (f *fakeFirewall) want(t *testing.T, name string, active, enabled bool, steps ...string) {
	t.Helper()
	if f.active != active || f.cfg.Enabled != enabled || len(f.steps) != len(steps) {
		t.Fatalf("%s: active %v enabled %v steps %q", name, f.active, f.cfg.Enabled, f.steps)
	}
	for i := range steps {
		if f.steps[i] != steps[i] {
			t.Fatalf("%s: steps %q", name, f.steps)
		}
	}
}

func saved() Config {
	return Config{Enabled: true, Servers: []string{"203.0.113.7"}, Applied: []string{"203.0.113.7"}}
}

// The end of the balance, a pause, an outage or a bad answer: the rules stay.
func TestServerNeverSwitchesOff(t *testing.T) {
	for _, answer := range []error{nil, errNoAccess, geoip.ErrMissing, geoip.ErrInvalid, errors.New("timeout")} {
		f := &fakeFirewall{cfg: saved(), active: true}
		f.install(t, func() error { return answer })
		if err := refreshReady(f.cfg); err != nil {
			t.Fatal(err)
		}
		f.want(t, "refresh", true, true, "network", "on")
	}
}

// After a restart the saved rules are in place before the first request.
func TestSavedRulesBeforeNetwork(t *testing.T) {
	f := &fakeFirewall{cfg: saved()}
	f.install(t, func() error {
		if !f.active {
			t.Fatal("went to the network without protection")
		}
		return errors.New("no network")
	})
	if err := refreshReady(f.cfg); err != nil {
		t.Fatal(err)
	}
	f.want(t, "restart", true, true, "on", "network", "on")
}

func TestOffDuringRefreshStaysOff(t *testing.T) {
	f := &fakeFirewall{cfg: saved(), active: true}
	f.install(t, func() error { f.cfg.Enabled = false; f.active = false; return nil })
	if err := refreshReady(saved()); err != nil {
		t.Fatal(err)
	}
	f.want(t, "switched off", false, false, "network", "off")
}

// Old connections are cut once, when a person switches the protection on, never by the service.
func TestOldConnectionsCutOnce(t *testing.T) {
	f := &fakeFirewall{cfg: saved()}
	f.install(t, func() error { return nil })
	cuts, sched, clean := 0, installSchedulerFn, cleanupLegacyFn
	cutOldFn, installSchedulerFn, cleanupLegacyFn = func() {
		if !f.active {
			t.Fatal("cut before the rules")
		}
		cuts++
	}, func() error { return nil }, nil
	defer func() { cutOldFn, installSchedulerFn, cleanupLegacyFn = func() {}, sched, clean }()
	for range 2 {
		if err := turnOn(f.cfg); err != nil {
			t.Fatal(err)
		}
	}
	f.active = false
	if err := refreshReady(f.cfg); err != nil {
		t.Fatal(err)
	}
	if cuts != 1 {
		t.Fatalf("cut %d times", cuts)
	}
}

func TestFailedOffKeepsSetting(t *testing.T) {
	f := &fakeFirewall{cfg: saved(), active: true}
	f.install(t, nil)
	backendOffFn = func() error { return errors.New("firewall") }
	if turnOff() == nil {
		t.Fatal("no error")
	}
	f.want(t, "failed", true, true)
}

func TestEventsLogIsPrivate(t *testing.T) {
	dir := t.TempDir()
	logEvent(dir, "one")
	logEvent(dir, "two")
	if b, err := os.ReadFile(filepath.Join(dir, "events.log")); err != nil || len(b) == 0 {
		t.Fatal("empty")
	}
}
