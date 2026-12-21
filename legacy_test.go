package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDeviceHWIDPreservesLegacyPrefix(t *testing.T) {
	sum := sha256.Sum256([]byte("vpnlock-hwid:" + machineID()))
	want := hex.EncodeToString(sum[:])[:32]
	if got := deviceHWID(); got != want {
		t.Fatalf("deviceHWID() = %q, want %q (must keep legacy vpnlock-hwid prefix to avoid consuming a second license slot)", got, want)
	}
}

func TestLegacyActiveSince(t *testing.T) {
	dir := t.TempDir()
	write := func(st Status) {
		t.Helper()
		b, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "status.json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if got := legacyActiveSince(dir, 1000); got != 0 {
		t.Fatalf("missing status.json: got %d, want 0", got)
	}
	write(Status{Active: true, ActiveSince: 900})
	if got := legacyActiveSince(dir, 1000); got != 0 {
		t.Fatalf("active_since before boot: got %d, want 0", got)
	}
	write(Status{Active: false, ActiveSince: 1500})
	if got := legacyActiveSince(dir, 1000); got != 0 {
		t.Fatalf("inactive status: got %d, want 0", got)
	}
	write(Status{Active: true, ActiveSince: 1500})
	if got := legacyActiveSince(dir, 1000); got != 1500 {
		t.Fatalf("active status after boot: got %d, want 1500", got)
	}
}

func TestTurnOnZeroGapOrder(t *testing.T) {
	prevApply := applyBackendOn
	prevActive := backendActiveFn
	prevSave := saveConfigFn
	prevVerify := verifyRulesFn
	prevSched := installSchedulerFn
	prevCleanup := cleanupLegacyFn
	prevApplied := appliedAt
	defer func() {
		applyBackendOn = prevApply
		backendActiveFn = prevActive
		saveConfigFn = prevSave
		verifyRulesFn = prevVerify
		installSchedulerFn = prevSched
		cleanupLegacyFn = prevCleanup
		appliedAt = prevApplied
	}()

	// Happy path: new firewall applied, saved, verified, scheduler installed, ONLY THEN legacy cleaned up.
	var events []string
	appliedAt = 1700001234
	backendActiveFn = func() bool { return false }
	applyBackendOn = func(Plan) error {
		events = append(events, "apply")
		return nil
	}
	saveConfigFn = func(Config) error {
		events = append(events, "save")
		return nil
	}
	verifyRulesFn = func([]netip.Prefix, []netip.Prefix) []Check {
		events = append(events, "verify")
		return []Check{{Name: "ok", OK: true}}
	}
	installSchedulerFn = func() error {
		events = append(events, "scheduler")
		return nil
	}
	cleanupLegacyFn = func() {
		events = append(events, "cleanupLegacy")
	}

	if err := turnOn(Config{Servers: []string{"198.51.100.10"}, AllowLAN: true}); err != nil {
		t.Fatalf("turnOn failed: %v", err)
	}
	want := []string{"apply", "save", "verify", "scheduler", "cleanupLegacy"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("event order = %v, want %v", events, want)
	}
	if appliedAt != 1700001234 {
		t.Fatalf("appliedAt was overwritten: got %d, want 1700001234", appliedAt)
	}

	// Failure path: if verification fails, legacy vpnlock MUST NOT be removed.
	events = nil
	verifyRulesFn = func([]netip.Prefix, []netip.Prefix) []Check {
		events = append(events, "verify")
		return []Check{{Name: "rules", OK: false, Detail: "missing"}}
	}
	if err := turnOn(Config{Servers: []string{"198.51.100.10"}, AllowLAN: true}); err == nil {
		t.Fatal("expected turnOn to fail when verification fails")
	}
	wantFail := []string{"apply", "save", "verify"}
	if !reflect.DeepEqual(events, wantFail) {
		t.Fatalf("failure path events = %v, want %v (cleanupLegacy must not run)", events, wantFail)
	}
}
