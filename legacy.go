package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/trustovyi/system-kill-switch/geoip"
	"github.com/trustovyi/system-kill-switch/internal/boot"
)

// legacyActiveSince returns the protection start timestamp from a legacy vpnlock
// installation if it was active since the current boot, so uptime continues unbroken.
func legacyActiveSince(dir string, bootTime int64) int64 {
	if dir == "" {
		return 0
	}
	b, err := os.ReadFile(filepath.Join(dir, "status.json"))
	if err != nil {
		return 0
	}
	var st Status
	if json.Unmarshal(b, &st) != nil || !st.Active || st.ActiveSince <= 0 || st.ActiveSince < bootTime {
		return 0
	}
	return st.ActiveSince
}

// copyLegacyGeoIfNeeded copies a valid signed countries.json from the legacy
// vpnlock config directory when the new system-kill-switch cache does not exist yet.
func copyLegacyGeoIfNeeded(dstFile, legacyDir string) {
	if dstFile == "" || legacyDir == "" {
		return
	}
	if _, err := geoip.Load(dstFile, geoip.ServerKeys()); err == nil {
		return
	}
	src := filepath.Join(legacyDir, "geo", "countries.json")
	b, err := geoip.Load(src, geoip.ServerKeys())
	if err != nil {
		return
	}
	_ = ensureStatusDir(filepath.Dir(filepath.Dir(dstFile)))
	_ = b.Save(dstFile, geoip.ServerKeys())
}

// migrateLegacyAndTurnOn enables System Kill Switch first (preserving active_since
// from legacy vpnlock if active), verifies the new firewall rules and scheduler,
// and only then removes legacy vpnlock rules, service, and binaries — zero gap.
func migrateLegacyAndTurnOn(cfg Config) error {
	if since := legacyActiveSince(legacyConfigDir(), boot.Start()); since > 0 {
		appliedAt = since
	}
	copyLegacyGeoIfNeeded(geoFile(), legacyConfigDir())
	return turnOn(cfg)
}

var cleanupLegacyFn = cleanupLegacyVpnlock
