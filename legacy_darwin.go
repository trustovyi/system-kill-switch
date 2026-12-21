//go:build darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	legacyMacApp      = "/Applications/vpnlock.app"
	legacyPlistLabel  = "com.vpnlock.refresh"
	legacyPlistPath   = "/Library/LaunchDaemons/com.vpnlock.refresh.plist"
	legacyPFAnchor    = "com.apple/vpnlock"
	legacyMacDataDir  = "/Library/Application Support/vpnlock"
	legacyMacCoreCopy = "/usr/local/bin/vpnlock"
)

func legacyConfigDir() string { return legacyMacDataDir }

// cleanupLegacyVpnlock removes legacy vpnlock daemon, PF anchor/token, and app bundle.
// MUST only be called AFTER System Kill Switch's own PF anchor, PF enable token,
// and launchd daemon are active and verified — guaranteeing zero unprotected gap.
func cleanupLegacyVpnlock() {
	if _, err := os.Stat(legacyPlistPath); err == nil {
		_ = exec.Command("launchctl", "bootout", "system/"+legacyPlistLabel).Run()
		_ = os.Remove(legacyPlistPath)
	}
	// Flush legacy anchor only if present; our own com.apple/systemkillswitch anchor is already blocking.
	if out, err := pfRun("", "-a", legacyPFAnchor, "-sr"); err == nil && strings.TrimSpace(out) != "" {
		_, _ = pfRun("", "-a", legacyPFAnchor, "-F", "all")
	}
	// Release legacy PF enable token only after our own token file exists so PF stays enabled.
	legacyTokPath := filepath.Join(legacyMacDataDir, "pf.token")
	if _, ownErr := os.Stat(tokenPath()); ownErr == nil {
		if tok, err := os.ReadFile(legacyTokPath); err == nil {
			if t := strings.TrimSpace(string(tok)); t != "" {
				_, _ = pfRun("", "-X", t)
			}
		}
	}
	_ = exec.Command("pkill", "-f", "--", "^/Applications/vpnlock\\.app/Contents/MacOS/vpnlock-app").Run()
	_ = os.RemoveAll(legacyMacApp)
	_ = os.Remove(legacyMacCoreCopy)
	_ = os.RemoveAll(legacyMacDataDir)
}
