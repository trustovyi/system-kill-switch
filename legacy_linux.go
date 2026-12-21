//go:build linux

package main

import (
	"os"
	"os/exec"
)

const (
	legacyLinuxDataDir = "/etc/vpnlock"
	legacyLinuxService = "/etc/systemd/system/vpnlock.service"
	legacyLinuxTimer   = "/etc/systemd/system/vpnlock.timer"
	legacyLinuxOptDir  = "/opt/vpnlock"
	legacyLinuxDesktop = "/usr/share/applications/vpnlock.desktop"
	legacyLinuxCore    = "/usr/local/bin/vpnlock"
)

func legacyConfigDir() string { return legacyLinuxDataDir }

// cleanupLegacyVpnlock removes legacy vpnlock systemd units, nftables table, and binaries.
// MUST only be called AFTER System Kill Switch's own nftables table and units are active.
func cleanupLegacyVpnlock() {
	if _, err := os.Stat(legacyLinuxService); err == nil {
		_ = exec.Command("systemctl", "disable", "--now", "vpnlock.timer", "vpnlock.service").Run()
		_ = os.Remove(legacyLinuxService)
		_ = os.Remove(legacyLinuxTimer)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	}
	if nft, err := nftBin(); err == nil {
		_ = run("table inet vpnlock\ndelete table inet vpnlock\n", nft, "-f", "-")
	}
	_ = os.RemoveAll(legacyLinuxOptDir)
	_ = os.Remove(legacyLinuxDesktop)
	_ = os.Remove(legacyLinuxCore)
	_ = os.RemoveAll(legacyLinuxDataDir)
}
