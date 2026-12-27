//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

const (
	legacyWinTask  = "VPNLock Refresh"
	legacyWinGroup = "VPNLock"
)

func legacyConfigDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "vpnlock")
}

func legacyProgramDir() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || !filepath.IsAbs(base) {
		return ""
	}
	return filepath.Join(base, "vpnlock")
}

func legacyStartMenuShortcut() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, 0)
	if err != nil || !filepath.IsAbs(base) {
		return ""
	}
	return filepath.Join(base, "vpnlock.lnk")
}

// cleanupLegacyVpnlock removes legacy vpnlock scheduled task, firewall group,
// Program Files folder, and ProgramData folder.
// MUST only be called AFTER System Kill Switch's own firewall rules and task
// are active and verified — guaranteeing zero unprotected gap.
func cleanupLegacyVpnlock() {
	cleanupLegacyWindowsPaths(legacyWinTask, legacyWinGroup, legacyProgramDir(), legacyConfigDir(), legacyStartMenuShortcut())
}

func cleanupLegacyWindowsPaths(task, group, progDir, dataDir, lnkPath string) {
	// Nothing is started when there is nothing of vpnlock on the computer.
	if dir, err := windows.GetSystemDirectory(); err == nil && task != "" {
		if _, err := os.Lstat(filepath.Join(dir, "Tasks", task)); err == nil {
			_ = exec.Command(systemTool("schtasks.exe"), "/Delete", "/F", "/TN", task).Run()
		}
	}
	if group != "" {
		_ = dropOldRules(group)
	}
	if lnkPath != "" {
		_ = os.Remove(lnkPath)
	}
	if progDir != "" {
		if isRegularFile(filepath.Join(progDir, "vpnlock-app.exe")) {
			_ = exec.Command(systemTool("taskkill.exe"), "/F", "/IM", "vpnlock-app.exe").Run()
		}
		removeDirOrSchedule(progDir)
	}
	if dataDir != "" {
		removeDirOrSchedule(dataDir)
	}
}

func removeDirOrSchedule(dir string) {
	if _, err := os.Lstat(dir); err != nil {
		return
	}
	if os.RemoveAll(dir) == nil {
		return
	}
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if os.Remove(p) != nil {
			if ptr, e := windows.UTF16PtrFromString(p); e == nil {
				_ = windows.MoveFileEx(ptr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
			}
		}
		return nil
	})
	if ptr, e := windows.UTF16PtrFromString(dir); e == nil {
		_ = windows.MoveFileEx(ptr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
}
