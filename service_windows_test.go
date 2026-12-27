package main

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/trustovyi/system-kill-switch/internal/boot"
	"golang.org/x/sys/windows"
)

func unzipToDir(t *testing.T, pkg, dstRoot string) {
	t.Helper()
	if err := os.MkdirAll(dstRoot, 0755); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(pkg)
	if err != nil {
		t.Fatalf("open zip %s: %v", pkg, err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		dst := filepath.Join(dstRoot, filepath.FromSlash(f.Name))
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dst, 0755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			t.Fatal(err)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		outFile, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			rc.Close()
			t.Fatal(err)
		}
		_, err = io.Copy(outFile, rc)
		rc.Close()
		closeErr := outFile.Close()
		if err != nil {
			t.Fatal(err)
		}
		if closeErr != nil {
			t.Fatal(closeErr)
		}
	}
}

func TestWindowsUpgrade(t *testing.T) {
	old, newFile := os.Getenv("SKS_OLD"), os.Getenv("SKS_PACKAGE")
	if old == "" || newFile == "" {
		t.Skip("requires CI packages")
	}
	oldVer := os.Getenv("SKS_OLD_VERSION")
	if oldVer == "" {
		oldVer = "1.0.0"
	}
	newVer := os.Getenv("SKS_NEW_VERSION")
	if newVer == "" {
		newVer = version
	}
	for _, opened := range []bool{false, true} {
		if !backendActive() {
			t.Fatal("SystemKillSwitch test rule missing before upgrade")
		}
		dir := t.TempDir()
		for _, name := range []string{"systemkillswitch.exe", "systemkillswitch-app.exe"} {
			b, err := os.ReadFile(filepath.Join(old, name))
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, name), b, 0700); err != nil {
				t.Fatal(err)
			}
		}
		core := filepath.Join(dir, "systemkillswitch.exe")
		if err := checkCore(core, oldVer); err != nil {
			t.Fatal(err)
		}
		if opened {
			cmd := exec.Command(filepath.Join(dir, "systemkillswitch-app.exe"))
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			time.Sleep(time.Second)
			h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
			if e != nil {
				t.Fatal(e)
			}
			var exit uint32
			e = windows.GetExitCodeProcess(h, &exit)
			windows.CloseHandle(h)
			if e != nil || exit != 259 {
				t.Fatal("GUI did not stay open")
			}
		}
		stop := errors.New("stop")
		if err := replaceWindows(dir, newFile, newVer, func() error { return stop }); !errors.Is(err, stop) {
			t.Fatal(err)
		}
		if err := checkCore(core, oldVer); err != nil {
			t.Fatal(err)
		}
		if err := replaceWindows(dir, newFile, newVer, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if !backendActive() {
			t.Fatal("SystemKillSwitch test rule missing after upgrade")
		}
		if err := checkCore(core, newVer); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWindowsMigrateBundle(t *testing.T) {
	srcDir := os.Getenv("SKS_NEW_DIR")
	if srcDir == "" {
		t.Skip("requires extracted new Windows bundle")
	}
	dstDir := filepath.Join(t.TempDir(), "ProgramFiles", "System Kill Switch")
	lnkPath := filepath.Join(t.TempDir(), "StartMenu", "System Kill Switch.lnk")

	if err := migrateWindowsBundle(srcDir, dstDir, version, lnkPath); err != nil {
		t.Fatal(err)
	}
	if err := checkCore(filepath.Join(dstDir, "systemkillswitch.exe"), version); err != nil {
		t.Fatal(err)
	}
	if !isRegularFile(filepath.Join(dstDir, "systemkillswitch-app.exe")) {
		t.Fatal("systemkillswitch-app.exe missing in migrated directory")
	}
	if !isRegularFile(lnkPath) {
		t.Fatal("Start Menu shortcut was not created")
	}
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf(`$s = (New-Object -ComObject WScript.Shell).CreateShortcut('%s'); Write-Output ($s.TargetPath + '|' + $s.WorkingDirectory + '|' + $s.Description)`,
			strings.ReplaceAll(lnkPath, "'", "''"))).CombinedOutput()
	if err != nil {
		t.Fatalf("read shortcut: %v %s", err, out)
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(parts) != 3 || parts[2] != "System Kill Switch" {
		t.Fatalf("unexpected shortcut output: %q", strings.TrimSpace(string(out)))
	}
	wantTarget, _ := filepath.EvalSymlinks(filepath.Join(dstDir, "systemkillswitch-app.exe"))
	gotTarget, _ := filepath.EvalSymlinks(parts[0])
	wantWork, _ := filepath.EvalSymlinks(dstDir)
	gotWork, _ := filepath.EvalSymlinks(parts[1])
	if !sameWinPath(gotTarget, wantTarget) || !sameWinPath(gotWork, wantWork) {
		t.Fatalf("shortcut = (%q, %q), want (%q, %q)", gotTarget, gotWork, wantTarget, wantWork)
	}

	// Re-migrating over an already running GUI binary in dstDir must succeed without killing it.
	cmd := exec.Command(filepath.Join(dstDir, "systemkillswitch-app.exe"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(time.Second)
	if err := migrateWindowsBundle(srcDir, dstDir, version, lnkPath); err != nil {
		t.Fatalf("re-migrate over running GUI failed: %v", err)
	}
	if err := checkCore(filepath.Join(dstDir, "systemkillswitch.exe"), version); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsDownloadsEnableFlow(t *testing.T) {
	pkg := os.Getenv("SKS_PACKAGE")
	if pkg == "" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("SKS_ENABLE_FLOW") != "1" {
		t.Skip("isolated Windows runner enable flow only")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	downloads := filepath.Join(home, "Downloads", "sks-ci-enable-"+strconv.Itoa(os.Getpid()))
	progDir := programDir()
	lnkPath := startMenuShortcutPath()
	cleanup := func() {
		_ = backendOff()
		_ = uninstallScheduler()
		_ = os.RemoveAll(progDir)
		_ = os.Remove(lnkPath)
		_ = os.RemoveAll(downloads)
	}
	cleanup()
	defer cleanup()

	unzipToDir(t, pkg, downloads)
	srcDir := filepath.Join(downloads, "System Kill Switch")
	if err := os.WriteFile(filepath.Join(srcDir, "opengl32.dll"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	srcCore := filepath.Join(srcDir, "systemkillswitch.exe")
	srcGui := filepath.Join(srcDir, "systemkillswitch-app.exe")
	if out, err := exec.Command(srcCore, "--version").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != version {
		t.Fatalf("srcCore %s --version: err=%v out=%q want=%q", srcCore, err, strings.TrimSpace(string(out)), version)
	}

	// Azure runners expose an SR-IOV VF as Physical without a TCP/IP interface,
	// so apply a real scoped SystemKillSwitch firewall rule blocking only 192.0.2.1.
	prevOn, prevExe := applyBackendOn, currentExePath
	applyBackendOn = func(Plan) error {
		return ps(`Get-NetFirewallRule -Group 'SystemKillSwitch' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'SystemKillSwitch: block IPv4 outside VPN #1' -Group 'SystemKillSwitch' -Direction Outbound -Action Block -RemoteAddress '192.0.2.1' | Out-Null`)
	}
	currentExePath = func() string { return srcCore }
	defer func() {
		applyBackendOn = prevOn
		currentExePath = prevExe
	}()

	if err := turnOn(Config{Servers: []string{"198.51.100.10"}, AllowLAN: true}); err != nil {
		t.Fatalf("turnOn from Downloads failed: %v", err)
	}

	dstCore := filepath.Join(progDir, "systemkillswitch.exe")
	if b, err := os.ReadFile(filepath.Join(progDir, "opengl32.dll")); err != nil || string(b) != "fixture" {
		t.Fatal("missing app-local Mesa")
	}
	dstGui := filepath.Join(progDir, "systemkillswitch-app.exe")
	if err := checkCore(dstCore, version); err != nil {
		t.Fatalf("migrated core check failed: %v", err)
	}
	srcGuiBytes, err := os.ReadFile(srcGui)
	if err != nil {
		t.Fatal(err)
	}
	dstGuiBytes, err := os.ReadFile(dstGui)
	if err != nil {
		t.Fatal(err)
	}
	if string(srcGuiBytes) != string(dstGuiBytes) {
		t.Fatal("migrated systemkillswitch-app.exe content mismatch")
	}
	if !isRegularFile(lnkPath) {
		t.Fatal("Start Menu shortcut missing after enable")
	}
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf(`(New-Object -ComObject WScript.Shell).CreateShortcut('%s').TargetPath`,
			strings.ReplaceAll(lnkPath, "'", "''"))).CombinedOutput()
	if err != nil {
		t.Fatalf("read shortcut: %v %s", err, out)
	}
	if !sameWinPath(strings.TrimSpace(string(out)), dstGui) {
		t.Fatalf("shortcut target = %q, want %q", strings.TrimSpace(string(out)), dstGui)
	}
	raw, err := exec.Command("schtasks", "/Query", "/TN", taskName, "/XML").Output()
	if err != nil {
		t.Fatalf("query task: %v", err)
	}
	xml := strings.ReplaceAll(string(raw), "\x00", "")
	for _, expected := range []string{dstCore, "scheduled", "PT1M", "S-1-5-18"} {
		if !strings.Contains(xml, expected) {
			t.Fatalf("task XML missing %s", expected)
		}
	}
	if _, err := os.Stat(filepath.Join(configDir(), "update-controls")); err != nil {
		t.Fatalf("update-controls missing: %v", err)
	}
	if !backendActive() {
		t.Fatal("firewall rule not active after enable")
	}

	// Running off from the migrated Program Files binary removes firewall rules
	// while keeping the scheduled update task registered.
	if out, err := exec.Command(dstCore, "off").CombinedOutput(); err != nil {
		t.Fatalf("off failed: %v %s", err, out)
	}
	if backendActive() {
		t.Fatal("firewall rule still active after off")
	}
	if !schedulerInstalled() {
		t.Fatal("System Kill Switch Refresh task was removed on off for Program Files installation")
	}
}

func TestWindowsMigrateFromLegacyVpnlock090(t *testing.T) {
	pkg := os.Getenv("SKS_PACKAGE")
	legacySrc := os.Getenv("SKS_LEGACY_DIR")
	if pkg == "" || legacySrc == "" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("SKS_LEGACY_FLOW") != "1" {
		t.Skip("isolated Windows runner legacy migration flow only")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	downloads := filepath.Join(home, "Downloads", "sks-ci-legacy-"+strconv.Itoa(os.Getpid()))
	progDir := programDir()
	lnkPath := startMenuShortcutPath()
	legProg := legacyProgramDir()
	legData := legacyConfigDir()
	legLnk := legacyStartMenuShortcut()
	cleanup := func() {
		_ = backendOff()
		_ = uninstallScheduler()
		cleanupLegacyVpnlock()
		_ = os.RemoveAll(progDir)
		_ = os.Remove(lnkPath)
		_ = os.RemoveAll(downloads)
	}
	cleanup()
	defer cleanup()

	// 1. Set up active legacy vpnlock 0.9.0 installation.
	if err := os.MkdirAll(legProg, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vpnlock.exe", "vpnlock-app.exe"} {
		b, err := os.ReadFile(filepath.Join(legacySrc, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(legProg, name), b, 0755); err != nil {
			t.Fatal(err)
		}
	}
	legCore := filepath.Join(legProg, "vpnlock.exe")
	if out, err := exec.Command(legCore, "--version").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "0.9.0" {
		t.Fatalf("legacy vpnlock --version: err=%v out=%q", err, strings.TrimSpace(string(out)))
	}
	if err := createRefreshTask(legacyWinTask, legCore, "scheduled", "1"); err != nil {
		t.Fatalf("create legacy task: %v", err)
	}
	if err := os.MkdirAll(legData, 0755); err != nil {
		t.Fatal(err)
	}
	expectedSince := boot.Start() + 120
	if now := time.Now().Unix(); expectedSince > now {
		expectedSince = now - 5
	}
	legStatus, _ := json.Marshal(Status{
		Version:     "0.9.0",
		Enabled:     true,
		Active:      true,
		ActiveSince: expectedSince,
		Updated:     time.Now().Format("2006-01-02 15:04:05"),
	})
	if err := os.WriteFile(filepath.Join(legData, "status.json"), legStatus, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legLnk, []byte("legacy-lnk"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ps(`New-NetFirewallRule -DisplayName 'VPNLock: block IPv4 outside VPN #1' -Group 'VPNLock' -Direction Outbound -Action Block -RemoteAddress '192.0.2.2' | Out-Null`); err != nil {
		t.Fatalf("create legacy firewall rule: %v", err)
	}
	legacyFirewallActive := func() bool {
		return ps(`if (Get-NetFirewallRule -Group 'VPNLock' -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }`) == nil
	}
	if !legacyFirewallActive() {
		t.Fatal("legacy VPNLock firewall rule not active before migration")
	}

	// 2. Unpack System Kill Switch 1.0.0 in Downloads and run migrateLegacyAndTurnOn.
	unzipToDir(t, pkg, downloads)
	srcCore := filepath.Join(downloads, "System Kill Switch", "systemkillswitch.exe")

	prevOn, prevExe, prevCleanup, prevApplied := applyBackendOn, currentExePath, cleanupLegacyFn, appliedAt
	appliedAt = 0
	var overlapVerified bool
	applyBackendOn = func(Plan) error {
		return ps(`Get-NetFirewallRule -Group 'SystemKillSwitch' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'SystemKillSwitch: block IPv4 outside VPN #1' -Group 'SystemKillSwitch' -Direction Outbound -Action Block -RemoteAddress '192.0.2.1' | Out-Null`)
	}
	currentExePath = func() string { return srcCore }
	cleanupLegacyFn = func() {
		// Zero-gap invariant: BOTH new SystemKillSwitch AND legacy VPNLock rules MUST be active right before legacy removal.
		if !backendActive() {
			t.Error("zero-gap violated: new SystemKillSwitch rule not active before legacy cleanup")
		}
		if !legacyFirewallActive() {
			t.Error("zero-gap violated: legacy VPNLock rule disappeared prematurely before cleanup")
		}
		overlapVerified = true
		cleanupLegacyVpnlock()
	}
	defer func() {
		applyBackendOn = prevOn
		currentExePath = prevExe
		cleanupLegacyFn = prevCleanup
		appliedAt = prevApplied
	}()

	if err := migrateLegacyAndTurnOn(Config{Servers: []string{"198.51.100.10"}, AllowLAN: true}); err != nil {
		t.Fatalf("migrateLegacyAndTurnOn failed: %v", err)
	}

	if !overlapVerified {
		t.Fatal("cleanupLegacyFn was never called")
	}
	if appliedAt != expectedSince {
		t.Fatalf("appliedAt = %d, want legacy active_since %d", appliedAt, expectedSince)
	}
	if !backendActive() {
		t.Fatal("SystemKillSwitch firewall rule missing after migration")
	}
	if legacyFirewallActive() {
		t.Fatal("legacy VPNLock firewall rule still present after migration")
	}
	if exec.Command("schtasks", "/Query", "/TN", legacyWinTask).Run() == nil {
		t.Fatal("legacy VPNLock Refresh task still present after migration")
	}
	if !schedulerInstalled() {
		t.Fatal("new System Kill Switch Refresh task missing after migration")
	}
	if _, err := os.Stat(legProg); !os.IsNotExist(err) {
		t.Fatalf("legacy Program Files\\vpnlock still exists: %v", err)
	}
	if _, err := os.Stat(legData); !os.IsNotExist(err) {
		t.Fatalf("legacy ProgramData\\vpnlock still exists: %v", err)
	}
	if _, err := os.Stat(legLnk); !os.IsNotExist(err) {
		t.Fatalf("legacy vpnlock.lnk still exists: %v", err)
	}
	if err := checkCore(filepath.Join(progDir, "systemkillswitch.exe"), version); err != nil {
		t.Fatalf("migrated System Kill Switch core check failed: %v", err)
	}
}

func TestCleanTaskRegistration(t *testing.T) {
	if os.Getenv("SKS_PACKAGE") == "" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("isolated Windows runner only")
	}
	name := "SKS-CI-" + strconv.Itoa(os.Getpid())
	exe := filepath.Join(t.TempDir(), "systemkillswitch.exe")
	if err := createRefreshTask(name, exe, "scheduled", "1"); err != nil {
		t.Fatal(err)
	}
	defer exec.Command("schtasks", "/Delete", "/TN", name, "/F").Run()
	raw, err := exec.Command("schtasks", "/Query", "/TN", name, "/XML").Output()
	if err != nil {
		t.Fatal(err)
	}
	xml := strings.ReplaceAll(string(raw), "\x00", "")
	for _, expected := range []string{"scheduled", "PT1M", "S-1-5-18", exe} {
		if !strings.Contains(xml, expected) {
			t.Fatalf("missing %s", expected)
		}
	}
}

// Runs the real update of the copy the installer put into Program Files.
func TestInstalledUpdate(t *testing.T) {
	pkg, next := os.Getenv("SKS_INSTALLED_UPDATE"), os.Getenv("SKS_NEXT_VERSION")
	if pkg == "" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("isolated Windows runner with an installed copy only")
	}
	if err := installPackage(pkg, next, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := checkCore(filepath.Join(programDir(), "systemkillswitch.exe"), next); err != nil {
		t.Fatal(err)
	}
}
