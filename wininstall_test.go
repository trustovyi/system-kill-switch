package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWindowsPathHelpers(t *testing.T) {
	if !sameWinPath(`C:\Program Files\System Kill Switch\systemkillswitch.exe`, `c:/program files/system kill switch/systemkillswitch.exe`) {
		t.Fatal("expected case- and slash-insensitive path equality")
	}
	if !sameWinPath(`C:\Program Files\System Kill Switch\`, `C:\Program Files\System Kill Switch`) {
		t.Fatal("expected trailing slash normalization")
	}
	if sameWinPath("", `C:\Program Files\System Kill Switch`) {
		t.Fatal("empty path must not match")
	}
	if !isInWinProgramDir(`C:\Program Files\System Kill Switch\systemkillswitch.exe`, `C:\Program Files\System Kill Switch`) {
		t.Fatal("expected Program Files exe to match")
	}
	if isInWinProgramDir(`C:\Users\a\Downloads\System Kill Switch\systemkillswitch.exe`, `C:\Program Files\System Kill Switch`) {
		t.Fatal("Downloads exe must not match Program Files")
	}
	if isInWinProgramDir(`C:\Program Files\System Kill Switch\systemkillswitch-app.exe`, `C:\Program Files\System Kill Switch`) {
		t.Fatal("GUI binary must not count as installed core")
	}
}

func TestIsPortableWinBundle(t *testing.T) {
	prog := `C:\Program Files\System Kill Switch`

	// Unpacked ZIP bundle (both systemkillswitch.exe and systemkillswitch-app.exe present).
	bundleDir := filepath.Join(t.TempDir(), "Downloads", "System Kill Switch")
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	core := filepath.Join(bundleDir, "systemkillswitch.exe")
	gui := filepath.Join(bundleDir, "systemkillswitch-app.exe")
	if err := os.WriteFile(core, []byte("core"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gui, []byte("gui"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !isPortableWinBundle(core, prog) {
		t.Fatal("expected unpacked ZIP bundle to be detected as portable")
	}
	// Already in Program Files must return false.
	if isPortableWinBundle(core, bundleDir) {
		t.Fatal("bundle already inside programDir must not migrate")
	}
	// Standalone CLI binary without sibling systemkillswitch-app.exe must return false.
	cliDir := t.TempDir()
	cliExe := filepath.Join(cliDir, "systemkillswitch.exe")
	if err := os.WriteFile(cliExe, []byte("cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	if isPortableWinBundle(cliExe, prog) {
		t.Fatal("standalone CLI without systemkillswitch-app.exe must not migrate as GUI bundle")
	}
	// Renamed standalone CLI (System-Kill-Switch-windows-x64.exe) must return false even if sibling exists.
	renamed := filepath.Join(bundleDir, "System-Kill-Switch-windows-x64.exe")
	if err := os.WriteFile(renamed, []byte("cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	if isPortableWinBundle(renamed, prog) {
		t.Fatal("non-systemkillswitch.exe binary must not migrate as bundle")
	}
	// Symlinked systemkillswitch-app.exe must not be accepted as a regular file.
	if runtime.GOOS != "windows" {
		symDir := t.TempDir()
		symCore := filepath.Join(symDir, "systemkillswitch.exe")
		if err := os.WriteFile(symCore, []byte("core"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(gui, filepath.Join(symDir, "systemkillswitch-app.exe")); err != nil {
			t.Fatal(err)
		}
		if isPortableWinBundle(symCore, prog) {
			t.Fatal("symlinked systemkillswitch-app.exe must be rejected")
		}
	}
}
