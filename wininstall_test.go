package main

import "testing"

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
