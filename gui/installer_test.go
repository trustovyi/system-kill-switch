package main

import (
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2/test"
	mocklicense "github.com/trustovyi/system-kill-switch/gui/internal/mocklicense"
	"github.com/trustovyi/system-kill-switch/gui/license"
)

func TestStartedFromArchive(t *testing.T) {
	const prog = `C:\Program Files\System Kill Switch`
	for _, c := range []struct {
		goos, exe string
		want      bool
	}{
		{"windows", `C:\Users\a\Downloads\System Kill Switch\systemkillswitch-app.exe`, true},
		{"windows", `C:\Users\a\AppData\Local\Temp\7zO1\systemkillswitch-app.exe`, true},
		{"windows", `c:\program files\system kill switch\systemkillswitch-app.exe`, false},
		{"darwin", "/Users/a/Downloads/System Kill Switch.app/Contents/MacOS/systemkillswitch-app", false},
	} {
		if got := startedFromArchive(c.goos, c.exe, prog); got != c.want {
			t.Errorf("%s %s = %v", c.goos, c.exe, got)
		}
	}
}

// From the archive protection is not switched on, but can always be switched off.
func TestArchiveCopyOffersInstaller(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	m := mocklicense.New()
	defer m.Server.Close()
	client := m.Client(license.Device{ID: "fixture", Name: "test", OS: "windows", AppVersion: "1.0.5"})
	st := Status{}
	calls := make(chan []string, 4)
	u := newUI(a, client, license.NewStore(filepath.Join(t.TempDir(), "license.json")), func() Status { return st },
		func(_ string, args ...string) (string, error) { calls <- args; return "", nil })
	if _, err := u.session.Activate(t.Context(), mocklicense.Key); err != nil {
		t.Fatal(err)
	}
	u.fromArchive = func() bool { return true }
	u.onToggle()
	if len(calls) != 0 || u.busy || u.coreError != installerHint || len(u.win.Canvas().Overlays().List()) == 0 {
		t.Fatalf("no offer: %d calls, busy %v, %q", len(calls), u.busy, u.coreError)
	}
	st = Status{Enabled: true, Active: true}
	u.onToggle()
	if args := <-calls; args[0] != "off" {
		t.Fatalf("args %v", args)
	}
}
