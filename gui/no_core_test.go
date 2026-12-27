package main

import (
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2/test"
	mocklicense "github.com/trustovyi/system-kill-switch/gui/internal/mocklicense"
	"github.com/trustovyi/system-kill-switch/gui/license"
)

// Started from inside the archive: said at once, and no key is taken until the second file is there.
func TestNoCoreNoActivation(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	m := mocklicense.New()
	defer m.Server.Close()
	client := m.Client(license.Device{ID: "fixture", Name: "test", OS: "windows"})
	u := newUI(a, client, license.NewStore(filepath.Join(t.TempDir(), "license.json")), func() Status { return Status{} }, nil)
	found := false
	u.hasCore = func() bool { return found }
	u.render()
	if !u.errLabel.Visible() || u.errLabel.Text != "Распакуйте архив полностью и запустите из папки" {
		t.Fatalf("message %q", u.errLabel.Text)
	}
	if !u.key.Disabled() || !u.activate.Disabled() || !u.toggle.Disabled() {
		t.Fatal("the key can be entered")
	}
	u.key.Text = mocklicense.Key
	u.activateKey()
	if u.requesting || u.licenseStatus() != "" {
		t.Fatal("activation started")
	}
	found = true
	u.render()
	if u.key.Disabled() || u.activate.Disabled() || u.errLabel.Visible() {
		t.Fatal("still closed with the file there")
	}
}
