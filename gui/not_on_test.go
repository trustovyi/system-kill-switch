package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	mocklicense "github.com/trustovyi/system-kill-switch/gui/internal/mocklicense"
	"github.com/trustovyi/system-kill-switch/gui/license"
)

func activeWindow(t *testing.T, st *Status, core func(string, ...string) (string, error)) *ui {
	t.Helper()
	a := test.NewApp()
	m := mocklicense.New()
	t.Cleanup(func() { m.Server.Close(); a.Quit() })
	client := m.Client(license.Device{ID: "fixture", Name: "test", OS: "darwin", AppVersion: "1.0.5"})
	store := license.NewStore(filepath.Join(t.TempDir(), "license.json"))
	s, err := license.NewSession(client, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(context.Background(), mocklicense.Key); err != nil {
		t.Fatal(err)
	}
	return newUI(a, client, store, func() Status { return *st }, core)
}

// Whatever the core answers, without confirmed rules the window says that the protection is not on, and why.
func TestSwitchOnNeverSilent(t *testing.T) {
	good := []Check{{Name: "Правила загружены в файрвол", OK: true}}
	failed := errors.New("exit 1")
	for name, c := range map[string]struct {
		after       Status
		out         string
		err         error
		title, text string
	}{
		"firewall off":        {Status{LastError: "x", Reason: "firewall_off"}, "", failed, notOnTitle, "Брандмауэр Windows выключен"},
		"unknown cause":       {Status{LastError: "x", Reason: "unknown"}, "", failed, notOnTitle, "Система не приняла правила"},
		"old core, no reason": {Status{}, "", failed, notOnTitle, coreFailed},
		"no rights":           {Status{}, "not authorized", failed, notOnTitle, "Права администратора не получены"},
		"success, no rules":   {Status{}, "", nil, notOnTitle, "не все правила"},
		"rules fail a check":  {Status{Enabled: true, Active: true, Reason: "not_applied", Checks: []Check{{Name: "Закрыты все сетевые адаптеры", Detail: "защита закрывает не все сетевые адаптеры"}}}, "", failed, notOnTitle, "не все сетевые адаптеры"},
		"works":               {Status{Enabled: true, Active: true, Checks: good}, "", nil, "Защита включена", ""},
	} {
		t.Run(name, func(t *testing.T) {
			st := Status{}
			u := activeWindow(t, &st, nil)
			u.st = c.after
			if c.err != nil {
				u.coreError = coreOperationError(c.err, c.out)
			}
			u.checkSwitchedOn(c.err, c.out)
			u.render()
			if u.title.Text != c.title || !strings.Contains(u.errLabel.Text, c.text) || (c.text == "") == u.errLabel.Visible() {
				t.Fatalf("title %q, text %q", u.title.Text, u.errLabel.Text)
			}
			if c.title == notOnTitle && (u.title.Importance != widget.DangerImportance || u.title.SizeName != theme.SizeNameHeadingText || u.shield.Resource != shieldOff || u.closeHint.Visible()) {
				t.Fatal("looks protected")
			}
		})
	}
}

func TestEveryReasonHasText(t *testing.T) {
	seen := map[string]bool{}
	for _, code := range []string{"firewall_off", "firewall_service", "no_rights", "policy", "no_nft", "pf", "not_applied", "no_list", "no_servers", "no_powershell", "unknown"} {
		text := reasonText(code)
		if seen[text] {
			t.Errorf("%s has no text of its own", code)
		}
		seen[text] = true
	}
}

// A slow first start: the window opens at once, the key waits for the version, then works without a restart.
func TestSlowStart(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	m := mocklicense.New()
	defer m.Server.Close()
	client := m.Client(license.Device{ID: "fixture", Name: "test", OS: "windows"})
	u := newUI(a, client, license.NewStore(filepath.Join(t.TempDir(), "license.json")), func() Status { return Status{} }, nil)
	answers := make(chan string)
	u.readVersion = func() string { return <-answers }
	u.render()
	stop, ready := make(chan struct{}), make(chan struct{})
	defer close(stop)
	go u.waitVersion(stop, time.Millisecond, func() { close(ready) })
	u.key.Text = mocklicense.Key
	u.activateKey()
	if u.requesting || !u.activate.Disabled() || u.activate.Text != startingText {
		t.Fatal("the key went out without a version")
	}
	for range 4 {
		answers <- ""
	}
	if u.errLabel.Text != silentText {
		t.Fatalf("silent file: %q", u.errLabel.Text)
	}
	answers <- "1.0.5"
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("not ready")
	}
	if u.session.Device().AppVersion != "1.0.5" || u.activate.Disabled() || u.errLabel.Visible() || u.versionLine.Text != "System Kill Switch 1.0.5" {
		t.Fatal("still waiting")
	}
}

// The protection is on but closes another VPN: the window names it.
func TestClosedVPNIsNamed(t *testing.T) {
	st := Status{Enabled: true, Active: true, ClosedVPN: "Старый VPN", Checks: []Check{{Name: "Правила загружены в файрвол", OK: true}}}
	u := activeWindow(t, &st, nil)
	u.st = st
	u.render()
	if u.title.Text != "Защита включена" || !strings.Contains(u.errLabel.Text, "Защита закрыла VPN «Старый VPN»") || !u.errLabel.Visible() {
		t.Fatalf("%q %q", u.title.Text, u.errLabel.Text)
	}
	u.st.ClosedVPN = ""
	u.render()
	if u.errLabel.Text != "" {
		t.Fatal(u.errLabel.Text)
	}
}
