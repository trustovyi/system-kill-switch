package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	mocklicense "github.com/trustovyi/system-kill-switch/gui/internal/mocklicense"
	"github.com/trustovyi/system-kill-switch/gui/license"
)

// The window must show the rules in the firewall, not the remembered button.
func TestWindowShowsRealRules(t *testing.T) {
	good := []Check{{Name: "Правила загружены в файрвол", OK: true}, {Name: "Блокировка трафика мимо VPN", OK: true}}
	pfOff := []Check{{Name: "Правила загружены в файрвол", Detail: "фильтр pf выключен — правила не действуют"}}
	now := time.Now().Unix()
	for _, c := range []struct {
		name, title, button string
		st                  Status
	}{
		{"button on, rules gone", "Защита не работает", "Включить снова", Status{Enabled: true, CheckedAt: now}},
		{"button on, firewall itself off", "Защита не работает", "Включить снова", Status{Enabled: true, Active: true, ActiveSince: now, Checks: pfOff, CheckedAt: now}},
		{"button on, rules work", "Защита включена", "Выключить", Status{Enabled: true, Active: true, ActiveSince: now, Checks: good, CheckedAt: now}},
		{"button off, rules still there", "Защита включена", "Выключить", Status{Active: true, ActiveSince: now, Checks: good, CheckedAt: now}},
		{"both off", "Защита выключена", "Включить", Status{CheckedAt: now}},
		{"stale answer", "Статус недоступен", "Проверить статус", Status{Enabled: true, Active: true, ActiveSince: now - 7200, Checks: good, CheckedAt: now - 7200}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := test.NewApp()
			defer a.Quit()
			dir := t.TempDir()
			m := mocklicense.New()
			defer m.Server.Close()
			client := m.Client(license.Device{ID: "fixture", Name: "test", OS: "darwin", AppVersion: "1.0.5"})
			store := license.NewStore(filepath.Join(dir, "license.json"))
			s, err := license.NewSession(client, store)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Activate(context.Background(), mocklicense.Key); err != nil {
				t.Fatal(err)
			}
			c.st.Updated = "now"
			raw, err := json.Marshal(c.st)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "status.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			u := newUI(a, client, store, func() Status { return readStatusFile(path, 0) }, nil)
			if u.title.Text != c.title || u.toggle.Text != c.button {
				t.Fatalf("title %q, button %q", u.title.Text, u.toggle.Text)
			}
			warn := c.title == "Защита не работает"
			if big := u.title.Importance == widget.DangerImportance && u.title.SizeName == theme.SizeNameHeadingText; big != warn {
				t.Fatalf("large warning shown: %v", big)
			}
			if warn && (u.elapsed.Visible() || u.closeHint.Visible() || u.shield.Resource != shieldOff) {
				t.Fatal("still looks protected")
			}
		})
	}
}
