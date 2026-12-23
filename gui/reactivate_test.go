package main

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"fyne.io/fyne/v2/test"
	"github.com/trustovyi/system-kill-switch/gui/internal/mocklicense"
	"github.com/trustovyi/system-kill-switch/gui/license"
)

// After a change of the server key the country list may be identical, but the core still needs the new signature and grant.
func TestActivationReachesActiveProtection(t *testing.T) {
	for _, active := range []bool{true, false} {
		m := mocklicense.New()
		app := test.NewApp()
		calls := make(chan []string, 4)
		client := m.Client(license.Device{ID: "fixture", Name: "test", OS: "darwin", AppVersion: "1.0.3"})
		var u *ui
		st := Status{Enabled: active, Active: active, Direct: []string{"ru"}, Servers: []string{"192.0.2.10"}}
		u = newUI(app, client, license.NewStore(filepath.Join(t.TempDir(), "license.json")), func() Status {
			s := st
			if u != nil {
				s.GeoVersion = u.session.View().GeoVersion
			}
			return s
		}, func(_ string, args ...string) (string, error) {
			calls <- args
			return "", nil
		})
		u.key.SetText(mocklicense.Key)
		u.activateKey()
		select {
		case args := <-calls:
			if !active || args[0] != "set" || !slices.Contains(args, "--geo-file") {
				t.Fatalf("unexpected core call: %v", args)
			}
		case <-time.After(3 * time.Second):
			if active {
				t.Fatal("the core did not get the new signed list")
			}
		}
		m.Server.Close()
		app.Quit()
	}
}
