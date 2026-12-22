package main

import (
	"context"
	"fyne.io/fyne/v2/test"
	"github.com/trustovyi/system-kill-switch/gui/internal/mocklicense"
	"github.com/trustovyi/system-kill-switch/gui/license"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestProfileIsolation(t *testing.T) {
	for _, name := range []string{"clean", "new profile", "deleted settings"} {
		t.Run(name, func(t *testing.T) {
			a := test.NewApp()
			defer a.Quit()
			store := license.NewStore(filepath.Join(t.TempDir(), "license.json"))
			st := Status{}
			if name != "clean" {
				st = Status{Enabled: true, Active: true, Servers: []string{"192.0.2.2", "managed.example"}}
			}
			if name == "deleted settings" {
				if err := store.Save(license.State{}); err != nil {
					t.Fatal(err)
				}
				if err := store.Remove(); err != nil {
					t.Fatal(err)
				}
			}
			u := newUI(a, license.Client{}, store, func() Status { return st }, func(string, ...string) (string, error) { t.Fatal("unexpected core call"); return "", nil })
			if len(u.session.View().Preferences.OwnAddresses) != 0 || u.st.Active != st.Active {
				t.Fatal("profile isolation")
			}
		})
	}
}

func TestUpgradePrivacy(t *testing.T) {
	store := license.NewStore(filepath.Join(t.TempDir(), "license.json"))
	state := license.State{EndpointIPs: []string{"192.0.2.2"}, Preferences: license.Preferences{OwnAddresses: []string{"managed.example", "192.0.2.1", "192.0.2.2", "mine.example"}, DisableRU: true}}
	state.Response.Token = "fixture"
	state.Response.Settings.Allow = []string{"Managed.example", "192.0.2.1"}
	if err := store.Save(state); err != nil {
		t.Fatal(err)
	}
	open := func() *license.Session {
		s, err := license.NewSession(license.Client{}, store)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	prefs := s.View().Preferences
	if !prefs.DisableRU || !slices.Equal(prefs.OwnAddresses, []string{"mine.example"}) {
		t.Fatal("migration")
	}
	saved, err := store.Load()
	if err != nil || !saved.AddressesMigrated {
		t.Fatal("migration not saved")
	}
	policy := func(st license.State) []string {
		cfg, e := settings(license.View{Settings: st.Response.Settings, EndpointIPs: st.EndpointIPs, Preferences: st.Preferences})
		if e != nil {
			t.Fatal(e)
		}
		return cfg.servers
	}
	if !sameMembers(policy(state), policy(saved)) {
		t.Fatal("protection changed")
	}
	if got := s.PublicLookup([]string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}); !slices.Equal(got, []string{"192.0.2.3"}) {
		t.Fatal("lookup")
	}
	prefs.OwnAddresses = append(prefs.OwnAddresses, "192.0.2.1")
	if err := s.SavePreferences(prefs); err != nil {
		t.Fatal(err)
	}
	s = open()
	if !slices.Equal(s.View().Preferences.OwnAddresses, prefs.OwnAddresses) {
		t.Fatal("addition lost")
	}
	prefs.OwnAddresses = nil
	if err := s.SavePreferences(prefs); err != nil {
		t.Fatal(err)
	}
	if len(open().View().Preferences.OwnAddresses) != 0 {
		t.Fatal("deletion lost")
	}
}

func TestPrivateStatus(t *testing.T) {
	st := Status{Checks: []Check{{Name: "managed.example", Detail: "failure managed.example"}, {Detail: "нет в правилах: 192.0.2.1"}}}
	if got := st.checkError(nil); strings.Contains(got, "managed.example") || strings.Contains(got, "192.0.2.1") {
		t.Fatal("status leak")
	}
}

func TestMigrationAfterUnlink(t *testing.T) {
	m := mocklicense.New()
	defer m.Server.Close()
	c := m.Client(license.Device{ID: "fixture", Name: "test", OS: "darwin", AppVersion: "1.0.2"})
	ctx := context.Background()
	store := license.NewStore(filepath.Join(t.TempDir(), "license.json"))
	open := func() *license.Session {
		s, err := license.NewSession(c, store)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	load := func() license.State {
		st, err := store.Load()
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	s := open()
	activate := func() {
		if _, err := s.Activate(ctx, mocklicense.Key); err != nil {
			t.Fatal(err)
		}
	}
	activate()
	managed := s.View().Settings.Allow[0]
	if err := s.SavePreferences(license.Preferences{OwnAddresses: []string{managed, "mine.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Deactivate(ctx); err != nil {
		t.Fatal(err)
	}
	// Simulate the unlinked 1.0.1 file, which had no migration marker.
	old := load()
	old.AddressesMigrated = false
	if err := store.Save(old); err != nil {
		t.Fatal(err)
	}
	s = open()
	if load().AddressesMigrated || len(s.View().Preferences.OwnAddresses) != 0 || len(load().Preferences.OwnAddresses) != 2 {
		t.Fatal("premature migration")
	}
	activate()
	if !load().AddressesMigrated || !slices.Equal(s.View().Preferences.OwnAddresses, []string{"mine.example"}) {
		t.Fatal("activation did not clean profile")
	}
	prefs := s.View().Preferences
	prefs.OwnAddresses = append(prefs.OwnAddresses, managed)
	if err := s.SavePreferences(prefs); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Refresh(ctx); !ok || err != nil {
		t.Fatal("refresh failed")
	}
	if !slices.Equal(open().View().Preferences.OwnAddresses, prefs.OwnAddresses) {
		t.Fatal("repeated cleanup")
	}
	// A cached binding without its allow list must wait for refresh.
	old = load()
	old.AddressesMigrated = false
	old.Response.Settings.Allow = nil
	if err := store.Save(old); err != nil {
		t.Fatal(err)
	}
	s = open()
	if load().AddressesMigrated {
		t.Fatal("marked before refresh")
	}
	if ok, err := s.Refresh(ctx); !ok || err != nil || !load().AddressesMigrated || !slices.Equal(s.View().Preferences.OwnAddresses, []string{"mine.example"}) {
		t.Fatal("refresh did not clean profile")
	}
}
