package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/trustovyi/system-kill-switch/gui/license"
)

func TestRUToggle(t *testing.T) {
	var view license.View
	if err := json.Unmarshal([]byte(`{"lan_override":true,"own_addresses":["192.0.2.3"]}`), &view.Preferences); err != nil {
		t.Fatal(err)
	}
	view.Settings = license.Settings{Direct: []string{"ru", "by"}, Allow: []string{"192.0.2.1"}}
	view.EndpointIPs = []string{"192.0.2.1", "192.0.2.2"}
	initial, err := settings(view)
	if err != nil || !initial.lan || !slices.Equal(initial.direct, []string{"by", "ru"}) || len(initial.servers) != 3 {
		t.Fatal("legacy settings")
	}
	view.Preferences.DisableRU = true
	b, _ := json.Marshal(view.Preferences)
	view.Preferences = license.Preferences{}
	if err = json.Unmarshal(b, &view.Preferences); err != nil {
		t.Fatal(err)
	}
	off, err := settings(view)
	if err != nil || !off.lan || !slices.Equal(off.servers, initial.servers) || !slices.Equal(off.direct, []string{"by"}) {
		t.Fatal("unexpected policy")
	}
	view.Preferences.OwnAddresses = nil
	builtin, _ := settings(view)
	if len(builtin.servers) != 2 {
		t.Fatal("duplicate or own address counted")
	}
}
func TestAddressCount(t *testing.T) {
	for n, want := range map[int]string{0: "Добавлено 0 адресов", 1: "Добавлен 1 адрес", 2: "Добавлено 2 адреса", 11: "Добавлено 11 адресов", 14: "Добавлено 14 адресов", 21: "Добавлен 21 адрес", 112: "Добавлено 112 адресов"} {
		if addressCount(n) != want {
			t.Error(n)
		}
	}
}

func TestRUPreferenceSurvivesRestart(t *testing.T) {
	store := license.NewStore(filepath.Join(t.TempDir(), "license.json"))
	session, err := license.NewSession(license.Client{}, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	prefs := session.View().Preferences
	prefs.DisableRU = true
	if err := session.SavePreferences(prefs); err != nil {
		t.Fatal(err)
	}
	restarted, err := license.NewSession(license.Client{}, store, []string{"192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	restored := restarted.View().Preferences
	if !restored.DisableRU || len(restored.OwnAddresses) != 0 {
		t.Fatal("lost preference or exposed built-in address")
	}
}
