package main

import (
	"errors"
	"testing"
)

func TestDaemonTarget(t *testing.T) {
	copied := func() (string, error) { return "/usr/local/bin/systemkillswitch", nil }
	cases := []struct {
		exe, want string
		err       error
	}{
		{"/Applications/System Kill Switch.app/Contents/MacOS/systemkillswitch", "/Applications/System Kill Switch.app/Contents/MacOS/systemkillswitch", nil},
		{"/Applications/SystemKillSwitch.app/Contents/MacOS/systemkillswitch", "/Applications/SystemKillSwitch.app/Contents/MacOS/systemkillswitch", nil},
		{"/Volumes/System Kill Switch/System Kill Switch.app/Contents/MacOS/systemkillswitch", "", errNotInApplications},
		{"/Users/a/Downloads/System Kill Switch.app/Contents/MacOS/systemkillswitch", "", errNotInApplications},
		{"/Users/a/Applications/System Kill Switch.app/Contents/MacOS/systemkillswitch", "", errNotInApplications},
		{"/Applications/Tools/System Kill Switch.app/Contents/MacOS/systemkillswitch", "", errNotInApplications},
		{"/private/var/folders/x/T/AppTranslocation/0A/d/System Kill Switch.app/Contents/MacOS/systemkillswitch", "", errNotInApplications},
		{"/Users/a/Downloads/System-Kill-Switch-darwin-arm64", "/usr/local/bin/systemkillswitch", nil},
		{"/Applications/systemkillswitch", "/usr/local/bin/systemkillswitch", nil},
	}
	for _, c := range cases {
		got, err := daemonTarget(c.exe, copied)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("daemonTarget(%q) = %q, %v; want %q, %v", c.exe, got, err, c.want, c.err)
		}
	}
}
