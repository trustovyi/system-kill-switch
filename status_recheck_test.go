//go:build windows || darwin

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLastErrorSurvivesRecheck(t *testing.T) {
	dir := t.TempDir()
	if lastError(dir) != "" {
		t.Fatal("error without a status")
	}
	if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"last_error":"boom"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if lastError(dir) != "boom" {
		t.Fatal("lost the refresh error")
	}
}

func TestEveryRunRereadsRules(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"last_error":"boom"}`), 0600); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("failed")
	for _, c := range []struct {
		due       bool
		err       error
		refreshed int
		want      string
	}{{false, nil, 0, "boom"}, {true, failed, 1, "failed"}, {true, nil, 1, ""}} {
		refreshed := 0
		var wrote []string
		err := refreshOrRecheck(dir, c.due, func() error { refreshed++; return c.err }, func(s string) { wrote = append(wrote, s) })
		if err != c.err || refreshed != c.refreshed || len(wrote) != 1 || wrote[0] != c.want {
			t.Fatalf("%+v: err %v refreshed %d wrote %q", c, err, refreshed, wrote)
		}
	}
}
