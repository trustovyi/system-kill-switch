package license

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestMigrateLegacyUserDir(t *testing.T) {
	root := t.TempDir()
	legacyDir := filepath.Join(root, "vpnlock")
	newDir := filepath.Join(root, "system-kill-switch")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "license.json"), []byte(`{"endpoint_ips":["192.0.2.1"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "countries.json"), []byte(`{"version":"v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	migrateLegacyUserDir(newDir, legacyDir)

	gotLic, err := os.ReadFile(filepath.Join(newDir, "license.json"))
	if err != nil || string(gotLic) != `{"endpoint_ips":["192.0.2.1"]}` {
		t.Fatalf("license.json not migrated: err=%v body=%q", err, gotLic)
	}
	gotGeo, err := os.ReadFile(filepath.Join(newDir, "countries.json"))
	if err != nil || string(gotGeo) != `{"version":"v1"}` {
		t.Fatalf("countries.json not migrated: err=%v body=%q", err, gotGeo)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(filepath.Join(newDir, "license.json"))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("license.json permissions = %v, want 0600", st.Mode().Perm())
		}
	}

	// Must not overwrite existing new license.json.
	if err := os.WriteFile(filepath.Join(newDir, "license.json"), []byte(`{"endpoint_ips":["198.51.100.9"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	migrateLegacyUserDir(newDir, legacyDir)
	gotLic, _ = os.ReadFile(filepath.Join(newDir, "license.json"))
	if string(gotLic) != `{"endpoint_ips":["198.51.100.9"]}` {
		t.Fatalf("existing license.json was overwritten: %q", gotLic)
	}

	// Symlinked legacy license.json must be ignored.
	if runtime.GOOS != "windows" {
		symLegacy := filepath.Join(root, "sym-vpnlock")
		symNew := filepath.Join(root, "sym-sks")
		if err := os.MkdirAll(symLegacy, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(legacyDir, "license.json"), filepath.Join(symLegacy, "license.json")); err != nil {
			t.Fatal(err)
		}
		migrateLegacyUserDir(symNew, symLegacy)
		if _, err := os.Stat(filepath.Join(symNew, "license.json")); !os.IsNotExist(err) {
			t.Fatal("symlinked legacy license.json must not be copied")
		}
	}
}
