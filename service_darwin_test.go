package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/trustovyi/system-kill-switch/geoip"
	"github.com/trustovyi/system-kill-switch/internal/update"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestMacUpgrade(t *testing.T) {
	old, file := os.Getenv("SKS_OLD"), os.Getenv("SKS_PACKAGE")
	if old == "" || file == "" {
		t.Skip("requires old ZIP and new DMG")
	}
	oldVer := os.Getenv("SKS_OLD_VERSION")
	if oldVer == "" {
		oldVer = "1.0.0"
	}
	newVer := os.Getenv("SKS_NEW_VERSION")
	if newVer == "" {
		newVer = version
	}
	for _, opened := range []bool{false, true} {
		t.Run(map[bool]string{false: "closed", true: "open"}[opened], func(t *testing.T) {
			d := t.TempDir()
			if err := exec.Command("/usr/bin/ditto", "-x", "-k", old, d).Run(); err != nil {
				t.Fatal(err)
			}
			// A non-.app directory prevents a live move-to-Applications prompt.
			target := filepath.Join(d, "fixture")
			if err := os.Rename(filepath.Join(d, "System Kill Switch.app"), target); err != nil {
				t.Fatal(err)
			}
			core := filepath.Join(target, "Contents/MacOS/systemkillswitch")
			if err := checkCore(core, oldVer); err != nil {
				t.Fatal(err)
			}
			if opened {
				cmd := exec.Command(core + "-app")
				cmd.Env = append(os.Environ(), "HOME="+d, "CFFIXED_USER_HOME="+d)
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { cmd.Process.Kill(); cmd.Wait() }()
				time.Sleep(2 * time.Second)
				if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
					t.Fatal(err)
				}
			}
			stop := errors.New("cancel")
			if err := replaceApp(target, file, newVer, func() error { return stop }); !errors.Is(err, stop) {
				t.Fatalf("expected stop, got %v", err)
			}
			if err := checkCore(core, oldVer); err != nil {
				t.Fatal(err)
			}
			runFixtureUpdate(t, target, file, oldVer, newVer)
			if err := checkCore(core, newVer); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Exercise the complete installer with independent disposable signing keys.
// Neither a test manifest nor a test package is authorized for production.
func runFixtureUpdate(t *testing.T, target, file, oldVer, newVer string) {
	t.Helper()
	pub, release, _ := ed25519.GenerateKey(nil)
	license, server, _ := ed25519.GenerateKey(nil)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(fmt.Sprintf(`{"version":%q,"files":{"System-Kill-Switch-macos.dmg":"%x"}}`, newVer, sha256.Sum256(data)))
	sig := ed25519.Sign(release, append([]byte(update.Domain), raw...))
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/download/manifest.json":
			w.Write(raw)
		case "/latest/download/manifest.json.sig":
			w.Write(sig)
		case "/download/v" + newVer + "/System-Kill-Switch-macos.dmg":
			w.Write(data)
		case "/lock/v1/status":
			var q map[string]string
			json.NewDecoder(r.Body).Decode(&q)
			proof := ed25519.Sign(server, []byte("vpnlock/install/v1:"+q["update_version"]+":"+digest+":"+q["nonce"]))
			json.NewEncoder(w).Encode(update.Approval{Manifest: digest, Proof: base64.RawURLEncoding.EncodeToString(proof)})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	api, keys := srv.URL, geoip.Keys{license}
	if dir := os.Getenv("SKS_COPY_POLICY"); dir != "" {
		// A local copy of the server signs the approval; the keys are the ones built into the program.
		api, keys = os.Getenv("SKS_COPY_API"), geoip.ServerKeys()
		if err := os.WriteFile(filepath.Join(dir, "releases.json"), []byte(fmt.Sprintf(`{%q:%q}`, newVer, digest)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	job := update.Job{Base: srv.URL, Current: oldVer, Key: pub, Temp: t.TempDir(), Name: "System-Kill-Switch-macos.dmg",
		Authorize: func(v, h string) error { return update.Confirm(api, keys, v, h) },
		Install:   func(path, v string, commit func() error) error { return replaceApp(target, path, v, commit) }}
	if state := job.Run(func() bool { return true }, false); state.Installed != newVer || state.Failed {
		t.Fatalf("upgrade failed: %+v", state)
	}
}
