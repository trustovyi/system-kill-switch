//go:build windows || darwin

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/trustovyi/system-kill-switch/geoip"
	"github.com/trustovyi/system-kill-switch/internal/boot"
	"github.com/trustovyi/system-kill-switch/internal/update"
)

func checkCore(path, v string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").Output()
	if err != nil || strings.TrimSpace(string(out)) != v {
		return update.Invalid
	}
	return nil
}

func writePublic(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, ".state-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0644)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

func refreshDue(dir string, now time.Time, bootTime int64) bool {
	if tryStamp, err := os.Stat(filepath.Join(dir, "refresh.try")); err == nil {
		if age := now.Sub(tryStamp.ModTime()); age >= 0 && age < 5*time.Minute && tryStamp.ModTime().Unix() >= bootTime {
			return false
		}
	}
	stamp, err := os.Stat(filepath.Join(dir, "refresh.time"))
	return err != nil || now.Sub(stamp.ModTime()) >= 30*time.Minute || now.Sub(stamp.ModTime()) < 0 || stamp.ModTime().Unix() < bootTime
}

// repairDue: the rules disappeared while the protection is on. They come back within a minute,
// after a failed attempt within five.
func repairDue(dir string, now time.Time, enabled bool, inPlace func() bool) bool {
	if !enabled {
		return false
	}
	if tried, err := os.Stat(filepath.Join(dir, "refresh.try")); err == nil {
		if age := now.Sub(tried.ModTime()); age >= 0 && age < 5*time.Minute {
			return false
		}
	}
	if inPlace() {
		return false
	}
	logEvent(dir, "правила в файрволе не те, ставлю заново")
	return true
}

func rulesInPlace() bool {
	cfg := loadConfig()
	return allOK(verifyRules(parsePrefixes(cfg.Applied), mustDirect(cfg.Direct))) && !tunnelMoved
}

// refreshOrRecheck writes the status on every run: the window trusts only the rules
// read from the firewall, never the remembered button.
func refreshOrRecheck(dir string, due bool, refresh func() error, write func(string)) error {
	if !due {
		write(lastError(dir))
		return nil
	}
	_ = writePublic(dir, "refresh.try", nil)
	if err := refresh(); err != nil {
		write(err.Error())
		return err
	}
	write("")
	_ = writePublic(dir, "refresh.time", nil)
	return nil
}

// Only the system scheduler invokes this entry point. A manual update must
// never trigger firewall changes. Firewall refresh has its own 30-minute clock
// (with a 5-minute backoff on errors so retries never fire every minute).
func scheduled() error {
	dir := configDir()
	if err := ensureStatusDir(dir); err != nil {
		return err
	}
	due := refreshDue(dir, time.Now(), boot.Start()) || repairDue(dir, time.Now(), loadConfig().Enabled, rulesInPlace)
	refreshErr := refreshOrRecheck(dir, due, refresh, writeStatus)
	if !installedBundle() {
		return refreshErr
	}
	ensureBundleShortcut()
	controls := filepath.Join(dir, "update-controls")
	if err := prepareControls(controls); err != nil {
		return err
	}
	state := update.Read(dir)
	manual := os.Remove(update.Flag(dir, "request")) == nil
	age := time.Since(time.Unix(state.Checked, 0))
	if !manual && age >= 0 && age < 30*time.Minute {
		return refreshErr
	}
	job := update.Job{Platform: runtime.GOOS, Base: update.Base, Current: version, Key: geoip.ReleaseKey(), Name: update.PackageName(runtime.GOOS, runtime.GOARCH),
		Temp: stagingRoot(), Install: installPackage, Authorize: func(v, h string) error { return update.Confirm(geoBase, geoip.ServerKeys(), v, h) }}
	next := job.Run(func() bool { return !update.Exists(update.Flag(dir, "disabled")) }, manual)
	if next.Installed == "" && state.Installed == version {
		next.Installed = state.Installed
	}
	data, _ := json.Marshal(next)
	if err := writePublic(dir, "update.json", data); err != nil {
		return err
	}
	return refreshErr
}
