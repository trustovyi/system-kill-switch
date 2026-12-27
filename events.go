package main

import (
	"os"
	"path/filepath"
	"time"
)

// logEvent keeps when and why the protection was switched on or off. No addresses, no keys.
func logEvent(dir, text string) {
	path := filepath.Join(dir, "events.log")
	if info, err := os.Stat(path); err == nil && info.Size() > 256<<10 {
		_ = os.Rename(path, path+".old")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(time.Now().Format("2006-01-02 15:04:05 ") + version + " " + text + "\n")
}
