package main

import (
	"path/filepath"
	"time"
)

// lockRules: the window's commands and the service change the rules and the settings one at a time.
// Without it the service could put back what a person has just switched off. The system frees the lock when
// the process ends. After the limit the work goes on: nothing may stop a person from switching off.
func lockRules() func() { return lockFile(filepath.Join(configDir(), "rules.lock"), 2*time.Minute) }

func lockFile(path string, limit time.Duration) func() {
	for end := time.Now().Add(limit); ; time.Sleep(100 * time.Millisecond) {
		unlock, busy := tryLock(path)
		if !busy || time.Now().After(end) {
			return unlock
		}
	}
}
