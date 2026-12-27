package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRulesLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.lock")
	unlock, busy := tryLock(path)
	if busy {
		t.Fatal("busy at start")
	}
	if _, busy := tryLock(path); !busy {
		t.Fatal("two owners")
	}
	start := time.Now()
	lockFile(path, 300*time.Millisecond)()
	if d := time.Since(start); d < 300*time.Millisecond || d > 5*time.Second {
		t.Fatalf("waited %v", d)
	}
	go func() { time.Sleep(200 * time.Millisecond); unlock() }()
	lockFile(path, 10*time.Second)()
	if _, busy := tryLock(filepath.Join(t.TempDir(), "no", "dir")); busy {
		t.Fatal("a missing folder must not stop the work")
	}
}
