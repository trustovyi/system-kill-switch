package main

import (
	"github.com/trustovyi/system-kill-switch/internal/identity"
	"runtime"
)

func machineID() string  { return identity.Source() }
func deviceHWID() string { return identity.ID() }
func deviceOS() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	default:
		return "Linux"
	}
}
