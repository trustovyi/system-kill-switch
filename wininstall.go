package main

import (
	"os"
	"strings"
)

// cleanWinPath normalizes a Windows path for case-insensitive comparison.
func cleanWinPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "/", `\`)
	for strings.Contains(p, `\\`) && !strings.HasPrefix(p, `\\`) {
		p = strings.ReplaceAll(p, `\\`, `\`)
	}
	for len(p) > 3 && strings.HasSuffix(p, `\`) {
		p = strings.TrimSuffix(p, `\`)
	}
	return p
}

func sameWinPath(a, b string) bool {
	ca, cb := cleanWinPath(a), cleanWinPath(b)
	return ca != "" && cb != "" && strings.EqualFold(ca, cb)
}

func winJoin(dir, name string) string {
	dir = cleanWinPath(dir)
	if dir == "" {
		return name
	}
	if strings.HasSuffix(dir, `\`) {
		return dir + name
	}
	return dir + `\` + name
}

func isInWinProgramDir(exe, progDir string) bool {
	if progDir == "" {
		return false
	}
	return sameWinPath(exe, winJoin(progDir, "systemkillswitch.exe"))
}

func isRegularFile(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular()
}
