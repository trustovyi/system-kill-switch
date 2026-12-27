//go:build skstest

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Only in test builds: the service installs a local package the same way as a downloaded one.
func otherRequest(r request) error {
	v, ok := strings.CutPrefix(r.Action, "test-update ")
	if !ok {
		return fmt.Errorf("unknown request %q", r.Action)
	}
	file := filepath.Join(stagingRoot(), "package.exe")
	data, err := os.ReadFile(filepath.Join(configDir(), "test-setup.exe"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return err
	}
	go func() { _ = installPackage(file, v, func() error { return nil }) }()
	return nil
}

func init() {
	if len(os.Args) == 3 && os.Args[1] == "test-update" {
		_, err := viaService("test-update "+os.Args[2], Config{})
		fmt.Println("test-update:", err)
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
}
