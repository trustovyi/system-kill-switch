//go:build !windows

package main

// On macOS and Linux a command changes the rules itself.
func viaService(string, Config) (bool, error) { return false, nil }

var (
	inService   = true
	clientError string
)

func runService() error   { return nil }
func bridge(string) error { return nil }

func currentChecks(cfg Config) []Check {
	return verifyRules(parsePrefixes(cfg.Applied), mustDirect(cfg.Direct))
}
