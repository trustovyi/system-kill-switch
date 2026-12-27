//go:build !skstest

package main

import "fmt"

func otherRequest(r request) error { return fmt.Errorf("unknown request %q", r.Action) }
