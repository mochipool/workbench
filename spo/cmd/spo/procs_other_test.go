//go:build !linux

package main

import "testing"

// The separate processes need a Linux pseudo-terminal (procs_e2e_test.go).
type procWorld struct{ web string }

func (*procWorld) publish(*testing.T, string) {}

func (*procWorld) run(*testing.T, string, string, []string, ...string) (string, error) {
	panic("no separate processes on this system")
}

func (*procWorld) start(*testing.T, string, string, ...string) struct{ *bg } {
	panic("no separate processes on this system")
}

func removeRealBinary() {}
