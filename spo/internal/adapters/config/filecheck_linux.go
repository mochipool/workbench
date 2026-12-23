//go:build linux

package config

import "os"

// On Linux the mode bits bound who can write a file: a POSIX access control
// list cannot grant more than the group bits show (they are its mask). So
// there is nothing more to check (SPO-Xunlock-PRE-050).
func beyondModeBitsOfThisSystem(_, _ *os.File, _ string) error { return nil }
