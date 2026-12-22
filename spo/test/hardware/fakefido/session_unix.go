//go:build unix

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// sessionLeader reports whether this process leads its own session, which is
// what a child started without a controlling terminal is.
func sessionLeader() bool {
	sid, err := unix.Getsid(0)
	return err == nil && sid == os.Getpid()
}
