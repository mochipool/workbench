//go:build unix && !linux && !darwin

package config

import "os"

// On the BSDs an NFSv4-style access control list can let another user write a
// file whose mode says 0600, and nothing here reads it: every file is untrusted
// for a backend (SPO-Xunlock-PRE-050).
func beyondModeBitsOfThisSystem(_, _ *os.File, _ string) error { return unreadAccessLists() }
