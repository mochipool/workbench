//go:build darwin

package secret

import "os"

// systemShare is how many bytes of the locked-memory limit MinimumBudget allows
// for what a process on macOS cannot lock although its limit says it could. A
// test binary on macOS 26.7 (arm64, 16 KiB pages) could lock 55 pages under a
// limit of 64, in single pages, in the shape of guarded buffers and again after
// releasing everything: 9 pages, 144 KiB, were missing. The kernel counts only
// what a process locked itself, so the likely reading is that something loaded
// into the process locks them before this package does; which, is not known
// here, nor whether it is a number of pages or of bytes (Intel, with 4 KiB
// pages, was not measured). So this is 256 KiB, in bytes, the budget does not
// use it at all (lockableLimit measures), and
// TestTheSystemChargesTheLockedPagesOnly fails on a system where more is
// missing.
const systemShare = 256 << 10

// lockableLimit is how much of the limit this process can really lock, asked of
// the system once, when the budget is set.
func lockableLimit(limit uint64) uint64 {
	return measuredLimit(limit, uint64(os.Getpagesize()), lockableBySystem)
}
