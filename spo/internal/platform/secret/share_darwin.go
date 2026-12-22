//go:build darwin

package secret

import "os"

// systemSharePages is how many pages of the locked-memory limit MinimumBudget
// allows for what macOS counts against a process that the process did not lock
// itself. A test binary on macOS 26.7 (arm64, 16 KiB pages) could lock 55 pages
// under a limit of 64, in single pages, in the shape of guarded buffers and
// again after releasing everything: 9 pages were taken before it locked one.
// What they are is not known here, so this is 16 and not 9, the budget does not
// use this number at all (lockableLimit measures), and
// TestTheSystemChargesTheLockedPagesOnly fails on a system that takes more.
const systemSharePages = 16

// lockableLimit is how much of the limit this process can really lock, asked of
// the system once, when the budget is set.
func lockableLimit(limit uint64) uint64 {
	return measuredLimit(limit, uint64(os.Getpagesize()), lockableBySystem)
}
