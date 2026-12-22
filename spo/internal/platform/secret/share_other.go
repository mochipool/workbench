//go:build !darwin

package secret

// systemSharePages: Linux counts against RLIMIT_MEMLOCK the pages a process
// locked and no others (TestTheSystemChargesTheLockedPagesOnly measures it).
const systemSharePages = 0

// lockableLimit is the limit itself.
func lockableLimit(limit uint64) uint64 { return limit }
