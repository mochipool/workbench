//go:build !darwin

package secret

// systemShare: Linux counts against RLIMIT_MEMLOCK the pages a process locked
// and no others (TestTheSystemChargesTheLockedPagesOnly measures it as an
// ordinary user). The other systems this file is built for are not supported
// and were not measured.
const systemShare = 0

// lockableLimit is the limit itself.
func lockableLimit(limit uint64) uint64 { return limit }
