package leaseporttest

import (
	"sync"
	"time"
)

// RegT0 is the unix second the lease tests start their clocks at.
const RegT0 = int64(1_800_000_000)

// ManualClock is a leaseport.Clock that only moves when a test says so.
type ManualClock struct {
	mu sync.Mutex
	t  time.Time
}

// NewManualClock starts at unix second sec.
func NewManualClock(sec int64) *ManualClock { return &ManualClock{t: time.Unix(sec, 0)} }

// Now implements leaseport.Clock.
func (c *ManualClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

// Advance moves the clock forward.
func (c *ManualClock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }
