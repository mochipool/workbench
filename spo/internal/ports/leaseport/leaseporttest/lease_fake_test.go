package leaseporttest_test

import (
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports/leaseport"
	"github.com/mochipool/workbench/spo/internal/ports/leaseport/leaseporttest"
)

// The in-memory lease passes the lease contract with every hostile hook: a
// second holder, a theft, late answers and a removed record.
//
// spec: SPO-Xobjstore-IF-031, SPO-Xobjstore-IF-032, SPO-Xobjstore-INV-042, SPO-Xobjstore-IF-103
func TestFakeLeaseContract(t *testing.T) {
	leaseporttest.RunLease(t, func(t *testing.T) leaseporttest.LeaseFixture {
		clock := leaseporttest.NewManualClock(leaseporttest.RegT0)
		times := leaseporttest.DefaultLeaseTimes()
		stand := leaseporttest.NewLeaseStand(clock, times)
		return leaseporttest.LeaseFixture{
			Lease: stand.Lease("a"), Clock: clock, Bounded: true,
			Term: times.Term(), TakeAfter: times.TakeAfter(), Drain: times.Drain,
			Contender: func(*testing.T) leaseport.Lease { return stand.Lease("b") },
			Steal:     stand.Steal,
			Late:      stand.Late,
			Remove:    stand.Remove,
		}
	})
}

// The defaults of ADR 0015 decision 5.
//
// spec: SPO-Xobjstore-INV-042
func TestLeaseDefaults(t *testing.T) {
	d := leaseporttest.DefaultLeaseTimes()
	if d.Duration.Seconds() != 30 || d.Margin.Seconds() != 10 || d.Drain.Seconds() != 15 || d.Term().Seconds() != 20 || d.TakeAfter().Seconds() != 40 {
		t.Fatalf("lease times = %+v", d)
	}
}
