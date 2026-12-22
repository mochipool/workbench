// Package leaseport is the port of the single-writer lease: the authority of one
// process to write one store that several hosts can reach (ADR 0015 decision 5,
// kept by ADR 0016 for the remote store adapter). adapters/objlease implements
// it over an object store.
package leaseport

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrAuthorityLost: this process is no longer the writer of the store the lease
// covers. Its lease lapsed, was taken, or was renewed too late. The request it
// ends had no effect this process may rely on; the process stops writing and
// does not release the lease.
//
// spec: SPO-Xobjstore-IF-032
var ErrAuthorityLost = errors.New("this process is no longer the writer of its store")

// Clock gives the lease clock's time. It is the same method set as ports.Clock,
// declared here so that this port does not import the package that holds the
// secret buffers: any ports.Clock is a Clock.
type Clock interface {
	Now() time.Time
}

// Lease is the authority of one process to write one identity's store
// (ADR 0015 decision 5, "What the lease is"). The holder takes it before it loads
// anything, renews it while it serves, and gives it
// up at a planned stop. It does not fence: storage cannot make a write
// conditional on the lease, so the holder bounds every request by the end of
// its lease (RequestContext) and stops when that end passes without a confirmed
// renewal.
//
// A Lease value is used once: Acquire, then Renew until Release or a loss.
// Acquire after either returns ErrAuthorityLost. It is safe for concurrent use.
//
// The lease end is judged on the lease's own clock, which is monotonic in
// production (time.Now), never on a clock shared with another host. A
// confirmed renewal holds the lease from the moment it was SENT, for the
// lease's term (the duration minus the margin): a renewal whose answer comes
// after the end it was meant to extend is a loss, not a renewal.
//
// spec: SPO-Xobjstore-IF-031
type Lease interface {
	// Acquire takes the lease, waiting while another holder has it, until ctx
	// ends (its error is returned, wrapped, and the lease is not held). A lease
	// that its holder released is taken at once. One whose holder stopped
	// renewing is taken only after it was seen unchanged for the duration plus
	// the margin; Acquire then waits the drain period (longer than the bound of
	// any request of the old holder) before it returns, so nothing is loaded
	// while a late request of the old holder may still land.
	Acquire(ctx context.Context) error
	// Renew extends the lease from the time the renewal is sent. It returns an
	// error wrapping ErrAuthorityLost, and closes Lost, when the lease is not
	// held: never acquired, released, taken by another holder, past its end, or
	// renewed only after its end. Any other error (storage did not answer) leaves
	// the lease as it was: it still ends at Until, and the holder tries again
	// while there is time.
	Renew(ctx context.Context) error
	// Release gives the lease up so that a taker need not wait. The holder calls
	// it only after every store request it sent has been answered; when one
	// timed out it lets the lease lapse instead. Lost is closed and Until is not
	// held afterwards. Releasing a lease that is lost is not an error.
	Release(ctx context.Context) error
	// Until is the end of the holder's authority on the lease's clock: every
	// store request ends no later (RequestContext). ok is false when the lease is
	// not held. A zero until with ok means the lease has no end (a single host,
	// whose stores' own locks keep one writer).
	Until() (until time.Time, ok bool)
	// Lost is closed when the holder learns that it lost the lease, by a
	// refused or late renewal, a theft the lease sees, or Release. A lease end
	// that passes without a confirmed renewal is a loss whether or not Lost has
	// been closed: the holder compares Until with its clock.
	Lost() <-chan struct{}
}

// LeaseTerm is implemented by a lease that reports its term: how long a
// confirmed renewal holds it from its sending (the duration minus the margin),
// zero for a lease without an end. The holder sizes its renewals from it (a
// quarter of the term) and never from the time left at Acquire, which a renewal
// that failed after a drain makes short. Every lease with an end in this
// module implements it; leaseporttest.RunLease checks it. It is a separate
// interface so that a Lease written before it still compiles.
//
// spec: SPO-Xobjstore-IF-031
type LeaseTerm interface {
	Term() time.Duration
}

// LeaseLoser is implemented by a lease that the holder can end on its own
// side: Lose makes Until not held and closes Lost for good, so that a renewal
// still in flight (one the holder abandoned) cannot extend the lease, and
// RequestContext refuses from then on. It sends nothing. The holder calls it
// when it declares the loss itself (its guard before the lease end passed).
//
// spec: SPO-Xobjstore-IF-031
type LeaseLoser interface {
	Lose()
}

// TermOf is l's term (LeaseTerm), or zero when l does not report one.
func TermOf(l Lease) time.Duration {
	if t, ok := l.(LeaseTerm); ok {
		return t.Term()
	}
	return 0
}

// Lose ends l on the holder's side (LeaseLoser) and reports whether l could
// be told; a lease without Lose is left to its own end.
func Lose(l Lease) bool {
	if lo, ok := l.(LeaseLoser); ok {
		lo.Lose()
		return true
	}
	return false
}

// RequestContext is the context of one store request under l: ctx with a
// deadline at the earlier of max from now and the lease end, now being the
// lease's clock. It returns an error wrapping ErrAuthorityLost when the lease is
// not held or its end has passed, and no request may be sent. max must be
// positive. The deadline is set as a duration, so a clock that is not the
// process's (a test's) still gives the right bound. The caller does not retry a
// request past this deadline (ADR 0015 decision 5, "Request deadlines").
func RequestContext(ctx context.Context, l Lease, now time.Time, max time.Duration) (context.Context, context.CancelFunc, error) {
	until, ok := l.Until()
	if !ok {
		return nil, nil, fmt.Errorf("%w: the lease is not held", ErrAuthorityLost)
	}
	select {
	case <-l.Lost():
		return nil, nil, fmt.Errorf("%w: the lease was lost", ErrAuthorityLost)
	default:
	}
	d := max
	if !until.IsZero() {
		left := until.Sub(now)
		if left <= 0 {
			return nil, nil, fmt.Errorf("%w: the lease ended %v ago", ErrAuthorityLost, -left)
		}
		d = min(d, left)
	}
	c, cancel := context.WithTimeout(ctx, d)
	return c, cancel, nil
}
