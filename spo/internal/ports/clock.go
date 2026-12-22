package ports

import "time"

// Clock gives the wall-clock time. Tests use a fixed clock.
type Clock interface {
	Now() time.Time
}

// ClockFunc is a function as a Clock.
type ClockFunc func() time.Time

// Now implements Clock.
func (f ClockFunc) Now() time.Time { return f() }

// Timers is this process's own clock: it measures how long something lasts, and
// wakes who waits. Nobody can set it, so a computer whose wall clock is corrected
// neither ends a wait early nor keeps a lease too long. It is a port beside Clock
// because few use cases wait, and the time they put on a record is Clock's.
type Timers interface {
	// Mono is a reading to be compared with other readings of it only: it is not
	// the date, and means nothing on another computer or after a restart.
	Mono() time.Time
	// NewTimer sends once, after d. NewTicker sends every d (which is more than
	// zero), and drops what a slow receiver did not take.
	NewTimer(d time.Duration) Timer
	NewTicker(d time.Duration) Timer
}

// Timer is what Timers gives. Stop ends it; it does not close C.
type Timer interface {
	C() <-chan time.Time
	Stop()
}

// IDSource makes ids nobody can guess and no two computers make twice.
type IDSource interface {
	NewID() ([16]byte, error)
}
