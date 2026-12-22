// Package systemclock is the clock and the random source of the operating system.
package systemclock

import (
	"crypto/rand"
	"time"

	"github.com/mochipool/workbench/spo/internal/ports"
)

// Clock reads the system time and makes the runtime's timers.
type Clock struct{}

var (
	_ ports.Clock  = Clock{}
	_ ports.Timers = Clock{}
)

// Now implements ports.Clock.
func (Clock) Now() time.Time { return time.Now() }

// Mono implements ports.Timers: the runtime keeps the monotonic reading in the
// value, and Sub uses it when both values have one.
func (Clock) Mono() time.Time { return time.Now() }

// NewTimer implements ports.Timers.
func (Clock) NewTimer(d time.Duration) ports.Timer { return timer{time.NewTimer(d)} }

// NewTicker implements ports.Timers.
func (Clock) NewTicker(d time.Duration) ports.Timer { return ticker{time.NewTicker(d)} }

type timer struct{ t *time.Timer }

func (t timer) C() <-chan time.Time { return t.t.C }
func (t timer) Stop()               { t.t.Stop() }

type ticker struct{ t *time.Ticker }

func (t ticker) C() <-chan time.Time { return t.t.C }
func (t ticker) Stop()               { t.t.Stop() }

// IDs implements ports.IDSource with the system's random source.
type IDs struct{}

var _ ports.IDSource = IDs{}

// NewID implements ports.IDSource.
func (IDs) NewID() (id [16]byte, err error) {
	_, err = rand.Read(id[:])
	return id, err
}
