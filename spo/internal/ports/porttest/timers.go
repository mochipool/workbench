package porttest

import (
	"slices"
	"sync"
	"time"

	"github.com/mochipool/workbench/spo/internal/ports"
)

// RealTimers is ports.Timers with the runtime's timers, for a test of an adapter
// that waits for real.
type RealTimers struct{}

var _ ports.Timers = RealTimers{}

// Mono, NewTimer and NewTicker implement ports.Timers.
func (RealTimers) Mono() time.Time { return time.Now() }

func (RealTimers) NewTimer(d time.Duration) ports.Timer {
	t := time.NewTimer(d)
	return realTimer{t.C, func() { t.Stop() }}
}

func (RealTimers) NewTicker(d time.Duration) ports.Timer {
	t := time.NewTicker(d)
	return realTimer{t.C, t.Stop}
}

type realTimer struct {
	c    <-chan time.Time
	stop func()
}

func (t realTimer) C() <-chan time.Time { return t.c }
func (t realTimer) Stop()               { t.stop() }

// ManualTimers is a ports.Timers whose time moves only by Advance: a test of a
// minute takes no time, and nothing in it depends on how busy the computer is.
type ManualTimers struct {
	mu  sync.Mutex
	at  time.Time
	run []*manualTimer
}

var _ ports.Timers = (*ManualTimers)(nil)

// NewManualTimers starts at a reading that has nothing to do with the date.
func NewManualTimers() *ManualTimers { return &ManualTimers{at: time.Unix(1_000_000, 0)} }

type manualTimer struct {
	of    *ManualTimers
	c     chan time.Time
	due   time.Time
	every time.Duration // 0: once
}

func (t *manualTimer) C() <-chan time.Time { return t.c }

func (t *manualTimer) Stop() {
	t.of.mu.Lock()
	defer t.of.mu.Unlock()
	t.of.run = slices.DeleteFunc(t.of.run, func(x *manualTimer) bool { return x == t })
}

func (m *ManualTimers) add(d, every time.Duration) ports.Timer {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := &manualTimer{of: m, c: make(chan time.Time, 1), due: m.at.Add(d), every: every}
	if d <= 0 {
		t.c <- m.at
		return t
	}
	m.run = append(m.run, t)
	return t
}

// Mono implements ports.Timers.
func (m *ManualTimers) Mono() time.Time { m.mu.Lock(); defer m.mu.Unlock(); return m.at }

// NewTimer implements ports.Timers.
func (m *ManualTimers) NewTimer(d time.Duration) ports.Timer { return m.add(d, 0) }

// NewTicker implements ports.Timers.
func (m *ManualTimers) NewTicker(d time.Duration) ports.Timer {
	if d <= 0 {
		panic("a ticker without an interval")
	}
	return m.add(d, d)
}

// Running is how many timers and tickers somebody may wait for.
func (m *ManualTimers) Running() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.run) }

// Advance moves the time and fires what falls due, in the order of the due times.
// As with the runtime's, a tick nobody took is dropped.
func (m *ManualTimers) Advance(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	end := m.at.Add(d)
	for {
		var next *manualTimer
		for _, t := range m.run {
			if !t.due.After(end) && (next == nil || t.due.Before(next.due)) {
				next = t
			}
		}
		if next == nil {
			m.at = end
			return
		}
		m.at = next.due
		select {
		case next.c <- m.at:
		default:
		}
		if next.every > 0 {
			next.due = next.due.Add(next.every)
		} else {
			m.run = slices.DeleteFunc(m.run, func(x *manualTimer) bool { return x == next })
		}
	}
}
