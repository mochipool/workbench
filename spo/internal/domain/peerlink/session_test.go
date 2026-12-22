package peerlink

import (
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

var (
	lo = party.Fingerprint{1}
	hi = party.Fingerprint{2}
	t0 = time.Unix(1_800_000_000, 0)
)

// Whatever the order in which two crossing connections reach each side, both
// sides end with the connection the primary dialled.
//
// spec: SPO-Xpeerlink-INV-202
func TestCrossingConnectionsConvergeOnOne(t *testing.T) {
	const byLo, byHi = ConnID(1), ConnID(2)
	dialler := map[ConnID]party.Fingerprint{byLo: lo, byHi: hi}
	for _, orderLo := range [][]ConnID{{byLo, byHi}, {byHi, byLo}} {
		for _, orderHi := range [][]ConnID{{byLo, byHi}, {byHi, byLo}} {
			a, b := New(lo, hi, true, DefaultTiming, t0), New(hi, lo, true, DefaultTiming, t0)
			for i := range 2 {
				a.Offer(orderLo[i], dialler[orderLo[i]], t0)
				b.Offer(orderHi[i], dialler[orderHi[i]], t0)
			}
			ca, oka := a.Online()
			cb, okb := b.Online()
			if !oka || !okb || ca != byLo || cb != byLo {
				t.Errorf("orders %v and %v: %v %v, want the primary's on both", orderLo, orderHi, ca, cb)
			}
		}
	}
}

// spec: SPO-Xpeerlink-INV-202
func TestANewerConnectionOfTheSameDiallerWins(t *testing.T) {
	s := New(lo, hi, true, DefaultTiming, t0)
	s.Offer(1, hi, t0)
	take, old, had := s.Offer(2, hi, t0)
	if !take || !had || old != 1 {
		t.Fatal(take, old, had)
	}
	if s.Ended(1, "displaced", t0) {
		t.Fatal("the end of the displaced connection took the peer offline")
	}
	if !s.Ended(2, "gone", t0) || s.State().Online || s.State().Why != "gone" {
		t.Fatalf("%+v", s.State())
	}
}

// The primary dials at once, the other side after the grace period, and a side
// without an address never.
//
// spec: SPO-Xpeerlink-INV-201
func TestWhoDialsAndWhen(t *testing.T) {
	if at, ok := New(lo, hi, true, DefaultTiming, t0).DialAt(); !ok || !at.Equal(t0) {
		t.Error("the primary does not dial at once")
	}
	s := New(hi, lo, true, DefaultTiming, t0)
	if at, ok := s.DialAt(); !ok || !at.Equal(t0.Add(DefaultTiming.Grace)) {
		t.Error("the other side does not wait the grace period")
	}
	s.Hurry(t0)
	if at, _ := s.DialAt(); !at.Equal(t0) {
		t.Error("hurried, and still waiting")
	}
	if _, ok := New(lo, hi, false, DefaultTiming, t0).DialAt(); ok {
		t.Error("a side with no address dials")
	}
	s.Offer(1, lo, t0)
	if _, ok := s.DialAt(); ok {
		t.Error("an online peer is dialled")
	}
}

// Failed dials, and connections that die young, back off to the cap; a
// connection that lasted resets it.
//
// spec: SPO-Xpeerlink-INV-201
func TestBackoff(t *testing.T) {
	s := New(lo, hi, true, DefaultTiming, t0)
	now := t0
	wait := func() time.Duration { at, _ := s.DialAt(); return at.Sub(now) }
	for _, want := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
		s.DialFailed("no", now)
		if got := wait(); got != want*time.Second {
			t.Fatalf("wait %v, want %v s", got, int(want))
		}
	}
	for range 100 {
		s.DialFailed("no", now)
	}
	if wait() != DefaultTiming.BackoffMax {
		t.Fatal(wait())
	}
	s.Offer(1, lo, now)
	s.Ended(1, "reset", now)
	if wait() != DefaultTiming.BackoffMax {
		t.Fatal("a connection that died at once reset the backoff")
	}
	s.Offer(2, lo, now)
	now = now.Add(time.Minute)
	s.Ended(2, "reset", now)
	if wait() != DefaultTiming.BackoffBase {
		t.Fatal("a connection that lasted did not reset the backoff")
	}
}
