package session

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/porttest"
)

// Every wait of a session is by the process's own clock: here it is moved by hand,
// and the wall clock stands still.
func timed(h multisig.Handled) (*steps, *Session, *porttest.ManualTimers) {
	s, m := &steps{}, porttest.NewManualTimers()
	x := s.session(h, nil)
	x.Timers = m
	x.Clock = ports.ClockFunc(func() time.Time { return time.Unix(1_800_000_000, 0) })
	x.kick = make(chan struct{}, 1)
	x.peers, x.faults = map[party.Fingerprint]*peerState{}, map[string]time.Time{}
	return s, x, m
}

// spec: SPO-Xmail-SEC-020
func TestAShareComesBackWithTheTime(t *testing.T) {
	s, x, m := timed(multisig.Handled{Refused: true})
	offer := func() bool {
		s.did = nil
		x.take(context.Background(), s.delivery(1))
		return slices.Contains(s.did, "handled")
	}
	for i := range idleBurst {
		if !offer() {
			t.Fatalf("envelope %d was not read", i)
		}
	}
	if offer() {
		t.Fatal("over the share and read")
	}
	m.Advance(idleEvery - time.Second)
	if offer() {
		t.Error("the share came back too soon")
	}
	m.Advance(time.Second)
	if !offer() || offer() {
		t.Error("after the time of one envelope not exactly one more is read")
	}
}

func TestAFaultIsToldOncePerMinute(t *testing.T) {
	_, x, m := timed(multisig.Handled{})
	told := 0
	x.Event = func(Event) { told++ }
	down := errors.New("the relay is down")
	for range 3 {
		x.fault(down)
	}
	m.Advance(faultEvery - time.Nanosecond)
	x.fault(down)
	if told != 1 {
		t.Fatalf("told %d times within a minute", told)
	}
	m.Advance(time.Nanosecond)
	x.fault(down)
	x.fault(errors.New("another"))
	if told != 3 {
		t.Errorf("told %d times", told)
	}
}

// A peer is away, so that a holder gets its mail, when it was not connected for
// HoldAfter: since the session began, or since its connection ended.
//
// spec: SPO-Xmail-IF-042
func TestAPeerIsAwayAfterItsTime(t *testing.T) {
	_, x, m := timed(multisig.Handled{})
	x.HoldAfter, x.start = time.Hour, m.Mono()
	p := party.Fingerprint{1}
	m.Advance(time.Hour - time.Nanosecond)
	if x.away(p) {
		t.Error("away before its time")
	}
	m.Advance(time.Nanosecond)
	if !x.away(p) {
		t.Error("not away after an hour")
	}
	x.peers[p] = &peerState{session: 1}
	if x.away(p) || !x.online(p) {
		t.Error("connected, and away")
	}
	x.peers[p] = &peerState{gone: m.Mono()}
	m.Advance(time.Hour - time.Nanosecond)
	if x.away(p) {
		t.Error("away sooner than an hour after it left")
	}
	m.Advance(time.Nanosecond)
	if !x.away(p) {
		t.Error("not away an hour after it left")
	}
}
