// Package peerlink is the domain of the Peer link context (ADR 0016
// decision 4): the PeerSession aggregate, which decides for one pair of
// devices when to dial, which of two connections is kept, and what "online"
// means. It is pure: no clock, no I/O and no tunnel.
//
// A pair needs one connection and either side may open it. The side with the
// lower fingerprint is the pair's primary: it dials at once. The other side
// waits a grace period and then dials too, so a pair in which only one side
// holds the other's address, or only one side's dial gets through, still
// connects. When both succeed, both sides keep the same one (Prefers).
package peerlink

import (
	"bytes"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// Timing is the aggregate's times.
type Timing struct {
	// Grace is how long the side that is not the primary leaves the dialling to
	// the primary, from the start and after a connection ended.
	Grace time.Duration
	// BackoffBase is the wait after a first failed dial; it doubles up to
	// BackoffMax.
	BackoffBase, BackoffMax time.Duration
	// Settled is how long a connection must have lasted to count as a working
	// one: the end of a shorter one is a failure for the backoff.
	Settled time.Duration
}

// DefaultTiming is the times of the program.
var DefaultTiming = Timing{Grace: 10 * time.Second, BackoffBase: time.Second, BackoffMax: 30 * time.Second, Settled: 30 * time.Second}

// Primary is the device of the pair that dials first and whose connection is
// kept: the lower fingerprint. Both sides work it out alike with no exchange.
func Primary(a, b party.Fingerprint) party.Fingerprint {
	if bytes.Compare(a[:], b[:]) <= 0 {
		return a
	}
	return b
}

// Prefers reports whether a connection dialled by next replaces a live one
// dialled by held. Of two connections one device dialled, the newer wins: a
// device dials again only when it holds the earlier one for dead. Of two that
// crossed, the primary's wins, on both sides, whatever order they arrived in.
//
// spec: SPO-Xpeerlink-INV-202
func Prefers(a, b, held, next party.Fingerprint) bool {
	return held == next || next == Primary(a, b)
}

// ConnID names a connection within one process.
type ConnID uint64

// Session is the PeerSession aggregate: one peer as this device sees it. The
// zero value is not usable: New makes one. It is not safe for concurrent use.
type Session struct {
	self, peer party.Fingerprint
	canDial    bool
	t          Timing

	online   bool
	conn     ConnID
	dialler  party.Fingerprint
	since    time.Time // of the current state, online or offline
	failures int
	next     time.Time // the earliest next dial, when canDial
	why      string    // why the last dial failed or the last connection ended
}

// New is the session of a peer that is offline at now. canDial says whether this
// device holds an address of the peer.
func New(self, peer party.Fingerprint, canDial bool, t Timing, now time.Time) *Session {
	s := &Session{self: self, peer: peer, canDial: canDial, t: t, since: now, next: now}
	if !s.primary() {
		s.next = now.Add(t.Grace)
	}
	return s
}

func (s *Session) primary() bool { return Primary(s.self, s.peer) == s.self }

// Offer presents a connection that passed the handshake. take is whether it
// becomes the session's connection; replaced is the connection it displaced, if
// any (had).
//
// spec: SPO-Xpeerlink-INV-202
func (s *Session) Offer(id ConnID, dialler party.Fingerprint, now time.Time) (take bool, replaced ConnID, had bool) {
	if s.online && !Prefers(s.self, s.peer, s.dialler, dialler) {
		return false, 0, false
	}
	replaced, had = s.conn, s.online
	if !s.online {
		s.since = now
	}
	s.online, s.conn, s.dialler, s.why = true, id, dialler, ""
	return true, replaced, had
}

// Ended records that a connection is gone. It changes nothing, and reports
// false, for a connection that is not the session's: one that was displaced
// ends too, and must not take the peer offline.
func (s *Session) Ended(id ConnID, why string, now time.Time) bool {
	if !s.online || s.conn != id {
		return false
	}
	settled := now.Sub(s.since) >= s.t.Settled
	s.online, s.since, s.why = false, now, why
	if settled {
		s.failures = 0
	}
	s.wait(now)
	return true
}

// DialFailed records a dial that did not become a connection.
func (s *Session) DialFailed(why string, now time.Time) {
	if s.online {
		return // the peer's own dial got through meanwhile
	}
	s.why = why
	s.wait(now)
}

func (s *Session) wait(now time.Time) {
	d := s.t.BackoffMax
	if s.failures < 16 {
		d = min(s.t.BackoffBase<<s.failures, s.t.BackoffMax)
	}
	s.failures++
	if !s.primary() {
		d = max(d, s.t.Grace)
	}
	s.next = now.Add(d)
}

// Hurry makes the next dial due now: the operator asked for the peer.
func (s *Session) Hurry(now time.Time) {
	s.failures = 0
	if s.next.After(now) {
		s.next = now
	}
}

// DialAt is when this device dials the peer next; ok is false when it does not:
// the peer is online, or this device has no address of it.
func (s *Session) DialAt() (at time.Time, ok bool) {
	return s.next, s.canDial && !s.online
}

// SetCanDial says whether this device holds an address of the peer now.
func (s *Session) SetCanDial(can bool) { s.canDial = can }

// Online reports whether a connection is live, and which.
func (s *Session) Online() (ConnID, bool) { return s.conn, s.online }

// State is what is shown of the session.
type State struct {
	Online bool
	// Since is when the peer came online or went offline (at the start: when
	// this link started).
	Since time.Time
	// DialledByUs is who opened the live connection.
	DialledByUs bool
	// Why is the last failure while offline; it is for the operator.
	Why string
}

// State of the session.
func (s *Session) State() State {
	return State{Online: s.online, Since: s.since, DialledByUs: s.online && s.dialler == s.self, Why: s.why}
}
