// Package pool is the pool-operations bounded context: cold keys, KES
// rotation, operational certificates and pool registration.
package pool

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
)

// KesState is the KES rotation state of a pool: the number of the newest key
// generated and the number the next key must have. Generation and opcert
// issue alternate:
//
//	generate: current < next  ->  current == next
//	issue:    current == next ->  next = current + 1
type KesState struct {
	current, next       int
	hasCurrent, hasNext bool
}

// ErrKesKeyUnconsumed means the newest KES key has no operational
// certificate yet, so another key must not be generated.
var ErrKesKeyUnconsumed = errors.New("the newest KES key has not been used for an operational certificate yet")

// ErrBadCounter means a stored counter is not a non-negative decimal number.
var ErrBadCounter = errors.New("malformed KES counter")

// NewKesState builds the state from the stored counters. A nil argument
// means that counter has never been stored.
//
// spec: SPO-04c-IN-001, SPO-04c-IN-002
func NewKesState(current, next *int) KesState {
	var s KesState
	if current != nil {
		s.current, s.hasCurrent = *current, true
	}
	if next != nil {
		s.next, s.hasNext = *next, true
	}
	return s
}

// Current returns the newest generated key number, if any key exists.
func (s KesState) Current() (int, bool) { return s.current, s.hasCurrent }

// NextNumber returns the number the next key must have. When no next counter
// is stored it is current + 1, or 0 for a pool with no key.
//
// spec: SPO-04c-OUT-001
func (s KesState) NextNumber() int {
	switch {
	case s.hasNext:
		return s.next
	case s.hasCurrent:
		return s.current + 1
	default:
		return 0
	}
}

// Generate records that the next key has been generated and returns its
// number. It refuses when the newest key is still unconsumed.
//
// spec: SPO-04c-PRE-001, SPO-04c-OUT-003
func (s KesState) Generate() (KesState, int, error) {
	n := s.NextNumber()
	if s.hasCurrent && s.current == n {
		return s, 0, ErrKesKeyUnconsumed
	}
	s.current, s.hasCurrent = n, true
	s.next, s.hasNext = n, true
	return s, n, nil
}

// ErrKesCountersMissing means a KES counter file is absent, so no key has
// been generated yet.
var ErrKesCountersMissing = errors.New("the KES counters are missing: generate a KES key first")

// ErrNoKesKeyWaiting means the newest KES key already has an operational
// certificate (or the counters disagree), so there is nothing to issue.
var ErrNoKesKeyWaiting = errors.New("no unused KES key: the KES counters differ")

// Issue records that the waiting KES key received an operational
// certificate and returns its number. It requires current == next and
// leaves next = current + 1, so the next key may be generated.
//
// spec: SPO-04d-PRE-003, SPO-04d-PRE-004, SPO-04d-OUT-003, SPO-04d-INV-008
func (s KesState) Issue() (KesState, int, error) {
	if !s.hasCurrent || !s.hasNext {
		return s, 0, ErrKesCountersMissing
	}
	if s.current != s.next {
		return s, 0, fmt.Errorf("%w (current %03d, next %03d)", ErrNoKesKeyWaiting, s.current, s.next)
	}
	n := s.current
	s.next = n + 1
	return s, n, nil
}

// IssueElsewhere records that a KES key made outside the workspace (by a KES
// agent, which gives out the verification key only) received an operational
// certificate. The key takes the next number that no key has, so the counters
// stay as after Generate and Issue. A key that waits for its certificate is
// passed over: its number is returned, and it never gets one.
//
// spec: SPO-Xcustody-IF-020
func (s KesState) IssueElsewhere() (next KesState, number int, passedOver *int) {
	n := s.NextNumber()
	if s.hasCurrent && s.current >= n {
		waiting := s.current
		n, passedOver = s.current+1, &waiting
	}
	s.current, s.hasCurrent = n, true
	s.next, s.hasNext = n+1, true
	return s, n, passedOver
}

// FormatCounter renders a counter as upstream stores it: decimal,
// zero-padded to three digits, wider when needed, with a newline.
//
// spec: SPO-04c-INV-001
func FormatCounter(n int) []byte { return []byte(fmt.Sprintf("%03d\n", n)) }

// ParseCounter reads a stored counter as base 10, leading zeros included.
//
// spec: SPO-04c-IN-001
func ParseCounter(b []byte) (int, error) {
	t := bytes.TrimSpace(b)
	if len(t) == 0 || len(t) > 9 {
		return 0, ErrBadCounter
	}
	for _, c := range t {
		if c < '0' || c > '9' {
			return 0, ErrBadCounter
		}
	}
	n, err := strconv.Atoi(string(t))
	if err != nil {
		return 0, ErrBadCounter
	}
	return n, nil
}
