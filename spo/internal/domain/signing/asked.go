package signing

import (
	"iter"
	"slices"
	"time"
)

// SlotRequest is what the coordinator knows of the request for one slot of a session.
// Ids and fingerprints are kept in hex, as they are stored.
type SlotRequest struct {
	LastRequest string `json:"lastRequest,omitempty"` // message id of the request last sent
	RequestedAt int64  `json:"requestedAt,omitempty"`
	Expires     int64  `json:"expires,omitempty"`
	To          string `json:"to,omitempty"`      // fingerprint the request was sealed to
	Refusal     string `json:"refusal,omitempty"` // the signer's last refusal, as text
	// Answered is the message id of the response or refusal accepted for
	// the slot. The same envelope arriving again (the signer answers a
	// re-sent request with its stored response) is acknowledged, not refused
	// as a replay (SPO-Xparty-INV-017).
	Answered string `json:"answered,omitempty"`
	// UncheckedAt: the signer's device said that the request arrived and that it
	// could not look at the chain to check it (SPO-Xparty-INV-201). Not an answer.
	UncheckedAt int64 `json:"uncheckedAt,omitempty"`
	// WithdrawnFrom holds the fingerprints of the parties whose request for the
	// slot was taken back: an answer of theirs is late, not an impersonation.
	WithdrawnFrom []string `json:"withdrawnFrom,omitempty"`
}

// WaitsFor reports that a request sealed to that party was sent and has not expired.
func (r SlotRequest) WaitsFor(to string, now time.Time) bool {
	return r.LastRequest != "" && r.To == to && r.Expires > now.Unix()
}

// AskedSession is one session as the coordinator remembers it while signers are asked:
// it outlives the session itself, so that a late answer is known for what it is.
type AskedSession struct {
	ID     string              `json:"id"` // the wire id
	Ref    Ref                 `json:"ref"`
	Slots  map[int]SlotRequest `json:"slots,omitempty"`
	Closed string              `json:"closed,omitempty"` // outcome announced to the signers
	// Body is the transaction id (the body hash) of the session when it
	// was first requested: what a "submitted" notice names, and how a sweep
	// tells a submission from a discard once the session is gone.
	Body string `json:"body,omitempty"`
}

// Asked is the coordinator's record of the sessions it asked signers for.
type Asked struct {
	Collections []AskedSession `json:"collections"`
}

// Find is the session with that wire id, or nil.
func (a *Asked) Find(id string) *AskedSession {
	for i := range a.Collections {
		if a.Collections[i].ID == id {
			return &a.Collections[i]
		}
	}
	return nil
}

// Track adds a session if it is not there and returns it.
func (a *Asked) Track(id string, ref Ref) *AskedSession {
	if s := a.Find(id); s != nil {
		return s
	}
	a.Collections = append(a.Collections, AskedSession{ID: id, Ref: ref})
	return &a.Collections[len(a.Collections)-1]
}

// Open yields the sessions whose end was not announced, in the order they were asked.
func (a *Asked) Open() iter.Seq[*AskedSession] {
	return func(yield func(*AskedSession) bool) {
		for i := range a.Collections {
			if s := &a.Collections[i]; s.Closed == "" && !yield(s) {
				return
			}
		}
	}
}

// IsAnswer reports whether id is the message id of an accepted response or
// refusal of any slot.
func (a *Asked) IsAnswer(id string) bool {
	for _, s := range a.Collections {
		for _, r := range s.Slots {
			if r.Answered == id {
				return true
			}
		}
	}
	return false
}

// AnsweredBy reports whether id is the accepted answer of that very slot.
func (a *Asked) AnsweredBy(session string, slot int, id string) bool {
	s := a.Find(session)
	return s != nil && s.Slots[slot].Answered == id
}

func (s *AskedSession) set(slot int, r SlotRequest) {
	if s.Slots == nil {
		s.Slots = map[int]SlotRequest{}
	}
	s.Slots[slot] = r
}

// order is the slots that have a record, from the first.
func (s *AskedSession) order() []int {
	out := make([]int, 0, len(s.Slots))
	for i := range s.Slots {
		out = append(out, i)
	}
	slices.Sort(out)
	return out
}

// Ask records the request that was sealed to a party for a slot. It replaces the one
// before it; the party is no longer one the request was taken back from.
func (s *AskedSession) Ask(slot int, request, to string, now, expires time.Time) {
	past := slices.DeleteFunc(slices.Clone(s.Slots[slot].WithdrawnFrom), func(f string) bool { return f == to })
	s.set(slot, SlotRequest{LastRequest: request, RequestedAt: now.Unix(), Expires: expires.Unix(), To: to, WithdrawnFrom: past})
}

// TakeBack ends the request for a slot that is given to another party, next, or to
// nobody, and returns what was asked before. The party that was asked is remembered.
//
// spec: SPO-Xparty-INV-203
func (s *AskedSession) TakeBack(slot int, next string) SlotRequest {
	was := s.Slots[slot]
	past := slices.DeleteFunc(slices.Clone(was.WithdrawnFrom), func(f string) bool { return f == next })
	if was.To != "" && !slices.Contains(past, was.To) {
		past = append(past, was.To)
	}
	s.set(slot, SlotRequest{WithdrawnFrom: past})
	return was
}

// Forget makes the record of a slot say that nobody is asked, because the request that
// was sealed to a party is removed. It does nothing for a slot that has its answer.
func (s *AskedSession) Forget(slot int, to string) bool {
	was := s.Slots[slot]
	if was.Answered != "" {
		return false
	}
	past := slices.Clone(was.WithdrawnFrom)
	if !slices.Contains(past, to) {
		past = append(past, to)
	}
	s.set(slot, SlotRequest{WithdrawnFrom: past})
	return true
}

// Accept records the message that answered a slot with a signature.
func (s *AskedSession) Accept(slot int, answer string) {
	r := s.Slots[slot]
	r.Answered, r.UncheckedAt = answer, 0
	s.set(slot, r)
}

// Refused records the message that answered a slot with a refusal, and its reason.
func (s *AskedSession) Refused(slot int, answer, reason string) {
	r := s.Slots[slot]
	r.Refusal, r.Answered, r.UncheckedAt = reason, answer, 0
	s.set(slot, r)
}

// NotChecked records that the signer has the request and could not check it. A notice
// that comes after the answer says nothing any more, and nothing is recorded.
//
// spec: SPO-Xparty-INV-201
func (s *AskedSession) NotChecked(slot int, now time.Time) bool {
	r := s.Slots[slot]
	if r.Answered != "" {
		return false
	}
	r.UncheckedAt = now.Unix()
	s.set(slot, r)
	return true
}

// Void removes the requests sealed to a party, or every one for nil, and returns
// their slots: no answer to them is accepted any more (SPO-Xparty-PRE-005).
//
// spec: SPO-Xparty-INV-033
func (s *AskedSession) Void(to *string) []int {
	var out []int
	for _, i := range s.order() {
		r := s.Slots[i]
		if to == nil && (r.To != "" || r.LastRequest != "") || to != nil && r.To == *to {
			s.set(i, SlotRequest{})
			out = append(out, i)
		}
	}
	return out
}

// TookBackFrom reports that the request for a slot was taken back from that party.
func (s *AskedSession) TookBackFrom(slot int, who string) bool {
	return slices.Contains(s.Slots[slot].WithdrawnFrom, who)
}

// AskedOf reports that the last request for a slot was sealed to that party.
func (s *AskedSession) AskedOf(slot int, who string) bool {
	r := s.Slots[slot]
	return r.LastRequest != "" && r.To == who
}

// Recipients are the parties with a request, each once, in the order of the slots.
func (s *AskedSession) Recipients() []string {
	var out []string
	for _, i := range s.order() {
		if to := s.Slots[i].To; to != "" && !slices.Contains(out, to) {
			out = append(out, to)
		}
	}
	return out
}

// FirstAsked is the time of the earliest request that is recorded, 0 for none.
func (s *AskedSession) FirstAsked() int64 {
	first := int64(0)
	for _, r := range s.Slots {
		if r.RequestedAt != 0 && (first == 0 || r.RequestedAt < first) {
			first = r.RequestedAt
		}
	}
	return first
}

// Close records the outcome that is announced. The first one stays.
func (s *AskedSession) Close(outcome string) {
	if s.Closed == "" {
		s.Closed = outcome
	}
}
