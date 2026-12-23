package party

import (
	"errors"
	"time"
)

// MaxReplayEntries caps the whole replay log. A full log refuses new messages and
// never forgets an id that has not expired. MaxReplayPerSender is one sender's
// share of it.
const MaxReplayEntries = 32768

var (
	// ErrReplay: the message id was already accepted (SPO-Xparty-INV-007).
	ErrReplay = errors.New("message id already accepted")
	// ErrReplayFull: the sender already has as many live entries as it may, or the
	// log is full; the message is refused rather than accepted unrecorded. Only
	// that sender is refused.
	ErrReplayFull = errors.New("replay log is full for that sender")
)

// AcceptedID is one accepted message: who sent it, its id, and until when it could
// come again. Sender is zero for an entry written before the log had senders; it
// counts in no sender's share.
type AcceptedID struct {
	Sender  Fingerprint
	ID      MessageID
	Expires int64 // unix seconds
}

// AcceptedIDs is the replay log: every message id that was accepted and could still
// be sent again. It stands beside Registry, not in it: it holds what parties sent,
// is stored as a record of its own, and changes with every envelope.
//
// spec: SPO-Xparty-INV-007, SPO-Xparty-INV-022
type AcceptedIDs struct{ entries []AcceptedID }

// NewAcceptedIDs is the log as stored, without what has expired by now: an id is
// kept until its expiry has passed. Nothing else is checked, so that a log written
// under other bounds loads.
func NewAcceptedIDs(stored []AcceptedID, now time.Time) *AcceptedIDs {
	a := &AcceptedIDs{}
	for _, e := range stored {
		if e.Expires >= now.Unix() {
			a.entries = append(a.entries, e)
		}
	}
	return a
}

// Entries lists the log in the order the messages were accepted.
func (a *AcceptedIDs) Entries() []AcceptedID { return append([]AcceptedID(nil), a.entries...) }

// Seen reports whether id was accepted already.
func (a *AcceptedIDs) Seen(id MessageID) bool {
	for _, e := range a.entries {
		if e.ID == id {
			return true
		}
	}
	return false
}

// Accept records the id of a message of sender until expires. ErrReplay: it was
// accepted before. ErrReplayFull: the sender has its whole share, or the log is
// full. A refusal changes nothing.
func (a *AcceptedIDs) Accept(sender Fingerprint, id MessageID, expires time.Time) error {
	own := 0
	for _, e := range a.entries {
		if e.ID == id {
			return ErrReplay
		}
		if e.Sender == sender {
			own++
		}
	}
	if own >= MaxReplayPerSender || len(a.entries) >= MaxReplayEntries {
		return ErrReplayFull
	}
	a.entries = append(a.entries, AcceptedID{Sender: sender, ID: id, Expires: expires.Unix()})
	return nil
}
