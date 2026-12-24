// Package mail holds the rules of the mail between two enrolled parties
// (ADR 0016 decision 3; spec/extensions/Xmail.md): what state an envelope of the
// outbox is in and the exact words an operator reads for it, how long an
// envelope may wait, when a failed delivery is tried again, and what an inbox
// entry is. It is pure: no I/O, no clock of its own and no key.
//
// The words are chosen so that none says more than this device knows. Only an
// acknowledgement of the recipient's device makes an item "delivered".
package mail

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// State is where an envelope of the outbox stands.
type State string

// The states.
const (
	// Waiting: this device holds it, and no device of the recipient has said it
	// has it.
	Waiting State = "waiting"
	// Sent: written to a connection of the older transport, which has no
	// acknowledgement.
	Sent State = "sent"
	// Written: written to a file for somebody to carry.
	Written State = "written"
	// Delivered: the recipient's device acknowledged it, or its answer arrived.
	Delivered State = "delivered"
	// Declined: the recipient's operator, or a check on their device, answered no.
	Declined State = "declined"
	// Withdrawn: what it was about ended before it was delivered (the collection
	// was closed). It is not sent.
	Withdrawn State = "withdrawn"
	// Expired: its time ran out before it was delivered. It is never sent.
	Expired State = "expired"
)

// Done reports a state in which nothing more is sent.
func (s State) Done() bool {
	return s == Delivered || s == Written || s == Declined || s == Withdrawn || s == Expired
}

// Limits.
const (
	// DefaultTTL is how long an envelope waits when the sender names no time; it
	// is the most party.CheckWindow lets any envelope live.
	DefaultTTL = party.MaxLifetime
	// MinTTL is the shortest time a sender may name.
	MinTTL = time.Minute
	// KeepDone is how long an item that is done stays listed, after its end.
	KeepDone = 30 * 24 * time.Hour
	// MaxDone bounds the items that are done, over all recipients; the oldest go
	// first. One that waits is never dropped for room.
	MaxDone = 256
	// MaxNotesPerPeer bounds the notes kept from one party. When all are unread a
	// further one is not taken: the sender's device keeps it.
	MaxNotesPerPeer = 100
	// MaxEntriesPerPeer bounds the other inbox entries of one party; the oldest go
	// first (what they are about has its own record).
	MaxEntriesPerPeer = 256
	// OnlineFresh is how long the record "online" is believed without news: a
	// session that ended without a goodbye leaves it behind.
	OnlineFresh = 15 * time.Minute
)

// ErrTTL: a time to live outside the limits.
var ErrTTL = errors.New("the time to live is out of range")

// MaxTTL is the longest an envelope of that type may wait for its recipient. A
// signing request is also never kept past its transaction's own time to live;
// the coordinator computes that.
//
// spec: SPO-Xmail-INV-001
func MaxTTL(t party.Type) time.Duration {
	if t == party.TypeSigningRequest {
		return party.MaxRequestLifetime
	}
	return party.MaxLifetime
}

// CheckTTL refuses a time to live that is too short to be useful or longer than
// MaxTTL.
func CheckTTL(t party.Type, ttl time.Duration) error {
	if ttl < MinTTL || ttl > MaxTTL(t) {
		return fmt.Errorf("%w: %s, want %s to %s", ErrTTL, ttl, MinTTL, MaxTTL(t))
	}
	return nil
}

// Retry waits.
const (
	RetryBase = 5 * time.Second
	RetryMax  = 5 * time.Minute
)

// RetryAfter is the wait after the nth failed delivery in a row (n from 1) to a
// peer that stays connected: 5 s, doubling to 5 min. A new connection starts
// again at once.
func RetryAfter(n int) time.Duration {
	d := RetryBase
	for i := 1; i < n && d < RetryMax; i++ {
		d *= 2
	}
	return min(d, RetryMax)
}

// Route is what this device knows of one peer's presence, kept across restarts.
type Route struct {
	// LastOnline is when a connection with the peer's device was last up. Zero:
	// never.
	LastOnline time.Time
	// Online: the peer was connected when the record was written.
	Online bool
}

// OnlineNow reports that a session of this workspace has the peer connected, as
// far as a recent record says.
func (r Route) OnlineNow(now time.Time) bool {
	return r.Online && now.Sub(r.LastOnline) < OnlineFresh
}

// Item is what the status of an outbox envelope depends on.
type Item struct {
	State State
	// At is when it reached a done state (or was sent, for Sent).
	At time.Time
	// Expires is the envelope's own expiry.
	Expires time.Time
	// FileOnly: the pool cold key rule keeps it off every network.
	FileOnly bool
	// SealedByOldIdentity: it announces this device's new identity, which a peer that
	// has not accepted it cannot connect to.
	SealedByOldIdentity bool
	// LastTry is when a delivery failed last, zero when none did.
	LastTry time.Time
	// Reason is why it was declined.
	Reason string
	// UncheckedAt: the recipient's device said then that it has the signing request
	// and could not look at the chain to check it. Zero: it said nothing.
	UncheckedAt time.Time
	// HeldAt is when a holder first said that it holds the item, zero when none
	// did; HeldBy are the local names of the holders that said so.
	HeldAt time.Time
	HeldBy []string
	// ByYou: this operator withdrew it. MayHave: a copy had left this device by then.
	ByYou   bool
	MayHave bool
	// Refused is the reason an older transport refused it, if one did.
	Refused string
}

// Clock is the one way a time is written in a status.
// A record of an earlier version has no time.
func Clock(t time.Time) string {
	if t.Unix() <= 0 {
		return "a time that was not recorded"
	}
	return t.UTC().Format("2006-01-02 15:04 MST")
}

// holders names the devices of the holders.
func (i Item) holders() string {
	if len(i.HeldBy) == 0 {
		return "another device"
	}
	return strings.Join(i.HeldBy, "'s device and ") + "'s device"
}

// Status is the sentence an operator reads for an item. name is the local name
// of the recipient and reason texts must be safe to print: the caller quotes
// what a peer chose.
//
// spec: SPO-Xmail-OUT-001, SPO-Xmail-OUT-003, SPO-Xparty-INV-201
func Status(i Item, name string, r Route, now time.Time) string {
	if !i.UncheckedAt.IsZero() && (i.State == Delivered || i.State == Sent || i.State == Waiting || i.State == Written) {
		return fmt.Sprintf("arrived on %s's device, not yet checked: at %s it could not look at the chain. It is kept there and checked again; nothing was refused", name, Clock(i.UncheckedAt))
	}
	switch i.State {
	case Delivered:
		return fmt.Sprintf("delivered to %s's device at %s", name, Clock(i.At))
	case Written:
		return fmt.Sprintf("written to a file at %s: this device cannot tell whether %s has it", Clock(i.At), name)
	case Sent:
		return fmt.Sprintf("sent to %s at %s, not acknowledged", name, Clock(i.At))
	case Declined:
		return fmt.Sprintf("declined by %s at %s: %s", name, Clock(i.At), i.Reason)
	case Withdrawn:
		if i.ByYou {
			switch {
			case !i.HeldAt.IsZero():
				return fmt.Sprintf("withdrawn by you at %s: it is not sent any more; the copy held by %s may still reach %s", Clock(i.At), i.holders(), name)
			case i.MayHave:
				return fmt.Sprintf("withdrawn by you at %s: it is not sent any more, but %s may have it already", Clock(i.At), name)
			}
			return fmt.Sprintf("withdrawn by you at %s: it was not sent to %s", Clock(i.At), name)
		}
		if !i.HeldAt.IsZero() {
			return fmt.Sprintf("withdrawn at %s: what it was about was closed; the copy held by %s may still have reached %s", Clock(i.At), i.holders(), name)
		}
		return fmt.Sprintf("withdrawn at %s: what it was about was closed or withdrawn, and no word came that %s has it", Clock(i.At), name)
	case Expired:
		if !i.HeldAt.IsZero() {
			return fmt.Sprintf("expired at %s: held by %s, and no word came that %s has it; it is not sent any more", Clock(i.Expires), i.holders(), name)
		}
		if !i.LastTry.IsZero() {
			return fmt.Sprintf("expired at %s: %s's device never acknowledged it, and it is not sent any more", Clock(i.Expires), name)
		}
		return fmt.Sprintf("expired at %s: it was not delivered to %s, and it is not sent any more", Clock(i.Expires), name)
	}
	switch {
	case i.FileOnly:
		return "waiting for a file: anything for a pool cold key never goes over a network (spo outbox export DIR)"
	case i.SealedByOldIdentity:
		return fmt.Sprintf("waiting for a file: %s knows this device by its old identity until it has this, so the peer link cannot carry it (spo outbox export DIR)", name)
	case i.Refused != "":
		return "waiting: a transport refused it: " + i.Refused
	case !i.HeldAt.IsZero() && !r.OnlineNow(now):
		return fmt.Sprintf("waiting: held by %s for %s since %s; no word yet that %s has it", i.holders(), name, Clock(i.HeldAt), name)
	case !i.LastTry.IsZero() && !i.LastTry.Before(r.LastOnline):
		return fmt.Sprintf("waiting: %s's device did not acknowledge it at %s; it is sent again", name, Clock(i.LastTry))
	case r.OnlineNow(now):
		return fmt.Sprintf("waiting: %s is online and it is sent next", name)
	case r.LastOnline.IsZero():
		return fmt.Sprintf("waiting: %s has not been online yet", name)
	}
	return fmt.Sprintf("waiting: %s has not been online since %s", name, Clock(r.LastOnline))
}

// Left is the remaining time of an item that waits, in words.
func Left(expires, now time.Time) string {
	d := expires.Sub(now)
	switch {
	case d < 0:
		return "expired"
	case d < time.Minute:
		return "less than a minute left"
	case d < time.Hour:
		return fmt.Sprintf("%d min left", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h left", int(d/time.Hour))
	}
	return fmt.Sprintf("%d days left", int(d/(24*time.Hour)))
}

// Entry is one thing that arrived in the inbox. What a type is about (a request,
// a rotation, a proof) has its own record; the entry says that it came.
type Entry struct {
	ID         party.MessageID
	From       party.Fingerprint
	Type       party.Type
	SentAt     time.Time // what the sender's clock said
	ReceivedAt time.Time
	Read       bool
	Text       string // the text of a note: the peer's, untrusted
	Detail     string // what this device did with it, in this program's words
}
