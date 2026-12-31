// Package uidesk is what the command tree tells an interactive driver of the
// workspace that is open in this process: who can be reached, what arrived, what
// waits to go out. It is the live counterpart of uihint: plain texts, times and
// the commands that act on a line, and nothing that reaches the workspace. A
// driver that holds a View can show it and can run a Command; it cannot approve,
// send or change anything with it.
//
// Texts that came from a peer are in it as data. The command tree has cleaned
// and cut them; a driver cleans again what it draws.
package uidesk

import (
	"context"
	"errors"
	"image"
	"time"
)

var (
	// ErrClosed: no session holds the workspace open in this process, so there is
	// nothing to show.
	ErrClosed = errors.New("no session is open in this window")
	// ErrElsewhere: another program runs the peer link of this workspace.
	ErrElsewhere = errors.New("the session of this workspace runs in another program")
	// ErrStuck: a tunnel did not stop. The program must report a failure and end;
	// it must not start another session.
	ErrStuck = errors.New("the tunnel of the session did not stop")
)

// Command is a command of the tree: its path, and its arguments and flags as they
// are typed after it.
type Command struct {
	Path []string
	Args []string
	// Flags are "--name=value" words that go before Args.
	Flags []string
}

// Peer is one enrolled party.
type Peer struct {
	ID     string
	Name   string
	Online bool
	// LastSeen is when a connection was last up, zero for never.
	LastSeen time.Time
	// Reach says why there can be no connection, "" when there can.
	Reach  string
	Proof  string
	Wallet string
	// Handle is what an explicit lookup of this program run found, "" when nobody
	// asked: showing a list never asks a provider about a peer's address.
	Handle      string
	Fingerprint string
	// Show asks nobody. Lookup is Show with the handle, which asks the chain provider
	// about the peer's address: a driver runs it only when the operator asks for it.
	Show, Lookup, Write *Command
	// Card draws the peer's card, without its QR code, as many points wide as given,
	// from what the workspace held when the view was read. Nil when this build draws
	// none.
	Card func(width int) (image.Image, error)
	// Challenge asks the peer to prove its wallet; Revoke shuts the peer out. Both
	// are opened as forms.
	Challenge, Revoke *Command
}

// Msg is one line of the conversation with a peer: a text message either way, or
// another thing that went or came, in words.
type Msg struct {
	ID   string // of the envelope
	Peer string // Peer.ID
	Mine bool   // this device sent it
	At   time.Time
	// Text is the text of a message, "" for another kind of thing and for a sent
	// message whose text was not kept. Lines are separated by "\n".
	Text string
	// Title says what it is when there is no Text.
	Title string
	// State is one of the State words, for what this device sent; Status is the
	// whole sentence of `spo outbox`.
	State, Status string
	Unread        bool
	// Read marks a received message read. It is run only because the operator
	// opened the conversation.
	Read, Retry *Command
}

// The short states of a thing this device sent.
const (
	StateWaiting   = "waiting"
	StateHeld      = "held"
	StateDelivered = "delivered"
	StateExpired   = "expired"
	StateDeclined  = "declined"
	StateWithdrawn = "withdrawn"
	StateFile      = "in a file"
	StateSent      = "sent, not acknowledged"
)

// Kinds of an inbox item.
const (
	Request = "request" // a signing request that waits for a decision
	Decide  = "decide"  // another decision: a new identity, a wallet proof
	Note    = "note"    // a text message
	Other   = "other"   // what this device did with an envelope
)

// Item is one line of the inbox.
type Item struct {
	ID     string // never changes for one item, and is unique in a View
	Kind   string
	Peer   string
	Title  string
	At     time.Time // when it arrived, zero when that is not known
	Until  time.Time // when it can no longer be decided, zero for never
	Slot   uint64    // the slot a request's transaction is valid until, 0 for none
	Unread bool
	// Open shows it. Form: Open changes something and does not ask, so a driver
	// opens its form, filled in, and does not run it.
	Open Command
	Form bool
	// Approve and Refuse decide a Request. Approve shows the review and asks;
	// Refuse asks nothing, so a driver opens its form.
	Approve, Refuse *Command
	Reply, Delete   *Command
}

// NeedsAction reports that the item waits for the operator.
func (i Item) NeedsAction() bool { return i.Kind == Request || i.Kind == Decide }

// Out is one line of the outbox.
type Out struct {
	ID    string
	Peer  string
	What  string
	At    time.Time // when it was queued
	Until time.Time // when it expires; only while it waits
	Slot  uint64    // the slot a request's transaction is valid until, 0 for none
	// Waiting: it was not delivered, declined, withdrawn or given up.
	Waiting bool
	// Status is the sentence of `spo outbox`, word for word.
	Status string
	Retry  *Command
	Remove *Command
}

// View is the state of the open workspace.
type View struct {
	// Linked: this program runs the peer link. When it does not, the lists are
	// read from the workspace only.
	Linked bool
	Self   string
	// State says where the workspace is and whether it is open for writing.
	State  string
	Peers  []Peer
	Inbox  []Item // what needs a decision first, then the unread, then the rest
	Outbox []Out  // what waits first
	// Msgs are the conversations, oldest first.
	Msgs []Msg
	// InboxMore and OutboxMore count the lines that a list leaves out.
	InboxMore, OutboxMore int
	At                    time.Time
	// Glance is what spo status says that the lists do not: the KES keys of the
	// pools and the transactions that wait. Nil when it could not be read.
	Glance *Glance
	// Signing are the transactions that collect signatures, read anew in every view.
	Signing []Signing
}

// Signing is a transaction that collects signatures.
type Signing struct {
	Name, Title string
	Have, Need  int
	// Waiting names who has not signed, while a signature is needed.
	Waiting []string
	// Rows are the signatures, one line each, with a mark for those that are in.
	Rows  []string
	Until time.Time // when it can no longer be sent, zero when not known
	// Open shows it whole. It asks the chain provider for the time: a driver opens
	// its form.
	Open Command
}

// The severities of a KES key, from good to bad (spo status).
const (
	SeverityOK      = "ok"
	SeveritySoon    = "soon"
	SeverityUrgent  = "urgent"
	SeverityUnknown = "unknown" // never good: the end of the key cannot be stated
	SeverityExpired = "expired"
)

// Glance is the part of the overview of spo status that a driver shows beside the
// lists. It holds no mail: the lists carry that.
type Glance struct {
	// Pools are the KES rows, by name.
	Pools []PoolGlance
	// Worst is the worst severity of the pools, SeverityOK for none.
	Worst string
	// Pending counts the transactions that wait for confirmation; PendingOldest is
	// when the oldest was recorded, zero when none says. Settle applies the
	// confirmed ones (it asks the chain provider: a driver runs it only when the
	// operator asks).
	Pending       int
	PendingOldest time.Time
	Settle        *Command
	// Status is the command that shows the whole overview.
	Status Command
	// Held says what the workspace holds under each name, in the words of the package
	// workflow: that a record is there, never what is in it.
	Held map[string][]string
	// ReadAt is when the records were read; the severities are of At of the View.
	ReadAt time.Time
}

// PoolGlance is the KES row of one pool.
type PoolGlance struct {
	Name     string
	Severity string
	// Key is the KES key the newest certificate names, -1 for none known.
	Key int
	// ExpiresAt is when it can no longer sign, zero when not known; DaysLeft is the
	// whole days until then, rounded down (negative after). Stored: the time is the
	// date the record holds, not one computed from the genesis values.
	ExpiresAt time.Time
	DaysLeft  int
	Stored    bool
	// Why says why the severity is unknown, "" when it is not.
	Why string
	// Elsewhere: the signing key is not in this workspace (a KES agent holds it).
	// First is what the operator does there before Next, "" for nothing.
	Elsewhere bool
	First     string
	// Next moves the rotation on: the generation of the next KES key, or the
	// certificate of the one that waits. It changes the workspace: a driver opens
	// its form, filled in, and does not run it.
	Next *Command
}

// Counts are the numbers of a status line.
func (v View) Counts() (online, unread, decide, waiting int) {
	for _, p := range v.Peers {
		if p.Online {
			online++
		}
	}
	for _, i := range v.Inbox {
		if i.NeedsAction() {
			decide++
		} else if i.Unread {
			unread++
		}
	}
	for _, o := range v.Outbox {
		if o.Waiting {
			waiting++
		}
	}
	return
}

// What an operator can be doing for a peer.
const (
	DoingNothing = ""
	DoingWriting = "writing"
	DoingReading = "reading"
	DoingSigning = "signing"
)

// Doing is what an operator is doing for one peer, as their own program says it. It is
// a courtesy and no evidence: a signature is.
type Doing struct {
	What string
	// Peer is Peer.ID. For what this operator does to a request it is left empty: the
	// session knows whose request it is.
	Peer string
	// Request is the id of the signing request it is about, "" for DoingWriting.
	Request string
}

// Live is a Source that also passes on what the operators of a session are doing.
// Both calls return at once and touch neither the workspace nor the network.
type Live interface {
	Source
	// Tell says what this operator is doing, to the one peer it concerns.
	Tell(Doing)
	// Doing is what the peers say now, each about this device only.
	Doing() []Doing
}

// Keeper is a Source that keeps the credential of a workflow: the operator gives it
// once, and the further steps of the same workflow do not ask for it again.
type Keeper interface {
	Source
	// Step says that the command which starts now is a step of the workflow under way
	// (true), or that it has ended (false).
	Step(on bool)
	// Forget ends the workflow: the next step is asked for the credential anew.
	Forget()
}

// Source reads the View. It returns ErrClosed when nothing is open, opens
// nothing by itself, and asks nothing. It is safe for concurrent use.
type Source interface {
	View(ctx context.Context) (View, error)
}
