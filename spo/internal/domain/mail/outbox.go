package mail

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// The outbox is an aggregate: Outbox is its root, and OutItem is what the root lets
// others read of one envelope. A caller names an envelope and says what happened; what
// that does to the envelope, whether it may be sent, given to a holder, taken out or
// forgotten, and what the audit log says of it is decided here. The items are not
// reachable from outside, so no other context can call one delivered.

// Out errors.
var (
	// ErrAmbiguous: the id prefix names more than one item.
	ErrAmbiguous = errors.New("more than one message starts with that id: type more of it")
	// ErrNoItem: no item of the outbox has that id.
	ErrNoItem = errors.New("no item of the outbox has that id")
	// ErrNotDue: the item is not to be sent any more: it was delivered, it ran out,
	// its recipient was revoked, or it must go by file.
	ErrNotDue = errors.New("the item is not waiting for the peer link any more")
	// ErrIdentityChanged: this machine's identity is not the one that sealed an
	// item being queued (an answer to a request, a refusal, an invitation): the
	// identity changed between loading its keys and queueing, so nothing was
	// queued and nothing was sent.
	ErrIdentityChanged = errors.New("this machine's party identity changed while the answer was being prepared; nothing was sent")
	// ErrKeepNotice: a notice that ends a request is not taken out.
	ErrKeepNotice = errors.New("that notice tells the peer that a request has ended, so that nobody signs for nothing: it stays until it is delivered or runs out")
	// ErrKeepRotation: an announcement of this device's new identity is not taken out.
	ErrKeepRotation = errors.New("that is the announcement of this device's new identity. It was signed with the old key, which is gone, and cannot be made again: it stays until it runs out")
	// ErrKeepHousekeeping: what this program sends by itself for a holder.
	ErrKeepHousekeeping = errors.New("this program sent that by itself for a holder of mail and would send it again. To end the holding: spo party hold deny, or withdraw")
	// ErrAnswerLeft: an answer to a signing request that may have left this device.
	ErrAnswerLeft = errors.New("that answer may have left this device already. A signature that left cannot be taken back: ask the coordinator to discard the transaction")
)

// Limits of the outbox beside those of mail.go.
const (
	// RefusedRetryAfter is how long an item that a transport refused is not offered
	// to a transport of the same kind again: the refusal may depend on the relay's
	// access list, which its administrator can change, so it is not for ever.
	RefusedRetryAfter = time.Hour
	// MaxHoldWordsPerPeer bounds the answers to one party that wait in the outbox, and
	// the receipts for one: what makes them is chosen by that party and a holder, and an
	// envelope that is refused leaves no trace in the replay log. Over it none is
	// queued. A holder's answer is asked for again; without a receipt the sender goes on
	// reading "held, no word yet", and never "delivered".
	MaxHoldWordsPerPeer = 64
)

// Subject is what an envelope is about, in words of the context that queued it, ""
// for nothing. The mail keeps it, compares it, and gives it back with what happened;
// it never reads it. Who made it can (for a signature, domain/signing).
type Subject string

// OutItem is a sealed envelope of the outbox. It is ciphertext: it reveals nothing a
// transport would not see anyway. The tags are those of the stored record; the form of
// earlier versions is known to the repository only. A copy is all that Outbox gives
// away.
type OutItem struct {
	ID   string `json:"id"`   // hex message id
	To   string `json:"to"`   // hex fingerprint of the recipient
	Type string `json:"type"` // message type
	// From is the hex fingerprint of the identity that sealed the envelope. An
	// item whose sealing identity is not this machine's current one is not sent,
	// except one that says SealedByOldIdentity.
	From    string  `json:"from,omitempty"`
	Subject Subject `json:"subject,omitempty"`

	// The rules of its way, given when it is queued and never changed afterwards.
	// NeverOverNetwork: only a file carries it (SPO-Xparty-PRE-004).
	NeverOverNetwork bool `json:"neverOverNetwork,omitempty"`
	// SealedByOldIdentity: the identity that this device replaced sealed it by design,
	// and it cannot be made again. Outbox.Announce alone sets it (SPO-Xparty-INV-038).
	SealedByOldIdentity bool `json:"sealedByOldIdentity,omitempty"`
	// AnswerSettles: over a connection without acknowledgement it stays waiting, and
	// goes out again, until its answer arrives (SPO-Xparty-INV-017).
	AnswerSettles bool `json:"answerSettles,omitempty"`

	Expires int64 `json:"expires"`
	// TTL is the slot a signing request's transaction is valid until.
	TTL      uint64 `json:"ttl,omitempty"`
	Envelope []byte `json:"envelope"`
	// Text is the text of a note this device wrote, so that the conversation can
	// show it: the envelope is sealed for the recipient alone.
	Text string `json:"text,omitempty"`
	// Padded is Envelope as holders are given it (party.HoldPadded), made once so
	// that every holder, and one asked again, has the same bytes.
	Padded []byte `json:"padded,omitempty"`
	// Sent: handed to a transport. Delivered: done, nothing more to send.
	// Over a file the two go together; over a network an item is Sent and
	// not Delivered until the answer it asks for arrives, if it says AnswerSettles.
	Sent      bool `json:"sent,omitempty"`
	Delivered bool `json:"delivered,omitempty"`
	// Refused is set when a transport refused the item for good
	// (SPO-Xparty-INV-040). The item stays unsent and is not offered to
	// a transport of the same kind again until RefusedRetryAfter has passed or
	// the operator asks (Outbox.RetryRefused); a transport of the other kind is
	// offered it at once.
	Refused *OutRefusal `json:"refused,omitempty"`

	// What the operator is told of the item (SPO-Xmail-OUT-001), unix seconds,
	// zero for never. QueuedAt: it entered the outbox. SentAt: an older transport
	// wrote it to a connection. WrittenAt: written to a file. AckedAt: the
	// recipient's device acknowledged it over the peer link, or its answer
	// arrived. LastTry: the peer link sent it and no acknowledgement came, Tries
	// times.
	QueuedAt  int64 `json:"queuedAt,omitempty"`
	SentAt    int64 `json:"sentAt,omitempty"`
	WrittenAt int64 `json:"writtenAt,omitempty"`
	AckedAt   int64 `json:"ackedAt,omitempty"`
	LastTry   int64 `json:"lastTry,omitempty"`
	Tries     int   `json:"tries,omitempty"`
	// Leaving counts the sends that began and are not known to have ended with
	// nothing sent (Outbox.Leave): a copy may be outside this device.
	Leaving int `json:"leaving,omitempty"`
	// WithdrawnAt: what it is about ended first. DeclinedAt: the
	// answer was a refusal, with its reason. Expired: its time ran out first.
	// ByOperator: the operator took it out (Outbox.Withdraw); LeftBefore: a copy may have
	// been outside this device by then.
	WithdrawnAt   int64  `json:"withdrawnAt,omitempty"`
	ByOperator    bool   `json:"byOperator,omitempty"`
	LeftBefore    bool   `json:"leftBefore,omitempty"`
	DeclinedAt    int64  `json:"declinedAt,omitempty"`
	DeclineReason string `json:"declineReason,omitempty"`
	Expired       bool   `json:"expired,omitempty"`
	// UncheckedAt: a signing request whose recipient's device said it could not
	// check it yet. Notice: this item is such a notice, not a refusal
	// (SPO-Xparty-INV-201).
	UncheckedAt int64 `json:"uncheckedAt,omitempty"`
	Notice      bool  `json:"notice,omitempty"`

	// Holders are the holder peers it was given to while its recipient was away
	// (SPO-Xmail-OUT-003). About is what an answer or a receipt of this device is
	// about, so that a later one replaces it.
	Holders []ItemHolder `json:"holders,omitempty"`
	About   string       `json:"about,omitempty"`
}

// OutRefusal records why and when a transport refused an item.
type OutRefusal struct {
	At     int64  `json:"at"`     // unix seconds
	Via    string `json:"via"`    // the transport kind that refused it: "network" or "file"
	Reason string `json:"reason"` // the transport's own text, cut to 200 bytes, control characters replaced
}

// ItemHolder is a holder that an outbox item was given to. HeldAt is when the
// holder's signed answer said that it holds it, zero while none did. Ended: it may
// not hold it any more, or has no room for it now. The copy it had may still have
// reached the recipient, so the record stays for what is said at the end.
type ItemHolder struct {
	Keeper  string `json:"holder"` // hex fingerprint
	AskedAt int64  `json:"askedAt,omitempty"`
	HeldAt  int64  `json:"heldAt,omitempty"`
	Ended   bool   `json:"ended,omitempty"`
}

func (h ItemHolder) holds() bool { return h.HeldAt != 0 && !h.Ended }

func hexFP(f party.Fingerprint) string { return hex.EncodeToString(f[:]) }

func fpOfHex(s string) (party.Fingerprint, error) {
	var f party.Fingerprint
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(f) {
		return f, fmt.Errorf("stored fingerprint %q", s)
	}
	copy(f[:], b)
	return f, nil
}

// ---- one item, to read ------------------------------------------------------------

// Recipient is the party the item is for.
func (o OutItem) Recipient() (party.Fingerprint, error) { return fpOfHex(o.To) }

// State is where the item stands now.
//
// spec: SPO-Xmail-OUT-001, SPO-Xmail-INV-002
func (o OutItem) State(now time.Time) State {
	switch {
	case o.DeclinedAt != 0:
		return Declined
	case o.AckedAt != 0:
		return Delivered
	case o.WithdrawnAt != 0:
		return Withdrawn
	case !o.Delivered && (o.Expired || o.Expires < now.Unix()):
		return Expired
	case o.WrittenAt != 0:
		return Written
	case o.Sent || o.Delivered:
		return Sent
	}
	return Waiting
}

// Mail is the item as Status describes it.
func (o OutItem) Mail(now time.Time) Item {
	at := func(sec int64) time.Time {
		if sec == 0 {
			return time.Time{}
		}
		return time.Unix(sec, 0).UTC()
	}
	i := Item{State: o.State(now), Expires: at(o.Expires), FileOnly: o.NeverOverNetwork, SealedByOldIdentity: o.SealedByOldIdentity, LastTry: at(o.LastTry), Reason: o.DeclineReason, UncheckedAt: at(o.UncheckedAt), HeldAt: at(o.heldAt(now)), ByYou: o.ByOperator, MayHave: o.LeftBefore}
	if o.Refused != nil {
		i.Refused = o.Refused.Reason
	}
	switch i.State {
	case Declined:
		i.At = at(o.DeclinedAt)
	case Delivered:
		i.At = at(o.AckedAt)
	case Withdrawn:
		i.At = at(o.WithdrawnAt)
	case Written:
		i.At = at(o.WrittenAt)
	case Sent:
		i.At = at(o.SentAt)
	}
	return i
}

// MayHaveLeft reports that a copy may be outside this device: at its recipient, with
// a holder, in a file or lost on the way.
func (o OutItem) MayHaveLeft() bool {
	return o.Sent || o.AckedAt != 0 || o.WrittenAt != 0 || o.LastTry != 0 || o.Leaving != 0 || len(o.Holders) > 0 || (o.Delivered && o.WithdrawnAt == 0)
}

// HeldBy lists the parties that said they hold, or for an item that is over held,
// the item.
func (o OutItem) HeldBy(now time.Time) (out []party.Fingerprint) {
	for _, h := range o.told(now) {
		if fp, err := fpOfHex(h.Keeper); err == nil {
			out = append(out, fp)
		}
	}
	return out
}

// told are the holders the status speaks of: those that hold a waiting item now,
// and for one that expired or was withdrawn all that ever did.
func (o OutItem) told(now time.Time) (out []ItemHolder) {
	for _, h := range o.Holders {
		if h.HeldAt != 0 && (!h.Ended || o.State(now) != Waiting) {
			out = append(out, h)
		}
	}
	return out
}

func (o OutItem) heldAt(now time.Time) (first int64) {
	for _, h := range o.told(now) {
		if first == 0 || h.HeldAt < first {
			first = h.HeldAt
		}
	}
	return first
}

// Open reports an item that a transport may still be given.
func (o OutItem) Open(now time.Time) bool {
	return !o.Delivered && !o.Expired && o.Expires >= now.Unix()
}

// AskHolder reports whether a holder may be asked to hold the item now: it has not
// said that it does, and was not asked a short while ago.
func (o OutItem) AskHolder(holder party.Fingerprint, now time.Time) bool {
	h := o.holder(holder)
	return h == nil || !h.holds() && now.Unix() >= h.AskedAt+int64(HoldAskAgain/time.Second)
}

func (o *OutItem) holder(fp party.Fingerprint) *ItemHolder {
	i := slices.IndexFunc(o.Holders, func(h ItemHolder) bool { return h.Keeper == hexFP(fp) })
	if i < 0 {
		return nil
	}
	return &o.Holders[i]
}

// MayCarry is every rule about the item itself for a holder. A holder is reached over a
// network, so what may never go over one is refused here and not left to the list of due
// items.
// unpadded: this device gives holders the envelopes at their own length.
//
// spec: SPO-Xmail-SEC-007
func (o OutItem) MayCarry(unpadded bool, now time.Time) bool {
	limit := party.MaxPaddedEnvelopeBytes
	if unpadded {
		limit = party.MaxHeldEnvelopeBytes
	}
	return !o.NeverOverNetwork && !o.SealedByOldIdentity && CanCarry(party.Type(o.Type)) && o.Open(now) &&
		len(o.Envelope) > 0 && len(o.Envelope) <= limit
}

// Marked reports an item of a type that the operator may take out while it waits, so
// that each send of it is recorded before it begins (Outbox.Leave). The others need no
// such record.
func (o OutItem) Marked() bool {
	t := party.Type(o.Type)
	return !Housekeeping(t) && !o.SealedByOldIdentity && !o.tellsTheEnd()
}

// removable says why the operator may not take the item out.
func (o OutItem) removable(now time.Time) error {
	switch t := party.Type(o.Type); {
	case Housekeeping(t):
		return ErrKeepHousekeeping
	case o.SealedByOldIdentity && o.Expires >= now.Unix():
		return ErrKeepRotation
	case o.tellsTheEnd() && o.Open(now):
		return ErrKeepNotice
	case (t == party.TypeSigningResponse || t == party.TypeSigningRefusal) && o.Open(now) && o.MayHaveLeft():
		return ErrAnswerLeft
	}
	return nil
}

func (o OutItem) copy() OutItem {
	o.Envelope, o.Padded, o.Holders = slices.Clone(o.Envelope), slices.Clone(o.Padded), slices.Clone(o.Holders)
	if o.Refused != nil {
		r := *o.Refused
		o.Refused = &r
	}
	return o
}

// ---- one item, changed by the root only -------------------------------------------

// endedAt is when the item reached a state in which nothing more is sent. An item
// of an earlier version has no such time: its expiry stands for it.
func (o OutItem) endedAt() int64 {
	if o.Expired {
		return o.Expires
	}
	if t := max(o.DeclinedAt, o.AckedAt, o.WithdrawnAt, o.WrittenAt, o.SentAt); t != 0 {
		return t
	}
	return o.Expires - int64(KeepDone/time.Second) // as earlier versions: until it expires
}

// reset makes the item wait again.
func (o *OutItem) reset() {
	o.Sent, o.Delivered = false, false
	o.SentAt, o.WrittenAt, o.AckedAt, o.WithdrawnAt, o.LastTry, o.Tries = 0, 0, 0, 0, 0, 0
	o.Holders, o.ByOperator, o.LeftBefore, o.Leaving = nil, false, false, 0
}

// acknowledge is the one place where an item becomes delivered by the word of its
// recipient's device.
func (o *OutItem) acknowledge(at int64) {
	o.Sent, o.Delivered, o.Expired, o.Refused, o.AckedAt = true, true, false, nil, at
}

// endHolder records that a holder does not hold the item any more.
func (o *OutItem) endHolder(ends func(party.Fingerprint) bool) (changed bool) {
	for i := range o.Holders {
		h := &o.Holders[i]
		if fp, err := fpOfHex(h.Keeper); !h.Ended && (err != nil || ends(fp)) {
			h.Ended, h.AskedAt, changed = true, 0, true
		}
	}
	return changed
}

// givenAs reports whether a holder was given the item as the envelope with that
// hash.
func (o OutItem) givenAs(hash [32]byte) bool {
	return (len(o.Envelope) > 0 && sha256.Sum256(o.Envelope) == hash) || (len(o.Padded) > 0 && sha256.Sum256(o.Padded) == hash)
}

// ---- the root ---------------------------------------------------------------------

// Outbox is every envelope this device sealed for a peer: what waits, and what is
// done and still listed.
type Outbox struct {
	items  []OutItem
	events []Event
}

// Event is what the audit log is to say of an item, with the item's subject: what that
// is in the words of the log, its owner says.
type Event struct {
	party.Event
	Subject Subject
}

// RestoreOutbox is the outbox as it was stored. Only its repository calls it
// (ports/mailport.Outboxes); a test of the module's sources holds that.
//
// The mark SealedByOldIdentity exempts an item from the rule that this device's
// identity sealed what it sends. It is believed only of what Announce lets in: on
// anything else a record does not carry it past this point.
//
// spec: SPO-Xparty-INV-038
func RestoreOutbox(items []OutItem) *Outbox {
	for i := range items {
		items[i].SealedByOldIdentity = items[i].SealedByOldIdentity && announces(items[i].Type)
	}
	return &Outbox{items: items}
}

// announces reports the one type that the replaced identity seals by design.
func announces(itemType string) bool { return itemType == string(party.TypeRotation) }

// Items are copies of all of them, in the order they were queued.
func (b *Outbox) Items() []OutItem {
	if b.items == nil {
		return nil
	}
	return b.those(func(OutItem) bool { return true })
}

func (b *Outbox) those(f func(OutItem) bool) []OutItem {
	out := make([]OutItem, 0, len(b.items))
	for _, it := range b.items {
		if f(it) {
			out = append(out, it.copy())
		}
	}
	return out
}

// Events are what the audit log is to say of the changes since the last call. Who
// saves the outbox records them in the same transaction.
func (b *Outbox) Events() []Event {
	ev := b.events
	b.events = nil
	return ev
}

func (b *Outbox) event(now time.Time, kind string, it OutItem, reason, more string) {
	b.events = append(b.events, Event{Event: party.Event{At: now, Kind: kind, Peer: it.To, Reason: reason, Detail: it.Type + " " + it.ID + more}, Subject: it.Subject})
}

func (b *Outbox) byID(id string) *OutItem {
	i := slices.IndexFunc(b.items, func(it OutItem) bool { return it.ID == id })
	if i < 0 {
		return nil
	}
	return &b.items[i]
}

// Item is a copy of the one with that message id.
func (b *Outbox) Item(id string) (OutItem, bool) {
	it := b.byID(id)
	if it == nil {
		return OutItem{}, false
	}
	return it.copy(), true
}

// starting is the index of the one item whose id starts with prefix, 4 digits at least.
func (b *Outbox) starting(prefix string) (int, error) {
	at := -1
	for i, it := range b.items {
		if len(prefix) >= 4 && strings.HasPrefix(it.ID, prefix) {
			if at >= 0 {
				return -1, ErrAmbiguous
			}
			at = i
		}
	}
	if at < 0 {
		return -1, ErrNoItem
	}
	return at, nil
}

// tidy marks what ran out as expired, with an event for each, and bounds what is
// kept of the items that are done: 30 days after their end, MaxDone in all,
// and without the envelope, which nothing sends again. What the replaced identity
// sealed keeps its envelope until it expires (RearmAnnouncements), and so does what
// was only written to a file. An expired item is therefore shown, and is not
// dropped in silence.
//
// spec: SPO-Xmail-INV-002
func (b *Outbox) tidy(now time.Time) {
	kept := b.items[:0]
	done := 0
	for _, it := range b.items {
		if Housekeeping(party.Type(it.Type)) && (it.Delivered || it.Expires < now.Unix()) {
			continue // the operator did not queue it
		}
		if !it.Delivered && !it.Expired && it.Expires < now.Unix() {
			it.Expired = true
			b.event(now, "outbox-item-expired", it, "it was not delivered in time", "")
		}
		if it.Expired || it.Delivered {
			it.Padded = nil // it is given to no holder any more
			if it.endedAt()+int64(KeepDone/time.Second) < now.Unix() {
				continue
			}
			if it.Expires < now.Unix() || (!it.SealedByOldIdentity && it.WrittenAt == 0) {
				it.Envelope = nil
			}
			done++
		}
		kept = append(kept, it)
	}
	if done > MaxDone {
		kept = slices.DeleteFunc(kept, func(it OutItem) bool {
			if done <= MaxDone || (!it.Expired && !it.Delivered) {
				return false
			}
			done--
			return true
		})
	}
	b.items = kept
}

// ---- what enters ------------------------------------------------------------------

// draft is an item with the facts of its making and nothing about its way.
// oldIdentity is the caller's word and not the item's.
func draft(it OutItem, sealer party.Fingerprint, oldIdentity bool, now time.Time) OutItem {
	return OutItem{ID: it.ID, To: it.To, Type: it.Type, From: hexFP(sealer), Subject: it.Subject,
		NeverOverNetwork: it.NeverOverNetwork, SealedByOldIdentity: oldIdentity, AnswerSettles: it.AnswerSettles,
		Expires: it.Expires, TTL: it.TTL, Envelope: it.Envelope, Text: it.Text, Notice: it.Notice, About: it.About, QueuedAt: now.Unix()}
}

// Queue puts sealed envelopes in the outbox, rotation announcements aside
// (Announce). sealer is the identity whose keys sealed them, as the caller holds
// them; own is this device's identity now. They must be the same, or
// nothing is queued. There is no exemption by type: an announcement sealed by
// another identity is refused like any other. An item that is there already is
// replaced and waits again (a stored answer that is sent once more is the same
// envelope). Only the facts of its making are taken from an item: an item cannot
// enter the outbox as delivered.
//
// spec: SPO-Xparty-INV-038
func (b *Outbox) Queue(now time.Time, own, sealer party.Fingerprint, add ...OutItem) error {
	if own != sealer {
		return ErrIdentityChanged
	}
	b.enter(now, add, func(it OutItem) OutItem { return draft(it, sealer, false, now) })
	return nil
}

// Announce queues the announcements of a rotation, which the identity it
// replaces (old) seals by design: they are marked so that Sweep, which drops
// what an identity other than the current one sealed, keeps them. acked are the ids
// of those that the recipient's device acknowledged before the identity changed.
func (b *Outbox) Announce(now time.Time, old party.Fingerprint, acked func(id string) bool, add ...OutItem) error {
	for _, it := range add {
		if !announces(it.Type) {
			return fmt.Errorf("an item of type %q is not a rotation announcement", it.Type)
		}
	}
	b.enter(now, add, func(it OutItem) OutItem {
		it = draft(it, old, true, now)
		if acked != nil && acked(it.ID) {
			it.Sent, it.Delivered, it.AckedAt = true, true, now.Unix()
		}
		return it
	})
	return nil
}

func (b *Outbox) enter(now time.Time, add []OutItem, as func(OutItem) OutItem) {
	b.items = slices.DeleteFunc(b.items, func(it OutItem) bool {
		return slices.ContainsFunc(add, func(a OutItem) bool { return a.ID == it.ID })
	})
	b.tidy(now)
	for _, it := range add {
		b.items = append(b.items, as(it).copy())
	}
}

// Supersede drops the items of one type for one party that still wait: a newer one
// takes their place.
func (b *Outbox) Supersede(typ party.Type, to party.Fingerprint, now time.Time) (changed bool) {
	return b.drop(func(it OutItem) bool { return it.Type == string(typ) && it.To == hexFP(to) && it.Open(now) })
}

// SupersedeTerms drops the terms of holding that were queued for a party.
func (b *Outbox) SupersedeTerms(to party.Fingerprint) (changed bool) {
	return b.drop(func(it OutItem) bool { return it.Type == string(party.TypeHoldTerms) && it.To == hexFP(to) })
}

func (b *Outbox) drop(f func(OutItem) bool) bool {
	n := len(b.items)
	b.items = slices.DeleteFunc(b.items, f)
	return len(b.items) != n
}

// RoomForHoldWord drops an answer or a receipt for one party about the same thing that
// still waits, and reports whether another may be queued: false when
// MaxHoldWordsPerPeer about other things wait.
//
// spec: SPO-Xmail-INV-024
func (b *Outbox) RoomForHoldWord(typ party.Type, to party.Fingerprint, about string, now time.Time) bool {
	others := 0
	same := func(it OutItem) bool { return it.To == hexFP(to) && it.Type == string(typ) && it.Open(now) }
	for _, it := range b.items {
		if same(it) && it.About != about {
			others++
		}
	}
	if others >= MaxHoldWordsPerPeer {
		return false
	}
	b.drop(func(it OutItem) bool { return same(it) && it.About == about })
	return true
}

// ---- what must not leave ----------------------------------------------------------

// Bad says why an item must not leave this device, "" when it may.
type Bad func(OutItem) (why string, err error)

// Unsettled reports that Sweep has something to do: an item ran out, or must not
// leave.
func (b *Outbox) Unsettled(now time.Time, bad Bad) (bool, error) {
	found := false
	for _, it := range b.items {
		if it.Delivered || it.Expired {
			continue
		}
		if it.Expires < now.Unix() {
			found = true
			continue
		}
		why, err := bad(it)
		if err != nil {
			return false, err
		}
		found = found || why != ""
	}
	return found, nil
}

// Sweep marks what ran out, and drops, with an event for each, the undelivered items
// that must not leave.
//
// spec: SPO-Xparty-INV-038
func (b *Outbox) Sweep(now time.Time, bad Bad) error {
	b.tidy(now)
	kept := b.items[:0]
	for _, it := range b.items {
		why := ""
		if !it.Delivered && !it.Expired {
			var err error
			if why, err = bad(it); err != nil {
				return err
			}
		}
		if why == "" {
			kept = append(kept, it)
			continue
		}
		b.event(now, "outbox-item-dropped", it, why, "")
	}
	b.items = kept
	return nil
}

// SealedBy says whether the item may leave a device whose identity is own: it was
// sealed by that one, or by the replaced one by design.
func (o OutItem) SealedBy(own party.Fingerprint) bool {
	return o.SealedByOldIdentity || o.From == hexFP(own)
}

// ---- what a transport may be given ------------------------------------------------

// Pending are the envelopes not yet delivered and not expired.
func (b *Outbox) Pending(now time.Time) []OutItem {
	return b.those(func(it OutItem) bool { return it.Open(now) })
}

// Due are, in the order they were queued, the items the peer link may carry: they
// wait, their time has not run out, and they may go over a network. What an older
// transport only wrote to a connection was never acknowledged, so it is due if it still
// waits for its answer.
//
// spec: SPO-Xmail-INV-003, SPO-Xmail-SEC-001
func (b *Outbox) Due(now time.Time) []OutItem {
	return b.those(func(it OutItem) bool { return it.Open(now) && !it.NeverOverNetwork && len(it.Envelope) > 0 })
}

// Via is the kind of transport an item was handed to.
type Via string

// The kinds, as the record names them.
const (
	ByFile    Via = "file"
	ByNetwork Via = "network"
)

// Offered are the items that a transport of that kind is given now: they were not
// handed over yet, one that may never go over a network goes nowhere but into a file
// (SPO-Xparty-PRE-004), and one that such a transport refused rests a while.
func (b *Outbox) Offered(via Via, now time.Time) []OutItem {
	return b.those(func(it OutItem) bool {
		if !it.Open(now) || it.Sent || (it.NeverOverNetwork && via != ByFile) {
			return false
		}
		r := it.Refused
		return r == nil || r.Via != string(via) || now.Unix() >= r.At+int64(RefusedRetryAfter/time.Second)
	})
}

// Handed records that a transport took the envelope. In a file it is done. Over a
// connection without acknowledgement an item is sent once, unless its answer settles
// it: that one goes on waiting for the answer (SPO-Xparty-INV-017). It is not
// delivered: nobody said so.
func (b *Outbox) Handed(id string, via Via, now time.Time) {
	it := b.byID(id)
	if it == nil {
		return
	}
	it.Sent, it.Refused = true, nil
	it.Delivered = via == ByFile || !it.AnswerSettles || it.WithdrawnAt != 0
	if via == ByFile {
		it.WrittenAt = now.Unix()
	} else {
		it.SentAt = now.Unix()
	}
}

// Refuse records that a transport refused the envelope.
//
// spec: SPO-Xparty-INV-040
func (b *Outbox) Refuse(id string, via Via, reason string, now time.Time) {
	it := b.byID(id)
	if it == nil {
		return
	}
	it.Refused = &OutRefusal{At: now.Unix(), Via: string(via), Reason: reason}
	b.event(now, "outbox-item-refused", *it, reason, " via "+string(via))
}

// RetryRefused clears the mark of every undelivered item that a transport refused.
func (b *Outbox) RetryRefused() (n int) {
	for i := range b.items {
		if it := &b.items[i]; it.Refused != nil && !it.Delivered && !it.Expired {
			it.Refused = nil
			n++
		}
	}
	return n
}

// RearmUnanswered makes the items that wait for an answer, and were sent over a
// connection without acknowledgement, go out again: those for one party when to is not
// nil. Nothing else is sent twice.
func (b *Outbox) RearmUnanswered(to *party.Fingerprint) {
	for i := range b.items {
		if it := &b.items[i]; !it.Delivered && it.AnswerSettles && (to == nil || it.To == hexFP(*to)) {
			it.Sent = false
		}
	}
}

// RearmAnnouncements makes what the replaced identity sealed, was handed over and has
// not expired wait again.
func (b *Outbox) RearmAnnouncements(now time.Time) (n int) {
	for i := range b.items {
		if it := &b.items[i]; it.SealedByOldIdentity && it.Delivered && it.Expires >= now.Unix() && len(it.Envelope) > 0 {
			it.reset()
			n++
		}
	}
	return n
}

// Again makes the one item whose id starts with prefix wait again: something that
// was written to a file, or that an older transport sent without an
// acknowledgement.
func (b *Outbox) Again(prefix string, now time.Time) (OutItem, error) {
	at, err := b.starting(prefix)
	if err != nil {
		return OutItem{}, err
	}
	it := &b.items[at]
	switch s := it.State(now); {
	case s == Waiting:
		it.Refused = nil
	case (s != Written && s != Sent) || it.Expires < now.Unix() || len(it.Envelope) == 0:
		return OutItem{}, fmt.Errorf("that item is %s: it cannot be sent again", s)
	default:
		it.reset()
	}
	return it.copy(), nil
}

// ---- while it is on its way ---------------------------------------------------------

// Leave records that a copy of the item is about to leave this device, before it does,
// so that Remove, which may run in another process, never takes for unsent what is on
// its way. ErrNotDue: Remove, or something else, was first, and nothing is to be sent.
//
// spec: SPO-Xmail-INV-860
func (b *Outbox) Leave(id string, now time.Time) error {
	it := b.byID(id)
	if it == nil || !it.Open(now) || len(it.Envelope) == 0 {
		return ErrNotDue
	}
	it.Leaving++
	return nil
}

// Stayed takes back what Leave recorded, for a send that failed with nothing sent. A
// send whose end is unknown keeps it.
func (b *Outbox) Stayed(id string) (changed bool) {
	it := b.byID(id)
	if it == nil || it.Leaving == 0 {
		return false
	}
	it.Leaving--
	return true
}

// ---- what became of it ------------------------------------------------------------

// NotAcknowledged records a send over the peer link after which no word came. found
// is false when the item is gone.
func (b *Outbox) NotAcknowledged(id string, now time.Time) (found bool) {
	it := b.byID(id)
	if it == nil {
		return false
	}
	it.LastTry = now.Unix()
	it.Tries++
	return true
}

// Acknowledged records that the recipient's device acknowledged the envelope, and
// returns the item. Only this, a Receipt and an answer (Answered) make an item
// delivered.
//
// spec: SPO-Xmail-INV-003, SPO-Xmail-OUT-001
func (b *Outbox) Acknowledged(id string, now time.Time) (done OutItem, found bool) {
	it := b.byID(id)
	if it == nil {
		return OutItem{}, false // dropped meanwhile: its recipient was revoked or rotated
	}
	it.acknowledge(now.Unix())
	done = it.copy()
	b.event(now, "outbox-item-delivered", *it, "", "")
	b.tidy(now)
	return done, true
}

// Receipt records the signed word of the party from that it is done with the envelope
// with that id, which a holder brought it. It corrects an item that expired or was
// withdrawn meanwhile, and one that is delivered or declined already it leaves alone,
// so that a second receipt changes nothing. created is what the signer's clock said:
// the item is delivered no earlier than it was queued and no later than now.
//
// spec: SPO-Xmail-IF-043, SPO-Xmail-OUT-003
func (b *Outbox) Receipt(id string, from party.Fingerprint, created, now time.Time) (itemType string, changed bool) {
	it := b.byID(id)
	if it == nil || it.To != hexFP(from) {
		return "", false
	}
	if it.AckedAt != 0 || it.DeclinedAt != 0 {
		return it.Type, false // it met the peer itself, or was answered
	}
	itemType = it.Type
	it.acknowledge(min(max(created.Unix(), it.QueuedAt), now.Unix()))
	b.event(now, "outbox-item-delivered", *it, "", ", through a holder")
	b.tidy(now)
	return itemType, true
}

// Answered marks the envelope with that message id done: the answer it asks
// for has arrived, so its recipient has it. declined is the reason of an answer
// that was a refusal, "" for a signature.
func (b *Outbox) Answered(id, declined string, now time.Time) {
	for i := range b.items {
		it := &b.items[i]
		if it.ID != id {
			continue
		}
		it.Delivered, it.UncheckedAt = true, 0
		if it.AckedAt == 0 {
			it.AckedAt = now.Unix()
		}
		if declined != "" {
			it.DeclinedAt, it.DeclineReason = now.Unix(), declined
		}
	}
}

// Unchecked marks the request with that message id: its recipient's device has
// it and could not check it yet. It goes on waiting for its answer.
//
// spec: SPO-Xparty-INV-201
func (b *Outbox) Unchecked(id string, now time.Time) {
	if it := b.byID(id); it != nil {
		it.UncheckedAt = now.Unix()
	}
}

// ---- what ended before it arrived -------------------------------------------------

// tellsTheEnd reports the notice that something ended. It is not ended by the end that
// it tells of, and its operator does not take it out.
func (o OutItem) tellsTheEnd() bool { return o.Type == string(party.TypeCollectionClosed) }

// CloseSubjects marks every envelope about the subjects that ended says are over done,
// the notices of the end aside. What had not been sent by then is withdrawn.
func (b *Outbox) CloseSubjects(ended func(Subject) bool, now time.Time) {
	for i := range b.items {
		it := &b.items[i]
		if ended(it.Subject) && !it.tellsTheEnd() && !it.Expired {
			if !it.Delivered && !it.Sent {
				it.WithdrawnAt = now.Unix()
			}
			it.Delivered = true
		}
	}
}

// WithdrawSubject ends what waits about one subject, the notices of its end aside. It
// says whether something of it had left this device.
func (b *Outbox) WithdrawSubject(s Subject, now time.Time) (left bool) {
	for i := range b.items {
		it := &b.items[i]
		if it.Subject != s || it.tellsTheEnd() {
			continue
		}
		left = left || it.MayHaveLeft()
		if !it.Delivered && !it.Expired {
			it.WithdrawnAt, it.Delivered = now.Unix(), true
		}
	}
	return left
}

// Removable finds the one item whose id starts with prefix and says whether the
// operator may take it out.
func (b *Outbox) Removable(prefix string, now time.Time) (OutItem, error) {
	i, err := b.starting(prefix)
	if err != nil {
		return OutItem{}, err
	}
	return b.items[i].copy(), b.items[i].removable(now)
}

// Remove takes the item out by the operator's word. What waits, or what is about
// something that is still open, is withdrawn: it stays listed with what its
// recipient may have of it. Otherwise nothing of it was to be sent any more, and it is
// forgotten.
//
// spec: SPO-Xmail-IF-063
func (b *Outbox) Remove(id string, open bool, now time.Time) (forgotten bool, err error) {
	it := b.byID(id)
	if it == nil {
		return false, ErrNoItem
	}
	if err := it.removable(now); err != nil {
		return false, err
	}
	if !it.Open(now) && !open {
		b.event(now, "outbox-item-forgotten", *it, "", ", by the operator")
		b.drop(func(x OutItem) bool { return x.ID == id })
		return true, nil
	}
	it.LeftBefore = it.MayHaveLeft()
	it.WithdrawnAt, it.ByOperator, it.Delivered, it.AckedAt, it.UncheckedAt, it.Envelope = now.Unix(), true, true, 0, 0, nil
	b.event(now, "outbox-item-withdrawn", *it, "", ", by the operator")
	return false, nil
}

// Forsake drops the undelivered envelopes for a party that is not trusted any more,
// and ends what it held for others.
func (b *Outbox) Forsake(to party.Fingerprint) (dropped int, changed bool) {
	kept := b.items[:0]
	for _, it := range b.items {
		if it.endHolder(func(fp party.Fingerprint) bool { return fp == to }) {
			changed = true
		}
		if it.To == hexFP(to) && !it.Delivered && !it.Expired {
			dropped++
			continue
		}
		kept = append(kept, it)
	}
	b.items = kept
	return dropped, changed || dropped > 0
}

// Undelivered counts what the replaced identity sealed and still waits.
func (b *Outbox) Undelivered(now time.Time) (n int) {
	for _, it := range b.items {
		if it.SealedByOldIdentity && !it.Delivered && it.Expires >= now.Unix() {
			n++
		}
	}
	return n
}

// ReplaceIdentity empties the outbox of what the replaced identity sealed or was to
// receive. What is done stays listed, but for older announcements; nothing of it is
// sent.
//
// spec: SPO-Xparty-INV-033
func (b *Outbox) ReplaceIdentity() (dropped int) {
	kept := []OutItem{}
	for _, it := range b.items {
		switch {
		case !it.Delivered && !it.Expired:
			dropped++
		case !it.SealedByOldIdentity:
			kept = append(kept, it)
		}
	}
	b.items = kept
	return dropped
}

// ---- holders ----------------------------------------------------------------------

// EndHolders records which holders do not hold an item any more: mayGive is whether a
// holder may still hold for a recipient.
func (b *Outbox) EndHolders(mayGive func(holder, to party.Fingerprint) bool) (changed bool, err error) {
	for i := range b.items { // what a holder does not hold any more is not shown as held
		to, err := b.items[i].Recipient()
		if err != nil {
			return false, err
		}
		if b.items[i].endHolder(func(fp party.Fingerprint) bool { return !mayGive(fp, to) }) {
			changed = true
		}
	}
	return changed, nil
}

// Pad stores the padded form of an item, once, before a holder is given it: the
// holder's answer names it by its hash.
//
// spec: SPO-Xmail-SEC-021
func (b *Outbox) Pad(id string, padded []byte) {
	if it := b.byID(id); it != nil && len(it.Padded) == 0 {
		it.Padded = slices.Clone(padded)
	}
}

// Given records that a holder was asked to hold the item. Asked, not held: the
// acknowledgement of its device does not say which. Its answer may have come already.
func (b *Outbox) Given(id string, holder party.Fingerprint, now time.Time) (found bool) {
	it := b.byID(id)
	if it == nil {
		return false
	}
	if h := it.holder(holder); h != nil {
		h.AskedAt = now.Unix()
	} else {
		it.Holders = append(it.Holders, ItemHolder{Keeper: hexFP(holder), AskedAt: now.Unix()})
	}
	return true
}

// HolderSaid records a holder's word on the waiting item that it was given as the
// envelope with that hash; mayGive is whether it may hold for a recipient. It never
// makes an item delivered.
//
// spec: SPO-Xmail-IF-043, SPO-Xmail-OUT-003
func (b *Outbox) HolderSaid(from party.Fingerprint, hash [32]byte, held bool, mayGive func(to party.Fingerprint) bool, now time.Time) (effect string, changed bool, err error) {
	for i := range b.items {
		it := &b.items[i]
		to, err := it.Recipient()
		if err != nil {
			return "", false, err
		}
		if !it.Open(now) || !it.givenAs(hash) || !mayGive(to) {
			continue
		}
		h := it.holder(from)
		if h == nil {
			it.Holders = append(it.Holders, ItemHolder{Keeper: hexFP(from)})
			h = &it.Holders[len(it.Holders)-1]
		}
		h.AskedAt, h.Ended, effect = now.Unix(), h.HeldAt != 0, "hold-full"
		if held {
			h.HeldAt, h.Ended, effect = now.Unix(), false, "held"
			if it.Type == string(party.TypeHoldReceipt) { // on its way, and nobody waits for more
				b.items = slices.Delete(b.items, i, i+1)
			}
		}
		return effect, true, nil
	}
	return "hold-answer", false, nil
}
