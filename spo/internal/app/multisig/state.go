package multisig

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// ---- the coordinator's record -----------------------------------------------

var (
	coordRef  = ports.NamedRef{Name: "state", Kind: ports.MultisigCoordinator}
	signerRef = ports.NamedRef{Name: "state", Kind: ports.MultisigSigner}
	outboxRef = ports.NamedRef{Name: "all", Kind: ports.MultisigOutbox}
)

// slotState is what the coordinator knows of the request for one slot.
type slotState struct {
	LastRequest string `json:"lastRequest,omitempty"` // hex message id of the request last sent
	RequestedAt int64  `json:"requestedAt,omitempty"`
	Expires     int64  `json:"expires,omitempty"`
	To          string `json:"to,omitempty"`      // hex fingerprint the request was sealed to
	Refusal     string `json:"refusal,omitempty"` // the signer's last refusal, as text
	// Answered is the hex message id of the response or refusal accepted for
	// the slot. The same envelope arriving again (the signer answers a
	// re-sent request with its stored response) is acknowledged, not refused
	// as a replay (SPO-Xparty-INV-017).
	Answered string `json:"answered,omitempty"`
	// UncheckedAt: the signer's device said that the request arrived and that it
	// could not look at the chain to check it (SPO-Xparty-INV-201). Not an answer.
	UncheckedAt int64 `json:"uncheckedAt,omitempty"`
	// WithdrawnFrom holds the hex fingerprints of the parties whose request for the
	// slot was taken back: an answer of theirs is late, not an impersonation.
	WithdrawnFrom []string `json:"withdrawnFrom,omitempty"`
}

type collState struct {
	ID     string            `json:"id"` // hex of the wire collection id
	Ref    CollectionRef     `json:"ref"`
	Slots  map[int]slotState `json:"slots,omitempty"`
	Closed string            `json:"closed,omitempty"` // outcome announced to the signers
	// Body is the hex transaction id (the body hash) of the collection when it
	// was first requested: what a "submitted" notice names, and how a sweep
	// tells a submission from a discard once the collection is gone.
	Body string `json:"body,omitempty"`
}

type coordState struct {
	Collections []collState `json:"collections"`
}

func readJSON(r ports.NamedReader, ref ports.NamedRef, v any) error {
	b, err := r.Get(ref)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("the %s record is corrupt: %w", ref.Kind, err)
	}
	return nil
}

func writeJSON(w ports.NamedWriter, ref ports.NamedRef, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return w.Put(ref, b)
}

func readCoord(r ports.NamedReader) (coordState, error) {
	var s coordState
	err := readJSON(r, coordRef, &s)
	for i := range s.Collections {
		if s.Collections[i].Slots == nil {
			s.Collections[i].Slots = map[int]slotState{}
		}
	}
	return s, err
}

func (s *coordState) find(id party.CollectionID) *collState {
	h := hexColl(id)
	for i := range s.Collections {
		if s.Collections[i].ID == h {
			return &s.Collections[i]
		}
	}
	return nil
}

// isAnswer reports whether id is the message id of an accepted response or
// refusal of any slot.
func (s *coordState) isAnswer(id string) bool {
	for _, cs := range s.Collections {
		for _, ss := range cs.Slots {
			if ss.Answered == id {
				return true
			}
		}
	}
	return false
}

// answeredBy reports whether id is the accepted answer of that very slot.
func (s *coordState) answeredBy(cid party.CollectionID, slot party.SlotID, id string) bool {
	cs := s.find(cid)
	return cs != nil && cs.Slots[int(slot)].Answered == id
}

// track adds a collection to the state if it is not there and returns it.
func (s *coordState) track(id party.CollectionID, ref CollectionRef) *collState {
	if c := s.find(id); c != nil {
		return c
	}
	s.Collections = append(s.Collections, collState{ID: hexColl(id), Ref: ref, Slots: map[int]slotState{}})
	return &s.Collections[len(s.Collections)-1]
}

// ---- the outbox -------------------------------------------------------------

// OutItem is a sealed envelope waiting for a transport. It is ciphertext: it
// reveals nothing a transport would not see anyway.
type OutItem struct {
	ID   string `json:"id"`   // hex message id
	To   string `json:"to"`   // hex fingerprint of the recipient
	Type string `json:"type"` // message type
	// From is the hex fingerprint of the identity that sealed the envelope. An
	// item whose sealing identity is not this machine's current one is not sent,
	// except a rotation announcement (Rotation), which the replaced identity
	// seals by design.
	From string `json:"from,omitempty"`
	// Rotation is set by enqueueRotation alone: the item is an announcement of
	// this machine's own rotation, sealed by the identity it replaced.
	Rotation   bool   `json:"rotation,omitempty"`
	Collection string `json:"collection,omitempty"`
	Slot       int    `json:"slot,omitempty"`
	Expires    int64  `json:"expires"`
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
	// not Delivered until the answer it asks for arrives (SPO-Xparty-INV-017).
	Sent      bool `json:"sent,omitempty"`
	Delivered bool `json:"delivered,omitempty"`
	// ColdKey marks a request for a pool cold key, which no network
	// transport carries (SPO-Xparty-PRE-004).
	ColdKey bool `json:"coldKey,omitempty"`
	// Refused is set when a transport answered ports.ErrRefusedByTransport for
	// the item (SPO-Xparty-INV-040). The item stays unsent and is not offered to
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
	// nothing sent (Outbox.leave): a copy may be outside this device.
	Leaving int `json:"leaving,omitempty"`
	// WithdrawnAt: the collection it belongs to was closed first. DeclinedAt: the
	// answer was a refusal, with its reason. Expired: its time ran out first.
	// ByOperator: the operator took it out (Node.Remove); LeftBefore: a copy may have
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

// State is where the item stands now.
//
// spec: SPO-Xmail-OUT-001, SPO-Xmail-INV-002
func (o OutItem) State(now time.Time) mail.State {
	switch {
	case o.DeclinedAt != 0:
		return mail.Declined
	case o.AckedAt != 0:
		return mail.Delivered
	case o.WithdrawnAt != 0:
		return mail.Withdrawn
	case !o.Delivered && (o.Expired || o.Expires < now.Unix()):
		return mail.Expired
	case o.WrittenAt != 0:
		return mail.Written
	case o.Sent || o.Delivered:
		return mail.Sent
	}
	return mail.Waiting
}

// Mail is the item as mail.Status describes it.
func (o OutItem) Mail(now time.Time) mail.Item {
	at := func(sec int64) time.Time {
		if sec == 0 {
			return time.Time{}
		}
		return time.Unix(sec, 0).UTC()
	}
	i := mail.Item{State: o.State(now), Expires: at(o.Expires), FileOnly: o.ColdKey, Rotation: o.Rotation, LastTry: at(o.LastTry), Reason: o.DeclineReason, UncheckedAt: at(o.UncheckedAt), HeldAt: at(o.heldAt(now)), ByYou: o.ByOperator, MayHave: o.LeftBefore}
	if o.Refused != nil {
		i.Refused = o.Refused.Reason
	}
	switch i.State {
	case mail.Declined:
		i.At = at(o.DeclinedAt)
	case mail.Delivered:
		i.At = at(o.AckedAt)
	case mail.Withdrawn:
		i.At = at(o.WithdrawnAt)
	case mail.Written:
		i.At = at(o.WrittenAt)
	case mail.Sent:
		i.At = at(o.SentAt)
	}
	return i
}

// endedAt is when the item reached a state in which nothing more is sent. An item
// of an earlier version has no such time: its expiry stands for it.
func (o OutItem) endedAt() int64 {
	if o.Expired {
		return o.Expires
	}
	if t := max(o.DeclinedAt, o.AckedAt, o.WithdrawnAt, o.WrittenAt, o.SentAt); t != 0 {
		return t
	}
	return o.Expires - int64(mail.KeepDone/time.Second) // as earlier versions: until it expires
}

// waiting reports an item that a transport may still be given.
func (o OutItem) waiting(now time.Time) bool {
	return !o.Delivered && !o.Expired && o.Expires >= now.Unix()
}

// reset makes the item wait again.
func (o *OutItem) reset() {
	o.Sent, o.Delivered = false, false
	o.SentAt, o.WrittenAt, o.AckedAt, o.WithdrawnAt, o.LastTry, o.Tries = 0, 0, 0, 0, 0, 0
	o.Holders, o.ByOperator, o.LeftBefore, o.Leaving = nil, false, false, 0
}

// tidy marks what ran out as expired, with an event for each, and bounds what is
// kept of the items that are done: 30 days after their end, mail.MaxDone in all,
// and without the envelope, which nothing sends again. An announcement of a
// rotation keeps its envelope until it expires (RearmRotations), and so does what
// was only written to a file. An expired item is therefore shown, and is not
// dropped in silence.
//
// spec: SPO-Xmail-INV-002
func tidy(w ports.NamedWriter, items []OutItem, now time.Time) ([]OutItem, error) {
	kept := items[:0]
	done := 0
	for _, it := range items {
		if mail.Housekeeping(party.Type(it.Type)) && (it.Delivered || it.Expires < now.Unix()) {
			continue // the operator did not queue it
		}
		if !it.Delivered && !it.Expired && it.Expires < now.Unix() {
			it.Expired = true
			ev := eventOf(now, "outbox-item-expired", it.Collection, it.Slot, [32]byte{})
			ev.Peer, ev.Reason, ev.Detail = it.To, "it was not delivered in time", it.Type+" "+it.ID
			if err := appendEvent(w, ev); err != nil {
				return nil, err
			}
		}
		if it.Expired || it.Delivered {
			it.Padded = nil // it is given to no holder any more
			if it.endedAt()+int64(mail.KeepDone/time.Second) < now.Unix() {
				continue
			}
			if it.Expires < now.Unix() || (it.Type != string(party.TypeRotation) && it.WrittenAt == 0) {
				it.Envelope = nil
			}
			done++
		}
		kept = append(kept, it)
	}
	if done > mail.MaxDone {
		kept = slices.DeleteFunc(kept, func(it OutItem) bool {
			if done <= mail.MaxDone || (!it.Expired && !it.Delivered) {
				return false
			}
			done--
			return true
		})
	}
	return kept, nil
}

// OutRefusal records why and when a transport refused an item.
type OutRefusal struct {
	At     int64  `json:"at"`     // unix seconds
	Via    string `json:"via"`    // the transport kind that refused it: "network" or "file"
	Reason string `json:"reason"` // the transport's own text, cut to 200 bytes, control characters replaced
}

// FileName is the name the file transport gives the item
// (SPO-Xparty-IF-004).
func (o OutItem) FileName() (string, bool) {
	c, err := hexCollOf(o.Collection)
	if err != nil {
		return "", false
	}
	return party.FileName(party.Type(o.Type), c, party.SlotID(o.Slot)), true
}

func hexCollOf(s string) (c party.CollectionID, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(c) {
		return c, fmt.Errorf("collection id %q", s)
	}
	copy(c[:], b)
	return c, nil
}

func readOutbox(r ports.NamedReader) ([]OutItem, error) {
	var items []OutItem
	return items, readJSON(r, outboxRef, &items)
}

// enqueue is the way an item enters the outbox, rotation announcements aside
// (enqueueRotation). sealer is the identity whose keys sealed the items, as the
// caller holds them (local.Identity().Fingerprint(), loaded before the
// transaction): it is recorded as each item's From, and in this transaction it
// must still be this machine's current identity, otherwise the items are
// refused with ErrIdentityChanged and nothing is queued. There is no exemption
// by item type: an item typed Rotation sealed by another identity is refused
// like any other.
func (n Node) enqueue(w ports.NamedWriter, now time.Time, sealer party.Fingerprint, add ...OutItem) error {
	cur, err := n.localFingerprint(w)
	if err != nil {
		return err
	}
	if cur != sealer {
		return ErrIdentityChanged
	}
	for i := range add {
		add[i].From = hexFP(sealer)
		add[i].Rotation = false // only enqueueRotation marks an item as an announcement
	}
	return enqueueItems(w, now, add...)
}

// enqueueRotation queues the announcements of a rotation, which the identity it
// replaces seals by design (old): the current identity, already the new one in
// this transaction, is not compared. Only RotateIdentity calls it, and every
// item must be a Rotation; the items are marked so that the sweep, which drops
// what an identity other than the current one sealed, keeps them.
func (n Node) enqueueRotation(w ports.NamedWriter, now time.Time, old party.Fingerprint, add ...OutItem) error {
	for i := range add {
		if add[i].Type != string(party.TypeRotation) {
			return fmt.Errorf("enqueueRotation: an item of type %q is not a rotation announcement", add[i].Type)
		}
		add[i].From = hexFP(old)
		add[i].Rotation = true
	}
	return enqueueItems(w, now, add...)
}

// localFingerprint is the fingerprint of the identity this workspace holds now.
func (n Node) localFingerprint(r ports.NamedReader) (party.Fingerprint, error) {
	return localFingerprintOf(n.Kit, r)
}

func localFingerprintOf(kit ports.IdentityKit, r ports.NamedReader) (party.Fingerprint, error) {
	cur, err := r.Get(localDocRef)
	if err != nil {
		return party.Fingerprint{}, err
	}
	d, err := kit.ParseDocument(cur)
	if err != nil {
		return party.Fingerprint{}, err
	}
	return d.Identity.Fingerprint(), nil
}

// enqueueItems adds or replaces by message id (a re-sent stored response is the
// same envelope, waiting again), and tidies the rest.
func enqueueItems(w ports.NamedWriter, now time.Time, add ...OutItem) error {
	items, err := readOutbox(w)
	if err != nil {
		return err
	}
	for i := range add {
		add[i].QueuedAt = now.Unix()
	}
	items = slices.DeleteFunc(items, func(it OutItem) bool {
		return slices.ContainsFunc(add, func(a OutItem) bool { return a.ID == it.ID })
	})
	if items, err = tidy(w, items, now); err != nil {
		return err
	}
	return writeJSON(w, outboxRef, append(items, add...))
}
