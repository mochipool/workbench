package parties

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// Event is one line of the multi-party audit log: an enrollment, a
// revocation, an envelope refused, a request sent, a response accepted or
// refused, a collection closed (SPO-Xparty-OUT-001, OUT-004, INV-006).
//
// The log is a record of the store, so the sealed store's own audit chain
// covers its every change. It is for the operator and for tests: nothing
// decides from it.
type Event struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`
	// Peer is the fingerprint text of the other party, when it is known: for
	// a refusal before the signature verified it is not (INV-006).
	Peer       string `json:"peer,omitempty"`
	Collection string `json:"collection,omitempty"`
	Slot       int    `json:"slot,omitempty"`
	BodyHash   string `json:"bodyHash,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Detail     string `json:"detail,omitempty"`
	// Count and LastSeen are set on a coalesced refusal (AppendRefusal): how
	// many times the same sender was refused for the same reason, and when
	// last. Zero for an ordinary event.
	Count    int       `json:"count,omitempty"`
	LastSeen time.Time `json:"lastSeen,omitempty"`
}

// The record holds two logs (SPO-Xparty-INV-023). Security events are what
// the operator may need to reconstruct: enrollment, revocation, requests sent
// and received, reviews, approvals, refusals and responses from an
// authenticated sender, the collection's life. An unauthenticated refusal, one
// that failed before the signature step, is noise anyone who can reach us can
// make: it goes to a small ring and a counter and can never push a security event
// out.
//
// Among the security events, what an enrolled party's envelopes cause by
// themselves (causedByPeer) has a share of its own. It never takes the place of
// an entry of the operator's own, and one sender's entries never take the place of
// another's before that other one uses more of the share.
const (
	// MaxSecurityEvents is how many entries of the operator's own are kept.
	MaxSecurityEvents = 8192
	MaxNoiseEvents    = 128
	// MaxPeerEvents is how many entries caused by peers are kept beside them, and
	// MaxEventsPerSender how many of one sender, of which at most
	// MaxRoutineEventsPerSender say that something of theirs was refused or changed
	// nothing.
	MaxPeerEvents             = 2048
	MaxEventsPerSender        = 256
	MaxRoutineEventsPerSender = 64
)

// The kinds of event that an envelope of an enrolled party causes with nobody at
// the keyboard. Every other kind is the operator's own; a test reads the source for
// kinds that are in neither list.
const (
	routineKind   = 1 // refused, repeated, or without an effect
	importantKind = 2 // something the operator may have to act on
)

var peerKinds = map[string]int{
	"message-refused": routineKind, "held-again": routineKind, "envelope-refused": routineKind, "first-frame-refused": routineKind, "link-card-refused": routineKind, "link-hello-refused": routineKind,
	"hello": routineKind, "late-response": routineKind, "response-acknowledged": routineKind, "response-resent": routineKind, "proof-revoke-noted": routineKind, "proof-offered": routineKind, "proof-renewal-asked": routineKind,
	"request-not-checked": routineKind, "request-not-checked-by-signer": routineKind,

	"proof-challenge-received": importantKind, "proof-accepted": importantKind, "proof-partial": importantKind, "proof-unproven": importantKind,
	"proof-revoked": importantKind, "rotation-received": importantKind,
	"request-received": importantKind, "request-refused": importantKind, "request-refused-by-signer": importantKind, "response-accepted": importantKind,
	"request-withdrawn": importantKind, "request-checked": importantKind,
	"collection-closed": importantKind, "invite-stored": importantKind,
}

// PeerKinds lists the kinds of event that count to a peer's share.
func PeerKinds() []string { return slices.Sorted(maps.Keys(peerKinds)) }

// answeredByItself are the types of envelope this device sends without being asked
// by its operator, because of what a peer sent. What becomes of one is the peer's
// doing too.
var answeredByItself = []party.Type{party.TypeSigningRefusal, party.TypeHoldTerms, party.TypeHoldAnswer, party.TypeHoldReceipt, party.TypeHoldCarry, party.TypeHoldHandover}

// causedByPeer says whose share an entry counts to: 0 is the operator's own.
func causedByPeer(e *Event) int {
	if e.Peer == "" {
		return 0
	}
	if strings.HasPrefix(e.Kind, "outbox-item-") {
		typ, _, _ := strings.Cut(e.Detail, " ")
		if slices.Contains(answeredByItself, party.Type(typ)) {
			return routineKind
		}
		return 0
	}
	return peerKinds[e.Kind]
}

// sender is one key for a party, whose fingerprint an event has as text or, about an
// item of the outbox, in hex.
func (e *Event) sender() string {
	var fp party.Fingerprint
	if b, err := hex.DecodeString(e.Peer); err == nil && len(b) == len(fp) {
		copy(fp[:], b)
		return fp.String()
	}
	return e.Peer
}

var eventsRef = ports.NamedRef{Name: "log", Kind: ports.MultisigEvents}

type eventLog struct {
	Security   []Event `json:"security"`
	Noise      []Event `json:"noise"`
	NoiseTotal uint64  `json:"noiseTotal"`
	// Dropped counts the security events that went out for want of room.
	Dropped uint64 `json:"dropped,omitempty"`
}

func readLog(r ports.NamedReader) (eventLog, error) {
	var l eventLog
	b, err := r.Get(eventsRef)
	if errors.Is(err, ports.ErrNotFound) {
		return l, nil
	}
	if err != nil {
		return l, err
	}
	if len(b) > 0 && b[0] == '[' { // the older form: one list, all security
		if err := json.Unmarshal(b, &l.Security); err != nil {
			return l, fmt.Errorf("the multi-party event log is corrupt: %w", err)
		}
		return l, nil
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return l, fmt.Errorf("the multi-party event log is corrupt: %w", err)
	}
	return l, nil
}

// Events reads the security log, oldest first.
func Events(r ports.NamedReader) ([]Event, error) {
	l, err := readLog(r)
	return l.Security, err
}

// Noise reads the ring of unauthenticated refusals, oldest first, and how many
// there have been in all.
func Noise(r ports.NamedReader) (ring []Event, total uint64, err error) {
	l, err := readLog(r)
	return l.Noise, l.NoiseTotal, err
}

func writeLog(w ports.NamedWriter, l eventLog) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return w.Put(eventsRef, b)
}

// AppendEvent adds a security event inside the caller's transaction, so the
// event commits with the change it records. One that a peer caused and that says
// the same as an earlier one raises that one's Count and LastSeen instead.
func AppendEvent(w ports.NamedWriter, e Event) error {
	l, err := readLog(w)
	if err != nil {
		return err
	}
	e.At = e.At.UTC().Truncate(time.Second)
	if causedByPeer(&e) != 0 {
		for i := range l.Security {
			x := &l.Security[i]
			if x.Kind == e.Kind && x.Peer == e.Peer && x.Collection == e.Collection && x.Slot == e.Slot && x.BodyHash == e.BodyHash && x.Reason == e.Reason && x.Detail == e.Detail {
				x.again(e.At)
				return writeLog(w, l)
			}
		}
	}
	l.add(e)
	return writeLog(w, l)
}

// again counts one more of the same.
func (e *Event) again(at time.Time) {
	e.Count = max(e.Count, 1) + 1
	e.LastSeen = at
}

// add appends e and then drops, oldest first, what is over a share: of the
// operator's own entries only for one of the operator's own.
func (l *eventLog) add(e Event) {
	l.Security = append(l.Security, e)
	if causedByPeer(&e) == 0 {
		own := 0
		for i := range l.Security {
			if causedByPeer(&l.Security[i]) == 0 {
				own++
			}
		}
		l.drop(own-MaxSecurityEvents, func(x *Event) bool { return causedByPeer(x) == 0 })
		return
	}
	total, of, routine := 0, map[string]int{}, 0
	from := e.sender()
	for i := range l.Security {
		x := &l.Security[i]
		c := causedByPeer(x)
		if c == 0 {
			continue
		}
		s := x.sender()
		total++
		of[s]++
		if s == from && c == routineKind {
			routine++
		}
	}
	if n := routine - MaxRoutineEventsPerSender; n > 0 {
		l.drop(n, func(x *Event) bool { return causedByPeer(x) == routineKind && x.sender() == from })
		of[from], total = of[from]-n, total-n
	}
	if n := of[from] - MaxEventsPerSender; n > 0 {
		l.drop(n, func(x *Event) bool { return causedByPeer(x) != 0 && x.sender() == from })
		of[from], total = of[from]-n, total-n
	}
	for ; total > MaxPeerEvents; total-- { // the sender with the most gives way
		most := from
		for s, n := range of {
			if n > of[most] || n == of[most] && s < most {
				most = s
			}
		}
		l.drop(1, func(x *Event) bool { return causedByPeer(x) != 0 && x.sender() == most })
		of[most]--
	}
}

// drop removes the n oldest entries that are one of those.
func (l *eventLog) drop(n int, those func(*Event) bool) {
	if n <= 0 {
		return
	}
	l.Security = slices.DeleteFunc(l.Security, func(x Event) bool {
		if n > 0 && those(&x) {
			n--
			l.Dropped++
			return true
		}
		return false
	})
}

// MaxRefusalEntriesPerSender bounds the security-log entries one authenticated
// sender can cause with refused envelopes (SPO-Xparty-INV-023): repeats of the
// same refusal are one entry with a counter and the time last seen, and a
// sender that is refused for more distinct reasons than this has the rest
// counted in one further entry.
const MaxRefusalEntriesPerSender = 16

// OtherRefusals is the reason of the entry that counts a sender's refusals
// beyond MaxRefusalEntriesPerSender.
const OtherRefusals = "further refusals for other reasons"

// AppendRefusal adds a refusal of an authenticated sender to the security log
// inside the caller's transaction, coalescing it: the same kind, sender and
// reason as an earlier entry raises that entry's Count and LastSeen instead of
// adding one. A hostile but enrolled party that sends refused envelopes in a
// loop cannot push the operator's own history out of the log.
func AppendRefusal(w ports.NamedWriter, e Event) error {
	l, err := readLog(w)
	if err != nil {
		return err
	}
	e.At = e.At.UTC().Truncate(time.Second)
	distinct, other := 0, -1
	for i := range l.Security {
		x := &l.Security[i]
		if x.Kind != e.Kind || x.Peer != e.Peer {
			continue
		}
		if x.Reason == OtherRefusals {
			other = i
		}
		if x.Reason == e.Reason && x.Reason != OtherRefusals {
			x.again(e.At)
			return writeLog(w, l)
		}
		distinct++
	}
	if distinct >= MaxRefusalEntriesPerSender {
		if other >= 0 {
			l.Security[other].Count++
			l.Security[other].LastSeen = e.At
			return writeLog(w, l)
		}
		e.Reason, e.Detail = OtherRefusals, ""
	}
	e.Count, e.LastSeen = 1, e.At
	l.add(e)
	return writeLog(w, l)
}

// AppendNoise records an unauthenticated refusal: in the ring, oldest first
// out, and in the counter. It never touches the security events.
func AppendNoise(w ports.NamedWriter, e Event) error {
	l, err := readLog(w)
	if err != nil {
		return err
	}
	e.At = e.At.UTC().Truncate(time.Second)
	l.Noise = append(l.Noise, e)
	if len(l.Noise) > MaxNoiseEvents {
		l.Noise = l.Noise[len(l.Noise)-MaxNoiseEvents:]
	}
	l.NoiseTotal++
	return writeLog(w, l)
}

// NoteDecline writes the operator's own reason for declining a request to the
// security events. The reason is never sent. The refusal is already committed
// when this runs, so a failure is returned for the operator to know that the log
// lacks the reason.
type NoteDecline struct {
	Store ports.NamedStore
	Clock ports.Clock
}

// Run records the note.
//
// spec: SPO-Xparty-INV-401
func (uc NoteDecline) Run(ctx context.Context, coordinator party.Fingerprint, reason string) error {
	return uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		return AppendEvent(w, Event{At: uc.Clock.Now(), Kind: "request-decline-note", Peer: coordinator.String(), Detail: reason})
	})
}
