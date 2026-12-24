package mail

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

var (
	outNow = time.Unix(1_800_000_000, 0).UTC()
	me     = party.Fingerprint{1}
	peer   = party.Fingerprint{2}
	keeper = party.Fingerprint{3}
)

const outID = "11110000000000000000000000000000"

func sealedItem(t party.Type) OutItem {
	return OutItem{ID: outID, To: hexFP(peer), Type: string(t), Expires: outNow.Unix() + 3600, Envelope: []byte("sealed"), Subject: "c 1", AnswerSettles: t == party.TypeSigningRequest}
}

func outboxWith(t *testing.T, typ party.Type) *Outbox {
	t.Helper()
	b := RestoreOutbox(nil)
	queue := func() error { return b.Queue(outNow, me, me, sealedItem(typ)) }
	if typ == party.TypeRotation { // the one way in that marks it
		queue = func() error { return b.Announce(outNow, keeper, nil, sealedItem(typ)) }
	}
	if err := queue(); err != nil {
		t.Fatal(err)
	}
	return b
}

func stateOf(t *testing.T, b *Outbox, now time.Time) State {
	t.Helper()
	it, ok := b.Item(outID)
	if !ok {
		return "gone"
	}
	return it.State(now)
}

// outMoves is everything that can happen to an item, by name.
var outMoves = map[string]func(b *Outbox, now time.Time){
	"written":            func(b *Outbox, now time.Time) { b.Handed(outID, ByFile, now) },
	"sent":               func(b *Outbox, now time.Time) { b.Handed(outID, ByNetwork, now) },
	"refused":            func(b *Outbox, now time.Time) { b.Refuse(outID, ByNetwork, "no", now) },
	"no word":            func(b *Outbox, now time.Time) { b.NotAcknowledged(outID, now) },
	"acked":              func(b *Outbox, now time.Time) { b.Acknowledged(outID, now) },
	"receipt":            func(b *Outbox, now time.Time) { b.Receipt(outID, peer, now, now) },
	"receipt of another": func(b *Outbox, now time.Time) { b.Receipt(outID, keeper, now, now) },
	"answered":           func(b *Outbox, now time.Time) { b.Answered(outID, "", now) },
	"declined":           func(b *Outbox, now time.Time) { b.Answered(outID, "no", now) },
	"unchecked":          func(b *Outbox, now time.Time) { b.Unchecked(outID, now) },
	"closed":             func(b *Outbox, now time.Time) { b.CloseSubjects(func(s Subject) bool { return s == "c 1" }, now) },
	"slot withdrawn":     func(b *Outbox, now time.Time) { b.WithdrawSubject("c 1", now) },
	"removed":            func(b *Outbox, now time.Time) { _, _ = b.Remove(outID, true, now) },
	"given":              func(b *Outbox, now time.Time) { b.Given(outID, keeper, now) },
	"held": func(b *Outbox, now time.Time) {
		_, _, _ = b.HolderSaid(keeper, sha256.Sum256([]byte("sealed")), true, func(party.Fingerprint) bool { return true }, now)
	},
	"holder ended": func(b *Outbox, now time.Time) {
		_, _ = b.EndHolders(func(_, _ party.Fingerprint) bool { return false })
	},
	"again":    func(b *Outbox, now time.Time) { _, _ = b.Again(outID, now) },
	"rearmed":  func(b *Outbox, now time.Time) { b.RearmUnanswered(nil); b.RearmAnnouncements(now); b.RetryRefused() },
	"tidied":   func(b *Outbox, now time.Time) { b.tidy(now) },
	"ran out":  func(b *Outbox, now time.Time) { b.tidy(now.Add(2 * time.Hour)) },
	"forsaken": func(b *Outbox, now time.Time) { b.Forsake(peer) },
}

// delivering are the only things that make an item delivered or declined: the word of
// the recipient's own device.
var delivering = map[string]State{"acked": Delivered, "receipt": Delivered, "answered": Delivered, "declined": Declined}

// Whatever happened before, only the recipient's device makes an item delivered, and
// nothing but its operator's own answer or removal takes that back.
//
// spec: SPO-Xmail-INV-003, SPO-Xmail-OUT-001, SPO-Xmail-OUT-003
func TestNoItemIsDeliveredEarly(t *testing.T) {
	names := []string{}
	for n := range outMoves {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, typ := range []party.Type{party.TypeSigningRequest, party.TypeSigningResponse, party.TypeNote, party.TypeRotation, party.TypeHoldReceipt} {
		for _, first := range names {
			for _, second := range names {
				b := outboxWith(t, typ)
				was := Waiting
				for i, name := range []string{first, second} {
					outMoves[name](b, outNow.Add(time.Duration(i+1)*time.Second))
					is := stateOf(t, b, outNow.Add(time.Minute))
					if _, may := delivering[name]; (is == Delivered || is == Declined) && !may && is != was {
						t.Errorf("%s: %s then %s: %s became %s", typ, first, second, was, is)
					}
					if want, may := delivering[name]; may && was == Waiting && is != want && is != "gone" {
						t.Errorf("%s: %s then %s: %s, want %s", typ, first, second, is, want)
					}
					was = is
				}
			}
		}
	}
}

// The subject and the rules of its way are given when an item is queued, and nothing
// that happens to it changes them.
//
// spec: SPO-Xmail-INV-871, SPO-Xparty-PRE-004, SPO-Xparty-INV-017, SPO-Xparty-INV-038
func TestTheRulesOfItsWayStay(t *testing.T) {
	for i := range 8 {
		in := sealedItem(party.TypeRotation)
		in.NeverOverNetwork, in.AnswerSettles = i&1 != 0, i&2 != 0
		announced := i&4 != 0
		for name, move := range outMoves {
			b := RestoreOutbox(nil)
			err := errors.New("not queued")
			if announced {
				err = b.Announce(outNow, keeper, nil, in)
			} else {
				err = b.Queue(outNow, me, me, in)
			}
			if err != nil {
				t.Fatal(err)
			}
			move(b, outNow.Add(time.Second))
			if it, ok := b.Item(outID); ok && (it.Subject != in.Subject || it.NeverOverNetwork != in.NeverOverNetwork || it.AnswerSettles != in.AnswerSettles || it.SealedByOldIdentity != announced) {
				t.Errorf("%s: %+v", name, it)
			}
		}
	}
}

// Whether an item waits for its answer after an older connection took it is said when
// it is queued, and its type decides nothing.
//
// spec: SPO-Xparty-INV-017
func TestAnAnswerSettlesWhatSaysSo(t *testing.T) {
	for _, typ := range []party.Type{party.TypeSigningRequest, party.TypeNote} {
		for _, settles := range []bool{true, false} {
			b, in := RestoreOutbox(nil), sealedItem(typ)
			in.AnswerSettles = settles
			if err := b.Queue(outNow, me, me, in); err != nil {
				t.Fatal(err)
			}
			b.Handed(outID, ByNetwork, outNow)
			if len(b.Pending(outNow)) == 1 != settles || len(b.Offered(ByNetwork, outNow)) != 0 {
				t.Errorf("%s, %v: sent", typ, settles)
			}
			b.RearmUnanswered(&peer)
			if len(b.Offered(ByNetwork, outNow)) == 1 != settles {
				t.Errorf("%s, %v: armed again", typ, settles)
			}
		}
	}
}

// The recipient's receipt counts once, not before the item was queued and not later
// than now, whatever the time it states.
//
// spec: SPO-Xmail-IF-043, SPO-Xmail-OUT-003
func TestAReceiptCountsOnce(t *testing.T) {
	for _, c := range []struct{ created, want int64 }{{-900, 0}, {30, 30}, {9000, 60}} {
		b := outboxWith(t, party.TypeNote)
		b.Events()
		now := outNow.Add(time.Minute)
		if typ, changed := b.Receipt(outID, peer, outNow.Add(time.Duration(c.created)*time.Second), now); !changed || typ != string(party.TypeNote) {
			t.Fatalf("%v: %q %v", c, typ, changed)
		}
		it, _ := b.Item(outID)
		if it.AckedAt != outNow.Unix()+c.want {
			t.Errorf("created %d: delivered at %d, want %d", c.created, it.AckedAt-outNow.Unix(), c.want)
		}
		if _, changed := b.Receipt(outID, peer, now, now.Add(time.Hour)); changed {
			t.Error("a second receipt changed the item")
		}
		if ev := b.Events(); len(ev) != 1 || ev[0].Kind != "outbox-item-delivered" {
			t.Errorf("events: %+v", ev)
		}
	}
}

// What the outbox gives away changes nothing in it, and what is put in brings no word
// on its delivery.
func TestTheOutboxIsChangedByItsRootOnly(t *testing.T) {
	b := RestoreOutbox(nil)
	in := sealedItem(party.TypeNote)
	in.Sent, in.Delivered, in.AckedAt, in.DeclinedAt, in.WithdrawnAt, in.SealedByOldIdentity, in.From = true, true, 5, 5, 5, true, hexFP(keeper)
	in.Holders, in.Refused, in.Padded = []ItemHolder{{HeldAt: 5}}, &OutRefusal{}, []byte("x")
	if err := b.Queue(outNow, me, me, in); err != nil {
		t.Fatal(err)
	}
	in.Envelope[0] = 'X'
	it, _ := b.Item(outID)
	if it.State(outNow) != Waiting || it.SealedByOldIdentity || it.From != hexFP(me) || it.Holders != nil || it.Refused != nil || it.Padded != nil || string(it.Envelope) != "sealed" {
		t.Errorf("%+v", it)
	}
	b.Given(outID, keeper, outNow)
	b.Refuse(outID, ByNetwork, "no", outNow)
	for _, l := range [][]OutItem{b.Items(), b.Pending(outNow), b.Due(outNow), b.Offered(ByFile, outNow)} {
		if len(l) != 1 {
			t.Fatalf("%d items", len(l))
		}
		l[0].AckedAt, l[0].Envelope[0], l[0].Holders[0].HeldAt, l[0].Refused.Reason = 9, 'X', 9, "changed"
	}
	if it, _ := b.Item(outID); it.AckedAt != 0 || string(it.Envelope) != "sealed" || it.Holders[0].HeldAt != 0 || it.Refused.Reason != "no" {
		t.Errorf("a copy reached the item: %+v", it)
	}
}

// spec: SPO-Xparty-INV-038, SPO-Xmail-SEC-001, SPO-Xmail-SEC-007
func TestWhatMayEnterAndLeaveTheOutbox(t *testing.T) {
	b := RestoreOutbox(nil)
	if err := b.Queue(outNow, me, keeper, sealedItem(party.TypeRotation)); !errors.Is(err, ErrIdentityChanged) || b.Items() != nil {
		t.Errorf("sealed by another identity: %v", err)
	}
	if err := b.Announce(outNow, keeper, nil, sealedItem(party.TypeNote)); err == nil || b.Items() != nil {
		t.Error("a note entered as an announcement")
	}
	cold := sealedItem(party.TypeSigningRequest)
	cold.NeverOverNetwork = true
	if err := b.Queue(outNow, me, me, cold); err != nil {
		t.Fatal(err)
	}
	if it, _ := b.Item(outID); len(b.Due(outNow)) != 0 || len(b.Offered(ByNetwork, outNow)) != 0 || len(b.Offered(ByFile, outNow)) != 1 || it.MayCarry(true, outNow) {
		t.Error("a request for a pool cold key goes over a network or through a holder")
	}
	// the answers to one party that wait are bounded, and the bound is of that party
	b = RestoreOutbox(nil)
	for i := range MaxHoldWordsPerPeer + 3 {
		about := fmt.Sprint(i)
		if !b.RoomForHoldWord(party.TypeHoldAnswer, peer, about, outNow) {
			if i != MaxHoldWordsPerPeer {
				t.Fatalf("no room at %d", i)
			}
			break
		}
		it := sealedItem(party.TypeHoldAnswer)
		it.ID, it.About = fmt.Sprintf("%032x", i), about
		if err := b.Queue(outNow, me, me, it); err != nil {
			t.Fatal(err)
		}
	}
	if !b.RoomForHoldWord(party.TypeHoldAnswer, keeper, "x", outNow) || !b.RoomForHoldWord(party.TypeHoldReceipt, peer, "x", outNow) {
		t.Error("one party's answers take the room of another, or of its receipts")
	}
	if len(b.Items()) != MaxHoldWordsPerPeer {
		t.Errorf("%d wait", len(b.Items()))
	}
}

// A stored record cannot exempt an item from the sealing rule by carrying the mark on
// something that Announce would not have let in.
//
// spec: SPO-Xparty-INV-038
func TestAStoredMarkIsBelievedOfAnAnnouncementOnly(t *testing.T) {
	stored := func(typ party.Type) OutItem {
		it := sealedItem(typ)
		it.From, it.SealedByOldIdentity = hexFP(keeper), true
		return it
	}
	for _, typ := range []party.Type{party.TypeSigningResponse, party.TypeSigningRequest, party.TypeHoldAnswer, party.TypeCollectionClosed} {
		it, _ := RestoreOutbox([]OutItem{stored(typ)}).Item(outID)
		if it.SealedByOldIdentity || it.SealedBy(me) {
			t.Errorf("a stored %s that another identity sealed is taken for an announcement", typ)
		}
		if err := it.removable(outNow); errors.Is(err, ErrKeepRotation) {
			t.Errorf("a stored %s is kept as an announcement", typ)
		}
	}
	b := RestoreOutbox([]OutItem{stored(party.TypeRotation)})
	if it, _ := b.Item(outID); !it.SealedByOldIdentity || !it.SealedBy(me) {
		t.Error("a stored announcement lost its mark")
	}
	if b.Undelivered(outNow) != 1 {
		t.Error("a stored announcement does not wait")
	}
}
