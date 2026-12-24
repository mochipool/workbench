package multisig

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/mailstore"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// oldItem is the stored form of an outbox item while the item named its collection,
// slot, cold key and rotation itself, and the record was the bare list of them. It
// stays as it was: it says what a workspace of that time holds.
type oldItem struct {
	ID            string       `json:"id"`
	To            string       `json:"to"`
	Type          string       `json:"type"`
	From          string       `json:"from,omitempty"`
	Rotation      bool         `json:"rotation,omitempty"`
	Collection    string       `json:"collection,omitempty"`
	Slot          int          `json:"slot,omitempty"`
	Expires       int64        `json:"expires"`
	TTL           uint64       `json:"ttl,omitempty"`
	Envelope      []byte       `json:"envelope"`
	Text          string       `json:"text,omitempty"`
	Padded        []byte       `json:"padded,omitempty"`
	Sent          bool         `json:"sent,omitempty"`
	Delivered     bool         `json:"delivered,omitempty"`
	ColdKey       bool         `json:"coldKey,omitempty"`
	Refused       *OutRefusal  `json:"refused,omitempty"`
	QueuedAt      int64        `json:"queuedAt,omitempty"`
	SentAt        int64        `json:"sentAt,omitempty"`
	WrittenAt     int64        `json:"writtenAt,omitempty"`
	AckedAt       int64        `json:"ackedAt,omitempty"`
	LastTry       int64        `json:"lastTry,omitempty"`
	Tries         int          `json:"tries,omitempty"`
	Leaving       int          `json:"leaving,omitempty"`
	WithdrawnAt   int64        `json:"withdrawnAt,omitempty"`
	ByOperator    bool         `json:"byOperator,omitempty"`
	LeftBefore    bool         `json:"leftBefore,omitempty"`
	DeclinedAt    int64        `json:"declinedAt,omitempty"`
	DeclineReason string       `json:"declineReason,omitempty"`
	Expired       bool         `json:"expired,omitempty"`
	UncheckedAt   int64        `json:"uncheckedAt,omitempty"`
	Notice        bool         `json:"notice,omitempty"`
	Holders       []ItemHolder `json:"holders,omitempty"`
	About         string       `json:"about,omitempty"`
}

// oldForm is a record of the outbox, in whichever form, written in that one, so that
// what the earlier code made of a record can be compared with what is made of it now.
func oldForm(t *testing.T, record []byte) []byte {
	t.Helper()
	if record == nil {
		return nil
	}
	var old []oldItem
	if items := boxOf(t, record).Items(); items != nil {
		old = make([]oldItem, 0, len(items))
		for _, it := range items {
			if it.AnswerSettles != (it.Type == string(party.TypeSigningRequest)) {
				t.Errorf("a %s that its answer settles: %v", it.Type, it.AnswerSettles)
			}
			collection, slot := ItemSlot(it)
			old = append(old, oldItem{ID: it.ID, To: it.To, Type: it.Type, From: it.From, Rotation: it.SealedByOldIdentity, Collection: collection, Slot: slot,
				Expires: it.Expires, TTL: it.TTL, Envelope: it.Envelope, Text: it.Text, Padded: it.Padded, Sent: it.Sent, Delivered: it.Delivered,
				ColdKey: it.NeverOverNetwork, Refused: it.Refused, QueuedAt: it.QueuedAt, SentAt: it.SentAt, WrittenAt: it.WrittenAt, AckedAt: it.AckedAt,
				LastTry: it.LastTry, Tries: it.Tries, Leaving: it.Leaving, WithdrawnAt: it.WithdrawnAt, ByOperator: it.ByOperator, LeftBefore: it.LeftBefore,
				DeclinedAt: it.DeclinedAt, DeclineReason: it.DeclineReason, Expired: it.Expired, UncheckedAt: it.UncheckedAt, Notice: it.Notice,
				Holders: it.Holders, About: it.About})
		}
	}
	b, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func boxOf(t *testing.T, record []byte) *mail.Outbox {
	t.Helper()
	b, err := mailstore.Outboxes{}.Load(gstore{map[ports.NamedRef][]byte{goldenOutbox: record}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func recordOf(t *testing.T, b *mail.Outbox) []byte {
	t.Helper()
	st := gstore{map[ports.NamedRef][]byte{}}
	if err := (mailstore.Outboxes{}).Save(st, b); err != nil {
		t.Fatal(err)
	}
	return st.m[goldenOutbox]
}

// combination is one item of testdata/outbox-combinations.json and what it means.
type combination struct {
	name string
	item oldItem
	// file is the name of its file. ways are who may be given it: the link, an older
	// connection ("network"), a file, a holder.
	file, ways string
	// waits: handed to a connection without acknowledgement it waits for its answer.
	waits bool
	// own: it is sealed by this device's identity, or may leave although it is not.
	own bool
	// closed and slot4: it is withdrawn when the first collection is closed, and when
	// slot 4 of it is taken back.
	closed, slot4 bool
	// audit is the collection and the slot of its entries in the audit log.
	audit string
}

// combinations are all the ways in which a collection, a slot, a cold key and a
// rotation came together in an item.
func combinations() []combination {
	const everywhere = "link network file holder"
	c1, c2 := gcoll[0][:32], gcoll[1][:32] // ids of the right length, so that a file has its name
	it := func(n byte, typ party.Type, collection string, slot int, cold bool) oldItem {
		return oldItem{ID: gitem(n), To: hexFP(gfp(gBob)), Type: string(typ), From: hexFP(gfp(gMe)), Collection: collection, Slot: slot, ColdKey: cold,
			Expires: goldenNow + 86400, Envelope: []byte{'c', n}, QueuedAt: goldenNow - 60}
	}
	announcement := it(12, party.TypeRotation, "", 0, false)
	announcement.Rotation, announcement.From = true, hexFP(gfp(gDave))
	return []combination{
		{"a request", it(1, party.TypeSigningRequest, c1, 4, false), "SigningRequest-c1c1c1c1-4.spo", everywhere, true, true, true, true, c1 + " 4"},
		{"a request for the first slot", it(2, party.TypeSigningRequest, c1, 0, false), "SigningRequest-c1c1c1c1-0.spo", everywhere, true, true, true, false, c1 + " 0"},
		{"a request for a cold key", it(3, party.TypeSigningRequest, c1, 4, true), "SigningRequest-c1c1c1c1-4.spo", "file", true, true, true, true, c1 + " 4"},
		{"a request for a cold key, first slot", it(4, party.TypeSigningRequest, c1, 0, true), "SigningRequest-c1c1c1c1-0.spo", "file", true, true, true, false, c1 + " 0"},
		{"a request of another collection", it(5, party.TypeSigningRequest, c2, 4, false), "SigningRequest-c2c2c2c2-4.spo", everywhere, true, true, false, false, c2 + " 4"},
		{"a signature", it(6, party.TypeSigningResponse, c1, 4, false), "SigningResponse-c1c1c1c1-4.spo", everywhere, false, true, true, true, c1 + " 4"},
		{"a signature of a cold key", it(7, party.TypeSigningResponse, c1, 4, true), "SigningResponse-c1c1c1c1-4.spo", "file", false, true, true, true, c1 + " 4"},
		{"a signature of a cold key, first slot", it(8, party.TypeSigningResponse, c1, 0, true), "SigningResponse-c1c1c1c1-0.spo", "file", false, true, true, false, c1 + " 0"},
		{"a refusal", it(9, party.TypeSigningRefusal, c1, 4, false), "SigningRefusal-c1c1c1c1-4.spo", everywhere, false, true, true, true, c1 + " 4"},
		{"the end of a collection", it(10, party.TypeCollectionClosed, c1, 0, false), "CollectionClosed-c1c1c1c1-0.spo", everywhere, false, true, false, false, c1 + " 0"},
		{"one request taken back", it(11, party.TypeCollectionClosed, c1, 4, false), "CollectionClosed-c1c1c1c1-4.spo", everywhere, false, true, false, false, c1 + " 4"},
		{"an announcement", announcement, "", "link network file", false, true, false, false, " 0"},
		{"an announcement that is not marked", func() oldItem { o := announcement; o.ID, o.Rotation = gitem(13), false; return o }(), "", "link network file", false, false, false, false, " 0"},
		{"a message", it(14, party.TypeNote, "", 0, false), "", everywhere, false, true, false, false, " 0"},
		{"an invitation", it(15, party.TypeInvite, "", 0, false), "", "link network file", false, true, false, false, " 0"},
		{"a question for a newer proof", it(16, party.TypeProofRenewal, "", 0, false), "", everywhere, false, true, false, false, " 0"},
		{"terms of holding", it(17, party.TypeHoldTerms, "", 0, false), "", "link network file", false, true, false, false, " 0"},
		{"an answer of a holder", it(18, party.TypeHoldAnswer, "", 0, false), "", "link network file", false, true, false, false, " 0"},
		{"a receipt", it(19, party.TypeHoldReceipt, "", 0, false), "", everywhere, false, true, false, false, " 0"},
	}
}

// Every combination of the facts that an item of an earlier version named itself, read
// from a record of that version, means what it meant then.
//
// spec: SPO-Xparty-PRE-004, SPO-Xparty-INV-017, SPO-Xparty-INV-038, SPO-Xparty-IF-004, SPO-Xmail-SEC-001, SPO-Xmail-SEC-007
func TestEveryCombinationOfAnOldItem(t *testing.T) {
	var items []oldItem
	for _, c := range combinations() {
		items = append(items, c.item)
	}
	record, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile("testdata/outbox-combinations.json")
	if err != nil || string(old) != string(record)+"\n" {
		t.Fatalf("the record is not the one that the earlier code wrote: %v", err)
	}
	if again := oldForm(t, recordOf(t, boxOf(t, old))); string(again) != string(record) {
		t.Errorf("the record does not survive being read: %s", again)
	}
	for _, c := range combinations() {
		t.Run(c.name, func(t *testing.T) { c.check(t, old) })
		t.Run(c.name+", written again", func(t *testing.T) { c.check(t, recordOf(t, boxOf(t, old))) })
	}
}

func (c combination) check(t *testing.T, record []byte) {
	now, id := time.Unix(goldenNow, 0).UTC(), c.item.ID
	has := func(items []OutItem) bool {
		return slices.ContainsFunc(items, func(it OutItem) bool { return it.ID == id })
	}
	item := func(b *mail.Outbox) OutItem {
		it, ok := b.Item(id)
		if !ok {
			t.Fatal("the item is gone")
		}
		return it
	}
	b := boxOf(t, record)
	it := item(b)
	if name, ok := ItemFileName(it); name != c.file || ok != (c.file != "") {
		t.Errorf("the file is %q, want %q", name, c.file)
	}
	var ways []string
	for way, may := range map[string]bool{"link": has(b.Due(now)), "network": has(b.Offered(mail.ByNetwork, now)), "file": has(b.Offered(mail.ByFile, now)), "holder": it.MayCarry(false, now)} {
		if may {
			ways = append(ways, way)
		}
	}
	want := strings.Fields(c.ways)
	slices.Sort(ways)
	slices.Sort(want)
	if !slices.Equal(ways, want) {
		t.Errorf("may be given to %v, want %v", ways, want)
	}
	if got := it.SealedBy(gfp(gMe)); got != c.own {
		t.Errorf("may leave this device: %v", got)
	}

	b.Handed(id, mail.ByNetwork, now)
	if got := !item(b).Delivered; got != c.waits {
		t.Errorf("handed to a connection, it waits for its answer: %v", got)
	}
	b.RearmUnanswered(nil)
	if got := !item(b).Sent; got != c.waits {
		t.Errorf("it goes out again: %v", got)
	}

	// what the collections do, with the audit log of what is said of it
	ended := func(f func(Node, ports.NamedWriter) error) bool {
		r := goldenRun(t, record, goldenNow)
		if err := f(r.node, r.store); err != nil {
			t.Fatal(err)
		}
		return item(boxOf(t, r.store.m[goldenOutbox])).WithdrawnAt != 0
	}
	if got := ended(func(n Node, w ports.NamedWriter) error {
		return n.closeInOutbox(w, gcoll[0][:32], now)
	}); got != c.closed {
		t.Errorf("withdrawn with its collection: %v", got)
	}
	if got := ended(func(n Node, w ports.NamedWriter) error {
		_, err := n.withdrawSlot(w, gcoll[0][:32], 4, now)
		return err
	}); got != c.slot4 {
		t.Errorf("withdrawn with slot 4: %v", got)
	}
	r := goldenRun(t, record, goldenNow)
	if err := r.node.Outbox().Change(r.store, func(b *mail.Outbox) (bool, error) {
		b.Refuse(id, mail.ByNetwork, "no", now)
		_, ok := b.Acknowledged(id, now)
		return ok, nil
	}); err != nil {
		t.Fatal(err)
	}
	evs, err := parties.Events(r.store)
	if err != nil || len(evs) != 2 {
		t.Fatal(errors.Join(err, fmt.Errorf("%d events", len(evs))))
	}
	for _, e := range evs {
		if got := fmt.Sprintf("%s %d", e.Collection, e.Slot); got != c.audit || e.Peer != c.item.To || !strings.HasPrefix(e.Detail, c.item.Type+" "+id) {
			t.Errorf("the audit log says %q of %+v, want %q", got, e, c.audit)
		}
	}
}
