package multisig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/mailstore"
	"github.com/mochipool/workbench/spo/internal/adapters/partystore"
	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The outbox as the code wrote it before it was an aggregate of domain/mail.
// testdata/outbox.json is a record with an item in every state and with every field;
// testdata/outbox-steps.json is what each operation made of it: the hash of the
// record it wrote, the items that differ, the events and the result. Both were made by
// the earlier code and hold for every later one, so nothing writes them any more. The
// record has another form since (oldForm): the steps are compared in the old one, and
// are run from a record of each form. testdata/outbox-2.json is the same outbox in the
// form that is written now (-update-outbox writes it).
// The steps were written again once, for SPO-Xmail-INV-860: "leaving" was added to what
// a delivery, a flush and a holder's copy record, and nothing else changed.
//
// spec: SPO-Xmail-OUT-001, SPO-Xmail-INV-002, SPO-Xmail-IF-063, SPO-Xmail-INV-870
var updateOutbox = flag.Bool("update-outbox", false, "write testdata/outbox-2.json from the code as it is")

const goldenNow = 1_800_000_000

type gclock struct{ t time.Time }

func (c gclock) Now() time.Time { return c.t }

// gstore is a store in memory. A failed Update changes nothing.
type gstore struct{ m map[ports.NamedRef][]byte }

func (s gstore) Get(r ports.NamedRef) ([]byte, error) {
	b, ok := s.m[r]
	if !ok {
		return nil, ports.ErrNotFound
	}
	return bytes.Clone(b), nil
}
func (s gstore) Exists(r ports.NamedRef) (bool, error) { _, ok := s.m[r]; return ok, nil }
func (s gstore) Put(r ports.NamedRef, b []byte) error  { s.m[r] = bytes.Clone(b); return nil }
func (s gstore) Delete(r ports.NamedRef) error         { delete(s.m, r); return nil }
func (s gstore) PutSecret(r ports.NamedRef, _ *ports.Secret) error {
	s.m[r] = []byte("secret")
	return nil
}
func (s gstore) View(_ context.Context, f func(ports.NamedReader) error) error { return f(s) }
func (s gstore) Update(_ context.Context, f func(ports.NamedWriter) error) error {
	before := maps.Clone(s.m)
	err := f(s)
	if err != nil {
		clear(s.m)
		maps.Copy(s.m, before)
	}
	return err
}

func gid(n byte) party.Identity {
	id := party.Identity{Label: fmt.Sprintf("machine %d", n), Created: time.Unix(goldenNow-1000, 0).UTC()}
	id.Ed25519[0], id.X25519[0] = n, n+100
	return id
}

func gfp(n byte) party.Fingerprint { return gid(n).Fingerprint() }

// The parties: this device, three enrolled ones, one that was revoked, and the
// identity this device rotates to.
const (
	gMe, gBob, gCarol, gDave, gGone, gNew = 1, 2, 3, 4, 5, 6
)

// gkit seals to text that says what it is, so that a record can be compared.
type gkit struct {
	partyport.IdentityKit
	seq *int
}

func (k gkit) ParseDocument(b []byte) (party.Document, error) {
	return party.Document{Identity: gid(b[0])}, nil
}
func (k gkit) Local(context.Context) (partyport.LocalIdentity, error) {
	return glocal{seq: k.seq}, nil
}
func (k gkit) Rotate(_ context.Context, req partyport.RotateRequest) (partyport.GeneratedRotation, error) {
	keys, err := secret.TryTake([]byte("new keys"))
	g := partyport.GeneratedRotation{Keys: keys, Document: []byte{gNew}, Identity: gid(gNew), Old: gfp(gMe)}
	for i, p := range req.Peers {
		g.Announcements = append(g.Announcements, partyport.SealedAnnouncement{To: p.Fingerprint, ID: party.MessageID{0xee, byte(i)},
			Envelope: []byte("announcement for " + p.Name), Expires: req.Now.Add(RotationAnnouncementLifetime)})
	}
	return g, err
}

type glocal struct {
	partyport.LocalIdentity
	seq *int
}

func (l glocal) Identity() party.Identity { return gid(gMe) }
func (l glocal) Destroy()                 {}
func (l glocal) Seal(to party.Identity, b party.Body, now, exp time.Time) ([]byte, party.MessageID, error) {
	*l.seq++
	return []byte(fmt.Sprintf("%s to %s %d..%d %x", b.Type(), to.Label, now.Unix(), exp.Unix(), sha256.Sum256(fmt.Append(nil, b)))), party.MessageID{0xdd, byte(*l.seq)}, nil
}

type gopened struct {
	partyport.OpenedEnvelope
	from byte
	id   byte
	at   int64
}

func (o gopened) Sender() party.Party {
	return party.Party{Identity: gid(o.from), Fingerprint: gfp(o.from)}
}
func (o gopened) ID() party.MessageID { return party.MessageID{0xcc, o.id} }
func (o gopened) Type() party.Type    { return party.TypeHoldReceipt }
func (o gopened) Created() time.Time  { return time.Unix(o.at, 0) }
func (o gopened) Expires() time.Time  { return time.Unix(o.at+86400, 0) }

func gitem(n byte) string { return hexMsg(party.MessageID{n, n, n}) }

var gcoll = [2]string{strings.Repeat("c1", 32), strings.Repeat("c2", 32)}

// goldenItems has every state, every field and every type that a rule names.
func goldenItems() []oldItem {
	const day = 86400
	me, bob, carol, dave := hexFP(gfp(gMe)), hexFP(gfp(gBob)), hexFP(gfp(gCarol)), hexFP(gfp(gDave))
	req, resp, refusal, closed, note := string(party.TypeSigningRequest), string(party.TypeSigningResponse), string(party.TypeSigningRefusal), string(party.TypeCollectionClosed), string(party.TypeNote)
	it := func(n byte, to, typ string, f func(*oldItem)) oldItem {
		o := oldItem{ID: gitem(n), To: to, Type: typ, From: me, Expires: goldenNow + 3*day, Envelope: []byte{'e', n}, QueuedAt: goldenNow - int64(n)*60}
		if f != nil {
			f(&o)
		}
		return o
	}
	done := func(o *oldItem) { o.Sent, o.Delivered = true, true }
	return []oldItem{
		it(1, bob, req, func(o *oldItem) { o.Collection, o.Slot, o.TTL = gcoll[0], 1, 4242 }),
		it(2, bob, req, func(o *oldItem) {
			o.Collection, o.Slot, o.TTL, o.Sent, o.SentAt = gcoll[0], 2, 4242, true, goldenNow-500
		}),
		it(3, carol, req, func(o *oldItem) {
			o.Collection, o.Slot = gcoll[0], 3
			o.Refused = &OutRefusal{At: goldenNow - 100, Via: "network", Reason: "too large"}
		}),
		it(4, bob, req, func(o *oldItem) { o.Collection, o.ColdKey = gcoll[0], true }),
		it(5, carol, req, func(o *oldItem) {
			o.Collection, o.Slot, o.UncheckedAt, o.LastTry, o.Tries = gcoll[0], 5, goldenNow-300, goldenNow-200, 3
		}),
		it(6, bob, note, func(o *oldItem) {
			o.Text, o.Padded = "hello", []byte("padded")
			o.Holders = []ItemHolder{{Keeper: carol, AskedAt: goldenNow - 900, HeldAt: goldenNow - 800}, {Keeper: dave, AskedAt: goldenNow - 700}}
		}),
		it(7, bob, note, func(o *oldItem) { done(o); o.Text, o.WrittenAt = "in a file", goldenNow-400 }),
		it(8, carol, note, func(o *oldItem) { done(o); o.AckedAt, o.Envelope = goldenNow-400, nil }),
		it(9, bob, resp, func(o *oldItem) { o.Collection, o.Slot = gcoll[1], 1 }),
		it(10, bob, refusal, func(o *oldItem) { o.Collection, o.Slot, o.Notice = gcoll[1], 2, true }),
		it(11, bob, refusal, func(o *oldItem) { o.Collection, o.Slot, o.LastTry, o.Tries = gcoll[1], 3, goldenNow-20, 1 }),
		it(12, carol, req, func(o *oldItem) {
			done(o)
			o.Collection, o.Slot, o.AckedAt, o.DeclinedAt, o.DeclineReason, o.Envelope = gcoll[0], 6, goldenNow-600, goldenNow-600, "not mine", nil
		}),
		it(13, bob, req, func(o *oldItem) {
			o.Collection, o.Slot, o.Delivered, o.WithdrawnAt, o.ByOperator, o.LeftBefore, o.Envelope = gcoll[0], 7, true, goldenNow-600, true, true, nil
			o.Holders = []ItemHolder{{Keeper: carol, HeldAt: goldenNow - 900, Ended: true}}
		}),
		it(14, bob, note, func(o *oldItem) { o.Expires, o.LastTry = goldenNow-10, goldenNow-3600 }),
		it(15, bob, note, func(o *oldItem) { o.Expires, o.Expired, o.Envelope = goldenNow-31*day, true, nil }),
		it(16, bob, string(party.TypeRotation), func(o *oldItem) { done(o); o.Rotation, o.From, o.WrittenAt = true, dave, goldenNow-50 }),
		it(17, bob, string(party.TypeHoldTerms), nil),
		it(18, carol, string(party.TypeHoldAnswer), func(o *oldItem) { o.About = "h1" }),
		it(19, bob, string(party.TypeHoldReceipt), func(o *oldItem) { o.About = gitem(99) }),
		it(20, bob, req, func(o *oldItem) {
			o.Collection, o.Slot, o.Delivered, o.QueuedAt, o.Envelope = gcoll[1], 9, true, 0, nil
		}),
		it(21, bob, closed, func(o *oldItem) { o.Collection = gcoll[0] }),
		it(22, bob, string(party.TypeProofRenewal), nil),
		it(23, hexFP(gfp(gGone)), note, nil),
		it(24, carol, note, func(o *oldItem) { o.From = dave }),
		it(25, dave, string(party.TypeInvite), func(o *oldItem) { done(o); o.SentAt = goldenNow - 40 }),
		it(26, bob, string(party.TypeHoldReceipt), func(o *oldItem) { o.Expires = goldenNow - 5 }),
		it(27, bob, note, func(o *oldItem) { done(o); o.AckedAt, o.Expires, o.Envelope = goldenNow-31*day, goldenNow-30*day, nil }),
	}
}

type grun struct {
	store gstore
	node  Node
	now   time.Time
}

// goldenRun is a workspace that holds record, with what the operations read besides.
func goldenRun(t *testing.T, record []byte, at int64) *grun {
	t.Helper()
	st, now := gstore{map[ports.NamedRef][]byte{}}, time.Unix(at, 0).UTC()
	reg := partystore.Registry{}
	g := party.NewRegistry(nil)
	for n, name := range map[byte]string{gBob: "bob", gCarol: "carol", gDave: "dave", gGone: "gone"} {
		if err := g.Add(party.Party{Identity: gid(n), Fingerprint: gfp(n), Name: name, Roles: []party.Role{party.RoleSigner, party.RoleCoordinator},
			Scope: party.Scope{KeyRoles: []custody.Role{custody.RoleStake}, Unscoped: true}, State: party.StateActive, EnrolledAt: time.Unix(goldenNow-900, 0).UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.Revoke("gone"); err != nil {
		t.Fatal(err)
	}
	coord := signing.Asked{Collections: []signing.AskedSession{{ID: gcoll[0], Slots: map[int]signing.SlotRequest{
		1: {LastRequest: gitem(1), To: hexFP(gfp(gBob))}, 2: {LastRequest: gitem(2), To: hexFP(gfp(gBob))}, 3: {LastRequest: gitem(3), To: hexFP(gfp(gCarol)), Answered: gitem(77)},
		0: {LastRequest: gitem(4), To: hexFP(gfp(gBob))}, 5: {LastRequest: gitem(88), To: hexFP(gfp(gCarol))}}}}}
	signer := signerState{Inbox: signing.Inbox{Requests: []signing.Request{
		{ID: gitem(60), From: hexFP(gfp(gBob)), Collection: gcoll[1], Slot: 1, Body: []byte("body"), Expires: goldenNow + 90000, State: signing.RequestApproved, ResponseID: gitem(9), Response: []byte("r")}}}}
	book := mail.HoldBook{Self: gfp(gMe), Heard: map[party.Fingerprint]party.HoldTerms{gfp(gDave): {Serial: 1, Holds: []party.Fingerprint{gfp(gBob), gfp(gCarol)}}, gfp(gCarol): {Serial: 1, Holds: []party.Fingerprint{gfp(gBob)}}}}
	for _, p := range [][2]byte{{gDave, gBob}, {gDave, gCarol}, {gCarol, gBob}} {
		x, err := mail.NewHoldGrant(gfp(p[0]), gfp(gMe), gfp(p[1]))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := book.Add(x); err != nil {
			t.Fatal(err)
		}
	}
	for _, err := range []error{reg.Save(st, g), st.Put(ports.NamedRef{Name: "local", Kind: ports.PartyIdentity}, []byte{gMe}), writeJSON(st, coordRef, coord), writeJSON(st, signerRef, signer), appmail.SaveHoldBook(st, book)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if record != nil {
		st.m[goldenOutbox] = bytes.Clone(record)
	}
	return &grun{st, goldenNode(st, reg, now), now}
}

func goldenNode(st gstore, reg partystore.Registry, now time.Time) Node {
	return Node{Store: st, Parties: reg, Replay: partystore.Replay{}, Boxes: mailstore.Outboxes{}, Kit: gkit{seq: new(int)}, Clock: gclock{now}}
}

var goldenOutbox = ports.NamedRef{Name: "all", Kind: ports.MultisigOutbox}

type gsend struct{ err func(env string) error }

func (s gsend) Send(_ context.Context, _ party.Fingerprint, env []byte) error {
	if s.err == nil {
		return nil
	}
	return s.err(string(env))
}

// goldenSteps are the operations, by name; at is seconds after goldenNow.
func goldenSteps() (names []string, at map[string]int64, do map[string]func(*grun) (any, error)) {
	ctx := context.Background()
	at, do = map[string]int64{}, map[string]func(*grun) (any, error){}
	add := func(name string, f func(*grun) (any, error)) {
		names = append(names, name)
		do[name] = f
	}
	ids := func(items []OutItem, err error) (any, error) {
		out := []string{}
		for _, it := range items {
			out = append(out, it.ID[:2])
		}
		return out, err
	}
	in := func(f func(r *grun, w ports.NamedWriter) (any, error)) func(*grun) (any, error) {
		return func(r *grun) (out any, err error) {
			err = r.store.Update(ctx, func(w ports.NamedWriter) error { out, err = f(r, w); return err })
			return out, err
		}
	}
	for _, d := range []int64{0, 4 * 86400, 29 * 86400, 34 * 86400, 70 * 86400} {
		name := fmt.Sprintf("all+%dd", d/86400)
		add(name, func(r *grun) (any, error) { return ids(r.node.Outbox().All(ctx)) })
		at[name] = d
	}
	add("look", func(r *grun) (any, error) { return ids(r.node.Outbox().Look(ctx)) })
	add("pending", func(r *grun) (any, error) { return ids(r.node.Outbox().Pending(ctx)) })
	add("due", func(r *grun) (any, error) { return ids(r.node.Outbox().Due(ctx)) })
	add("flush file", func(r *grun) (any, error) { return r.node.Outbox().Flush(ctx, envelopeport.FileTransport(gsend{})) })
	add("flush network", func(r *grun) (any, error) { return r.node.Outbox().Flush(ctx, envelopeport.NetworkTransport(gsend{})) })
	add("flush network, mixed", func(r *grun) (any, error) {
		return r.node.Outbox().Flush(ctx, envelopeport.NetworkTransport(gsend{func(env string) error {
			switch env[1] % 4 {
			case 0:
				return envelopeport.ErrNoRoute
			case 1:
				return fmt.Errorf("%w: too\nlarge", envelopeport.ErrRefusedByTransport)
			case 2:
				return errors.New("broken")
			}
			return nil
		}}))
	})
	add("flush network after the wait", do["flush network"])
	at["flush network after the wait"] = 7200
	add("retry refused", func(r *grun) (any, error) { return r.node.Outbox().RetryRefused(ctx) })
	add("rearm", func(r *grun) (any, error) { return nil, r.node.Outbox().Rearm(ctx) })
	add("rearm rotations", func(r *grun) (any, error) { return r.node.Outbox().RearmRotations(ctx) })
	add("grant hold", func(r *grun) (any, error) {
		return nil, r.node.GrantHold(ctx, HoldRequest{Keeper: "bob", One: "carol"})
	})
	add("end hold", func(r *grun) (any, error) { return nil, r.node.EndHold(ctx, HoldRequest{Keeper: "carol", One: "bob"}) })
	add("ask renewal", func(r *grun) (any, error) { return ids(r.node.AskRenewal(ctx, []string{"bob", "carol"})) })
	add("queue note", func(r *grun) (any, error) {
		return ids(r.node.QueueMail(ctx, []string{"carol"}, party.Note{Text: "hi"}, time.Hour))
	})
	add("rotate", func(r *grun) (any, error) {
		d, err := r.node.RotateDelivering(ctx, "new", func(_ context.Context, a []partyport.SealedAnnouncement) map[party.MessageID]bool {
			return map[party.MessageID]bool{a[1].ID: true}
		})
		return []any{d.Dropped, d.Announced, d.Delivered, d.ClosedRequests, d.VoidedSlots, len(d.EndedHolds)}, err
	})
	add("hold jobs", func(r *grun) (any, error) {
		js, err := r.node.HoldJobs(ctx, func(party.Fingerprint) bool { return true }, func(party.Fingerprint) bool { return true })
		var out []string
		for _, j := range js {
			out = append(out, fmt.Sprintf("%.4s for %.4s: %.2s", hexFP(j.Send), hexFP(j.Party), j.Item.ID))
		}
		return out, err
	})
	goldenInside(add, in)
	for n := byte(1); n <= 27; n++ {
		id := gitem(n)
		add("again "+id[:2], func(r *grun) (any, error) { _, err := r.node.Outbox().Again(ctx, id[:4]); return nil, err })
		add("check remove "+id[:2], func(r *grun) (any, error) { _, err := r.node.CheckRemove(ctx, id[:6]); return nil, err })
		add("remove "+id[:2], func(r *grun) (any, error) {
			res, err := r.node.Remove(ctx, id[:6])
			return []bool{res.Forgotten, res.Told, res.Undecided}, err
		})
		noAck := func(error) bool { return true }
		add("deliver "+id[:2], func(r *grun) (any, error) {
			return nil, r.node.Outbox().Deliver(ctx, id, gsend{}.Send, noAck)
		})
		add("deliver, no word "+id[:2], func(r *grun) (any, error) {
			return nil, r.node.Outbox().Deliver(ctx, id, gsend{func(string) error { return errors.New("lost") }}.Send, noAck)
		})
		add("give to a holder "+id[:2], func(r *grun) (any, error) {
			to, holder := gfp(gBob), gfp(gDave)
			if i := slices.IndexFunc(goldenItems(), func(o oldItem) bool { return o.ID == id }); goldenItems()[i].To == hexFP(gfp(gCarol)) {
				to = gfp(gCarol)
			}
			var sent string
			err := r.node.DoHold(ctx, HoldJob{Send: holder, Party: to, Give: true, Item: OutItem{ID: id}}, func(_ context.Context, _ party.Fingerprint, env []byte) error { sent = string(env); return nil })
			return sent, err
		})
		add("receipt "+id[:2], func(r *grun) (any, error) {
			from := byte(gBob)
			if i := slices.IndexFunc(goldenItems(), func(o oldItem) bool { return o.ID == id }); goldenItems()[i].To == hexFP(gfp(gCarol)) {
				from = gCarol
			}
			h, err := r.node.holding().Take(ctx, gopened{from: from, id: n, at: goldenNow - 90}, party.HoldReceipt{Message: party.MessageID{n, n, n}}, r.now)
			return h.Reason, err
		})
		add("holder says yes "+id[:2], func(r *grun) (any, error) {
			h, err := r.node.holding().Take(ctx, gopened{from: gDave, id: n, at: goldenNow - 90}, party.HoldAnswer{Hash: sha256.Sum256([]byte{'e', n}), Held: true}, r.now)
			return h.Effect, err
		})
	}
	add("holder says no", func(r *grun) (any, error) {
		h, err := r.node.holding().Take(ctx, gopened{from: gCarol, id: 1, at: goldenNow - 90}, party.HoldAnswer{Hash: sha256.Sum256([]byte("padded"))}, r.now)
		return h.Effect, err
	})
	return names, at, do
}

type gstep struct {
	Result  any               `json:"result,omitempty"`
	Error   string            `json:"error,omitempty"`
	Record  string            `json:"record"`            // SHA-256 of the record's bytes
	Changed []json.RawMessage `json:"changed,omitempty"` // items that are new or not as before
	Gone    []string          `json:"gone,omitempty"`
	Events  []string          `json:"events,omitempty"`
	Coord   string            `json:"coordinator"`
	Signer  string            `json:"signer"`
}

func hash8(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:8]) }

func (r *grun) outcome(t *testing.T, before []byte, res any, err error) gstep {
	t.Helper()
	before, after := oldForm(t, before), oldForm(t, r.store.m[goldenOutbox])
	s := gstep{Result: res, Record: hash8(after), Coord: hash8(r.store.m[coordRef]), Signer: hash8(r.store.m[signerRef])}
	if err != nil {
		s.Error = err.Error()
	}
	byID := func(b []byte) (ids []string, m map[string]json.RawMessage) {
		var raw []json.RawMessage
		m = map[string]json.RawMessage{}
		if len(b) > 0 {
			if err := json.Unmarshal(b, &raw); err != nil {
				t.Fatal(err)
			}
		}
		for _, x := range raw {
			var k struct{ ID string }
			if err := json.Unmarshal(x, &k); err != nil {
				t.Fatal(err)
			}
			ids, m[k.ID] = append(ids, k.ID), x
		}
		return ids, m
	}
	was, old := byID(before)
	is, now := byID(after)
	for _, id := range is {
		if !bytes.Equal(old[id], now[id]) {
			s.Changed = append(s.Changed, now[id])
		}
	}
	for _, id := range was {
		if now[id] == nil {
			s.Gone = append(s.Gone, id[:2])
		}
	}
	evs, err := parties.Events(r.store)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		s.Events = append(s.Events, fmt.Sprintf("%s peer=%.9s slot=%d %s %s", e.Kind, e.Peer, e.Slot, e.Reason, e.Detail))
	}
	// the slots of a collection are voided in the order of a map
	for i, j := 0, 0; i < len(s.Events); i = j + 1 {
		for j = i; j < len(s.Events) && strings.HasPrefix(s.Events[j], "request-voided"); j++ {
		}
		slices.Sort(s.Events[i:j])
	}
	return s
}

func TestTheOutboxOfEarlierVersions(t *testing.T) {
	record, err := json.Marshal(goldenItems())
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile("testdata/outbox.json")
	if err != nil || string(old) != string(record)+"\n" {
		t.Fatalf("the record is not the one of the earlier code: %v", err)
	}
	// Loaded from the file and stored again it says the same.
	written := recordOf(t, boxOf(t, old))
	if again := oldForm(t, written); string(again) != string(record) {
		t.Errorf("the record does not survive being read: %s", again)
	}
	if *updateOutbox {
		if err := os.WriteFile("testdata/outbox-2.json", append(bytes.Clone(written), '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	new, err := os.ReadFile("testdata/outbox-2.json")
	if err != nil || string(new) != string(written)+"\n" {
		t.Fatalf("the record is written otherwise than before: %v", err)
	}
	if again := recordOf(t, boxOf(t, new)); !bytes.Equal(again, written) {
		t.Errorf("the new form does not survive being read: %s", again)
	}
	t.Run("old form", func(t *testing.T) { goldenOutcomes(t, func(b []byte) []byte { return b }) })
	t.Run("new form", func(t *testing.T) { goldenOutcomes(t, func(b []byte) []byte { return recordOf(t, boxOf(t, b)) }) })
}

// goldenOutcomes runs every step from the records in one form and compares.
func goldenOutcomes(t *testing.T, form func(old []byte) []byte) {
	type state struct{ State, Status, File string }
	var states []state
	record, err := json.Marshal(goldenItems())
	if err != nil {
		t.Fatal(err)
	}
	record = form(record)
	for _, it := range boxOf(t, record).Items() {
		now := time.Unix(goldenNow, 0)
		name, _ := ItemFileName(it)
		states = append(states, state{string(it.State(now)), mail.Status(it.Mail(now), "bob", mail.Route{}, now), fmt.Sprintf("%s left=%v held=%d", name, it.MayHaveLeft(), len(it.HeldBy(now)))})
	}
	names, at, do := goldenSteps()
	got := map[string]any{"states": states}
	for _, name := range names {
		r := goldenRun(t, record, goldenNow+at[name])
		res, err := do[name](r)
		got[name] = r.outcome(t, record, res, err)
	}
	for _, name := range []string{"all+0d", "rearm", "retry refused", "queue note", "rotate", "hold jobs"} { // a workspace with no outbox yet
		r := goldenRun(t, nil, goldenNow)
		res, err := do[name](r)
		got["empty: "+name] = r.outcome(t, nil, res, err)
	}
	many := goldenItems()
	for n := range 2 * mail.MaxDone { // more that is done than is kept
		many = append(many, oldItem{ID: fmt.Sprintf("aa%030x", n), To: hexFP(gfp(gBob)), Type: "Note", Expires: goldenNow + 9, Delivered: true, AckedAt: goldenNow - 9})
	}
	full, err := json.Marshal(many)
	if err != nil {
		t.Fatal(err)
	}
	full = form(full)
	r := goldenRun(t, full, goldenNow)
	res, err := do["all+0d"](r)
	s := r.outcome(t, full, res, err)
	got["full"] = []any{s.Record, len(s.Gone), s.Events}

	b, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	steps, err := os.ReadFile("testdata/outbox-steps.json")
	if err != nil {
		t.Fatal(err)
	}
	var want, have map[string]json.RawMessage
	if err := errors.Join(json.Unmarshal(steps, &want), json.Unmarshal(b, &have)); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(have) {
		t.Errorf("%d steps, want %d", len(have), len(want))
	}
	for k := range want {
		if !bytes.Equal(want[k], have[k]) {
			t.Errorf("%s: got\n%s\nwant\n%s", k, have[k], want[k])
		}
	}
}
