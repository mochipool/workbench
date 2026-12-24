package multiparty

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/app/session"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/porttest"
	"github.com/mochipool/workbench/spo/test/fakelink"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// Holder peers (ADR 0017). The coordinator (w.C) and bob (w.B) never meet unless a
// test says so; hank (h.H) is enrolled with both and holds.

type holdWorld struct {
	*world
	H   *partyrig.Workspace
	hub *fakelink.Hub
}

func newHoldWorld(t *testing.T) *holdWorld {
	t.Helper()
	return holdWorldOf(t, newWorld(t, nil))
}

func holdWorldOf(t *testing.T, w *world) *holdWorld {
	t.Helper()
	h := &holdWorld{world: w, H: partyrig.New(t, "hank", w.clock, w.chain.Chain), hub: fakelink.NewHub()}
	scope := party.Scope{KeyRoles: []custody.Role{custody.RoleStake}, Unscoped: true}
	both := []party.Role{party.RoleCoordinator, party.RoleSigner}
	w.C.EnrollScoped(h.H, "hank", both, scope)
	w.B.EnrollScoped(h.H, "hank", both, scope)
	h.H.EnrollScoped(w.C, "carl", both, scope)
	h.H.EnrollScoped(w.B, "bob", both, scope)
	h.hub.Cut(w.C.Identity.Fingerprint, w.B.Identity.Fingerprint, true)
	return h
}

func grant(t *testing.T, ws *partyrig.Workspace, q multisig.HoldRequest) {
	t.Helper()
	if err := ws.Node().GrantHold(ctx, q); err != nil {
		t.Fatal(err)
	}
}

var (
	atCarl = multisig.HoldRequest{Keeper: "hank", One: "bobparty"}
	atBob  = multisig.HoldRequest{Keeper: "hank", One: "coordinator"}
	atHank = multisig.HoldRequest{One: "carl", Other: "bob"}
)

// joinPeers starts a session that knows every party ws has enrolled and is active.
func joinPeers(t *testing.T, hub *fakelink.Hub, ws *partyrig.Workspace, handle multisig.Handler) *device {
	t.Helper()
	d := &device{t: t, ws: ws, link: hub.Link(ws.Identity.Fingerprint, enrolledAt(t, ws))}
	s := &session.Session{Link: d.link, Outbox: ws.Outbox(), Handle: handle, Keeper: ws.Node(), Clock: ws.Clock, Timers: porttest.RealTimers{}, Poll: 10 * time.Millisecond,
		HoldAfter: time.Millisecond, Retry: func(int) time.Duration { return 20 * time.Millisecond },
		Event: func(e session.Event) { d.mu.Lock(); d.evs = append(d.evs, e); d.mu.Unlock() }}
	run, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.Run(run) }()
	var once sync.Once
	d.stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("the session of %s: %v", ws.Name, err)
			}
			_ = d.link.Close()
		})
	}
	t.Cleanup(d.stop)
	return d
}

func enrolledAt(t *testing.T, ws *partyrig.Workspace) map[string]party.Fingerprint {
	t.Helper()
	m := map[string]party.Fingerprint{}
	if err := ws.Store.View(ctx, func(r ports.NamedReader) error {
		ps, err := ws.Registry.List(r)
		for _, p := range ps {
			if p.Active() {
				m[p.Name] = p.Fingerprint
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

func (h *holdWorld) carl() *device {
	return joinPeers(h.t, h.hub, h.C, deskOf(h.C, h.C.Signer()).Handle)
}
func (h *holdWorld) bob() *device {
	return joinPeers(h.t, h.hub, h.B, deskOf(h.B, h.bobSigner()).Handle)
}
func (h *holdWorld) hank() *device {
	return joinPeers(h.t, h.hub, h.H, deskOf(h.H, h.H.Signer()).Handle)
}

func effect(x string) func(session.Event) bool {
	return func(e session.Event) bool {
		return e.Kind == session.Received && e.Handled.Effect == x && !e.Handled.Refused
	}
}

func kind(k session.Kind) func(session.Event) bool {
	return func(e session.Event) bool { return e.Kind == k }
}

// until waits for something in a store.
func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("not reached: %s", what)
}

func holds(t *testing.T, ws *partyrig.Workspace) multisig.HoldsView {
	t.Helper()
	v, err := ws.Node().Holds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// heldRecords is what is on the holder's disk, whatever its rules say of it.
func heldRecords(t *testing.T, ws *partyrig.Workspace) (out []mail.HeldItem) {
	t.Helper()
	if err := ws.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		if out, err = appmail.Held(r); err != nil {
			return err
		}
		for _, x := range out {
			if _, err := appmail.HeldEnvelope(r, x.ID); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// agree gives all three grants and lets each pair talk until the two ends know.
func (h *holdWorld) agree() {
	h.t.Helper()
	grant(h.t, h.C, atCarl)
	grant(h.t, h.B, atBob)
	grant(h.t, h.H, atHank)
	c, b, k := h.carl(), h.bob(), h.hank()
	until(h.t, "the agreement of the three", func() bool {
		x, y, z := holds(h.t, h.C), holds(h.t, h.B), holds(h.t, h.H)
		return x.Allowed[0].Ready && y.Allowed[0].Ready && len(z.Offered[0].Missing) == 0
	})
	c.stop()
	b.stop()
	k.stop()
}

func (h *holdWorld) holdsOf(ws *partyrig.Workspace, ty party.Type) string {
	return status(h.t, ws, h.B, "bob", ty)
}

// heldStatus is the status as the operator reads it, with the holder's name.
func heldStatus(t *testing.T, ws *partyrig.Workspace, ty party.Type) string {
	t.Helper()
	items, err := ws.Outbox().All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.Type == string(ty) {
			m := it.Mail(ws.Clock.Now())
			for range it.HeldBy(ws.Clock.Now()) {
				m.HeldBy = append(m.HeldBy, "hank")
			}
			return mail.Status(m, "bob", mail.Route{}, ws.Clock.Now())
		}
	}
	t.Fatalf("no %s", ty)
	return ""
}

// The whole way: carl writes and leaves, hank holds, bob comes later and has it
// once; bob's receipt travels back the same way, and only then carl reads
// "delivered".
//
// spec: SPO-Xmail-IF-040, SPO-Xmail-IF-041, SPO-Xmail-IF-042, SPO-Xmail-IF-043, SPO-Xmail-OUT-003, SPO-Xmail-INV-023
func TestHoldCarriesBetweenTwoWhoNeverMeet(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	send(t, h.C, "bobparty", "see you in the epoch after next", mail.DefaultTTL)

	k := h.hank()
	c := h.carl()
	c.await("given", kind(session.GivenToHolder))
	c.await("hank's word", effect("held"))
	if s := heldStatus(t, h.C, party.TypeNote); s != "waiting: held by hank's device for bob since 2027-01-15 08:00 UTC; no word yet that bob has it" {
		t.Error(s)
	}
	c.stop()
	if v := holds(t, h.H); len(v.Held) != 1 || v.Held[0].From != h.C.Identity.Fingerprint || v.Held[0].To != h.B.Identity.Fingerprint || v.Held[0].Size == 0 {
		t.Fatalf("%+v", v.Held)
	}
	if n := len(inbox(t, h.H)); n != 0 {
		t.Errorf("the holder's inbox has %d entries", n)
	}

	h.clock.Advance(3 * time.Hour)
	b := h.bob()
	e := b.await("the note", received(party.TypeNote))
	if e.Peer != h.H.Identity.Fingerprint || e.Handled.Sender != h.C.Identity.Fingerprint || e.Handled.Keeper != h.H.Identity.Fingerprint {
		t.Errorf("%+v", e)
	}
	k.await("handed over", kind(session.HandedOver))
	b.await("the receipt is held", effect("held"))
	b.stop()
	if s := heldStatus(t, h.C, party.TypeNote); !strings.HasPrefix(s, "waiting: held by hank's device") {
		t.Errorf("before the receipt: %s", s)
	}

	h.clock.Advance(3 * time.Hour)
	c = h.carl()
	c.await("the receipt", effect("hold-receipt"))
	if s := heldStatus(t, h.C, party.TypeNote); s != "delivered to bob's device at 2027-01-15 11:00 UTC" {
		t.Error(s)
	}
	until(t, "nothing is left at the holder", func() bool { return len(heldRecords(t, h.H)) == 0 })
	time.Sleep(100 * time.Millisecond)
	if got := notes(inbox(t, h.B)); len(got) != 1 {
		t.Errorf("bob has %q", got)
	}
	for _, ws := range []*partyrig.Workspace{h.C, h.B, h.H} { // no housekeeping is left behind
		items, err := ws.Outbox().All(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			if mail.Housekeeping(party.Type(it.Type)) {
				t.Errorf("%s keeps a %s", ws.Name, it.Type)
			}
		}
	}
}

// A signing round between two devices that never meet: the request and the
// signature both go through the holder, and the collection is assembled.
//
// spec: SPO-Xmail-IF-042, SPO-Xmail-SEC-007
func TestHoldSigningRoundThroughAHolder(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	h.open()
	h.ask()
	h.hank()
	c := h.carl()
	c.await("held", effect("held"))
	c.stop()
	b := h.bob()
	b.await("the request", received(party.TypeSigningRequest))
	h.reviewAndApprove(h.bobSigner())
	until(t, "the signature is held", func() bool {
		return slices.ContainsFunc(holds(t, h.H).Held, func(x mail.HeldItem) bool { return x.From == h.B.Identity.Fingerprint }) &&
			!strings.HasPrefix(heldStatus(t, h.B, party.TypeSigningResponse), "waiting: bob has not")
	})
	b.stop()
	c = h.carl()
	if e := c.await("the signature", received(party.TypeSigningResponse)); e.Handled.Effect != "filled" || !e.Handled.Complete {
		t.Errorf("%+v", e.Handled)
	}
}

// Bob never comes: the item expires at carl's device and at the holder's, and
// nothing is handed over late.
//
// spec: SPO-Xmail-INV-020, SPO-Xmail-OUT-003
func TestHoldExpiresAtBothAndNothingIsLate(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	send(t, h.C, "bobparty", "lunch?", time.Hour)
	k, c := h.hank(), h.carl()
	c.await("held", effect("held"))
	if v := holds(t, h.H).Held; len(v) != 1 || !v[0].Until.Equal(h.clock.Now().Add(time.Hour)) {
		t.Fatalf("%+v", v)
	}
	k.stop()
	h.clock.Advance(2 * time.Hour)
	c.await("expiry", kind(session.Expired))
	if s := heldStatus(t, h.C, party.TypeNote); s != "expired at 2027-01-15 09:00 UTC: held by hank's device, and no word came that bob has it; it is not sent any more" {
		t.Error(s)
	}
	k, b := h.hank(), h.bob()
	k.await("bob", func(e session.Event) bool { return e.Kind == session.Online && e.Peer == h.B.Identity.Fingerprint })
	until(t, "the holder deleted it", func() bool { return len(heldRecords(t, h.H)) == 0 })
	time.Sleep(100 * time.Millisecond)
	if n := count(b.events(), kind(session.Received)); n != 0 {
		t.Errorf("%d envelopes came late", n)
	}
}

// The holder loses what it holds: carl never read "delivered", and his device
// delivers it itself when he meets bob.
//
// spec: SPO-Xmail-SEC-008, SPO-Xmail-INV-023
func TestHoldDroppedByTheHolderStillGoesDirectly(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	send(t, h.C, "bobparty", "hello", mail.DefaultTTL)
	k, c := h.hank(), h.carl()
	c.await("held", effect("held"))
	k.stop()
	if err := h.H.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, err := appmail.DropHeld(w, func(mail.HeldItem) bool { return true })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	b := h.bob()
	h.hub.Cut(h.C.Identity.Fingerprint, h.B.Identity.Fingerprint, false)
	c.await("delivered", delivered(party.TypeNote))
	b.await("the note", received(party.TypeNote))
}

// Carl meets bob himself while the holder has a copy: bob has it once, and the late
// copy only gives another receipt.
//
// spec: SPO-Xmail-INV-023
func TestHoldDuplicateAfterADirectMeeting(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	send(t, h.C, "bobparty", "twice", mail.DefaultTTL)
	k, c := h.hank(), h.carl()
	c.await("held", effect("held"))
	k.stop()
	h.hub.Cut(h.C.Identity.Fingerprint, h.B.Identity.Fingerprint, false)
	b := h.bob()
	c.await("delivered", delivered(party.TypeNote))
	was := heldStatus(t, h.C, party.TypeNote)
	h.clock.Advance(time.Hour)
	k = h.hank()
	k.await("handed over", kind(session.HandedOver))
	b.await("the repeat", func(e session.Event) bool {
		return e.Kind == session.Received && e.Handled.Repeat && e.Handled.Keeper == h.H.Identity.Fingerprint
	})
	c.await("the receipt", effect("hold-receipt"))
	for _, e := range refusalsOf(t, h.B) {
		if e.Kind != "held-again" || e.Peer != h.H.Identity.Fingerprint.String() {
			t.Errorf("a repeat that the holder brought is recorded as %+v", e)
		}
	}
	if s := heldStatus(t, h.C, party.TypeNote); s != was || !strings.HasPrefix(s, "delivered") {
		t.Errorf("%s, was %s", s, was)
	}
	if got := notes(inbox(t, h.B)); len(got) != 1 {
		t.Errorf("bob has %q", got)
	}
}

// refusalsOf is what the audit log holds of refused envelopes.
func refusalsOf(t *testing.T, ws *partyrig.Workspace) (out []parties.Event) {
	t.Helper()
	if err := ws.Store.View(ctx, func(r ports.NamedReader) error {
		evs, err := parties.Events(r)
		for _, e := range evs {
			if e.Kind == "envelope-refused" || e.Kind == "message-refused" || e.Kind == "held-again" {
				out = append(out, e)
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// A repeat from a holder is recorded of the holder, not of the signer. A
// refusal of the envelope itself is, and names who brought it.
//
// spec: SPO-Xmail-INV-027
func TestReviewRefusalsOfWhatAHolderBrings(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	carl, hank := h.C.Identity.Fingerprint, h.H.Identity.Fingerprint
	note := h.C.SealTo(t, h.B, party.Note{Text: "once"})
	for i := range 5 {
		if x := handle(t, h.B, h.H, party.HoldHandover{From: carl, Envelope: note}); x.Refused != (i > 0) || x.Repeat != (i > 0) || x.Keeper != hank {
			t.Fatalf("%d: %+v", i, x)
		}
	}
	if evs := refusalsOf(t, h.B); len(evs) != 1 || evs[0].Kind != "held-again" || evs[0].Peer != hank.String() || evs[0].Count != 4 {
		t.Fatalf("five handovers of one envelope: %+v", evs)
	}
	bad := h.C.SealTo(t, h.B, party.CollectionClosed{Collection: party.CollectionID{1}, Outcome: party.OutcomeDiscarded})
	if x := handle(t, h.B, h.H, party.HoldHandover{From: carl, Envelope: bad}); !x.Refused || x.Repeat {
		t.Fatalf("%+v", x)
	}
	if evs := refusalsOf(t, h.B); len(evs) != 2 || evs[1].Peer != carl.String() || !strings.Contains(evs[1].Detail, "brought by the holder "+hank.String()) {
		t.Errorf("%+v", evs)
	}
	// the same repeat straight from the signer is recorded
	if x := func() multisig.Handled {
		x, err := deskOf(h.B, h.B.Signer()).Handle(ctx, envelopeport.NetworkReceived(note))
		if err != nil {
			t.Fatal(err)
		}
		return x
	}(); !x.Repeat {
		t.Fatalf("%+v", x)
	}
	if evs := refusalsOf(t, h.B); len(evs) != 3 || evs[2].Peer != carl.String() {
		t.Errorf("%+v", evs)
	}
}

// give is one handover or carry without a session: what a holder or a sender that
// does not follow this program may send.
func handle(t *testing.T, ws *partyrig.Workspace, from *partyrig.Workspace, body party.Body) multisig.Handled {
	t.Helper()
	h, err := deskOf(ws, ws.Signer()).Handle(ctx, envelopeport.NetworkReceived(from.SealTo(t, ws, body)))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func holdRefused(t *testing.T, h multisig.Handled, why string) {
	t.Helper()
	if !h.Refused || !strings.Contains(h.Reason, why) {
		t.Errorf("want a refusal with %q: %+v", why, h)
	}
}

// Whatever a holder does with the envelopes, bob's device checks them as if they
// had come directly, and a holder can say nothing in another's name.
//
// spec: SPO-Xmail-SEC-008, SPO-Xmail-SEC-007, SPO-Xmail-INV-023
func TestHoldHostileHolder(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	carl := h.C.Identity.Fingerprint
	first := h.C.SealTo(t, h.B, party.Note{Text: "first"})
	second := h.C.SealTo(t, h.B, party.Note{Text: "second"})

	// reordered, and one repeated
	for _, env := range [][]byte{second, first, second} {
		if x := handle(t, h.B, h.H, party.HoldHandover{From: carl, Envelope: env}); x.Refused != x.Repeat || x.Sender != carl {
			t.Errorf("%+v", x)
		}
	}
	if got := notes(inbox(t, h.B)); len(got) != 2 {
		t.Errorf("bob has %q", got)
	}
	items, err := h.B.Outbox().All(ctx)
	if n := len(slices.DeleteFunc(items, func(it multisig.OutItem) bool { return it.Type != string(party.TypeHoldReceipt) })); err != nil || n != 2 {
		t.Errorf("%d receipts wait, want one for each message: %v", n, err)
	}

	// changed, invented, or under a wrong name
	broken := slices.Clone(first)
	broken[len(broken)-1] ^= 1
	holdRefused(t, handle(t, h.B, h.H, party.HoldHandover{From: carl, Envelope: broken}), "what it held is refused")
	holdRefused(t, handle(t, h.B, h.H, party.HoldHandover{From: carl, Envelope: h.H.SealTo(t, h.B, party.Note{Text: "as carl"})}), "from another party than it says")
	holdRefused(t, handle(t, h.B, h.H, party.HoldHandover{From: h.H.Identity.Fingerprint, Envelope: h.H.SealTo(t, h.B, party.Note{Text: "own"})}), "does not take mail of that party")
	// late
	h.clock.Advance(2 * time.Hour)
	holdRefused(t, handle(t, h.B, h.H, party.HoldHandover{From: carl, Envelope: first}), "expired")
	// what may not be carried, a wrapped wrapper included
	for _, body := range []party.Body{party.HoldHandover{From: h.H.Identity.Fingerprint, Envelope: first}, party.HoldTerms{Serial: 9}, party.HoldAnswer{Held: true}} {
		holdRefused(t, handle(t, h.B, h.H, party.HoldHandover{From: carl, Envelope: h.C.SealTo(t, h.B, body)}), "is not taken from a holder")
	}
	if got := notes(inbox(t, h.B)); len(got) != 2 {
		t.Errorf("bob has %q", got)
	}

	// The holder says that bob has carl's note. Only bob can say so.
	send(t, h.C, "bobparty", "third", mail.DefaultTTL)
	its, err := h.C.Outbox().All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var id party.MessageID
	for _, it := range its {
		if it.Type == string(party.TypeNote) {
			copy(id[:], mustHex(t, it.ID))
		}
	}
	handle(t, h.C, h.H, party.HoldReceipt{Message: id})
	if s := h.holdsOf(h.C, party.TypeNote); strings.HasPrefix(s, "delivered") {
		t.Errorf("a holder's receipt counted: %s", s)
	}
	handle(t, h.C, h.B, party.HoldReceipt{Message: id})
	if s := h.holdsOf(h.C, party.TypeNote); !strings.HasPrefix(s, "delivered") {
		t.Error(s)
	}
}

// Without the yes of any one of the three, nothing is given, held or taken.
//
// spec: SPO-Xmail-SEC-006, SPO-Xmail-IF-040
func TestHoldNeedsAllThree(t *testing.T) {
	for name, given := range map[string][3]bool{"nobody": {}, "no sender": {false, true, true}, "no recipient": {true, false, true}, "no holder": {true, true, false}} {
		t.Run(name, func(t *testing.T) {
			h := newHoldWorld(t)
			for i, x := range []struct {
				ws *partyrig.Workspace
				q  multisig.HoldRequest
			}{{h.C, atCarl}, {h.B, atBob}, {h.H, atHank}} {
				if given[i] {
					grant(t, x.ws, x.q)
				}
			}
			send(t, h.C, "bobparty", "hello", mail.DefaultTTL)
			k, c := h.hank(), h.carl()
			b := h.bob()
			c.await("hank", kind(session.Online))
			b.await("hank", kind(session.Online))
			time.Sleep(150 * time.Millisecond)
			for _, d := range []*device{c, b, k} {
				if n := count(d.events(), kind(session.GivenToHolder)) + count(d.events(), kind(session.HandedOver)); n != 0 {
					t.Errorf("%s: %d steps of holding", d.ws.Name, n)
				}
				d.stop()
			}
			carl, bob := h.C.Identity.Fingerprint, h.B.Identity.Fingerprint
			env := h.C.SealTo(t, h.B, party.Note{Text: "forced"})
			// a sender that ignores the rule is refused by the holder
			holdRefused(t, handle(t, h.H, h.C, party.HoldCarry{For: bob, Until: h.clock.Now().Add(time.Hour).Unix(), Envelope: env}), "not every one of the three")
			if len(heldRecords(t, h.H)) != 0 {
				t.Error("it is held")
			}
			// and a holder that ignores it by the recipient, when that one did not agree
			if !given[1] {
				holdRefused(t, handle(t, h.B, h.H, party.HoldHandover{From: carl, Envelope: env}), "does not take mail of that party")
				if len(notes(inbox(t, h.B))) != 0 {
					t.Error("bob has it")
				}
			}
			// nobody is told of a party before all agreed
			if v := holds(t, h.C); len(v.Allowed) > 0 && v.Allowed[0].Ready {
				t.Error("carl was told that hank holds")
			}
		})
	}
}

// The limits hold before anything is stored, and the sender is told.
//
// spec: SPO-Xmail-INV-021
func TestHoldQuota(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	carl, bob, end := h.C.Identity.Fingerprint, h.B.Identity.Fingerprint, h.clock.Now().Add(time.Hour)
	// all but one by hand: each real one also makes an answer that has to travel
	if err := h.H.Store.Update(ctx, func(w ports.NamedWriter) error {
		for i := range mail.MaxHeldPerSender - 1 {
			held, err := appmail.Held(w)
			if err != nil {
				return err
			}
			n := mail.HeldItem{ID: fmt.Sprintf("h%02d", i), Hash: [32]byte{byte(i)}, From: carl, To: bob, Size: 1, Since: h.clock.Now(), Until: end}
			if err := appmail.PutHeld(w, held, n, []byte{1}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"holding", "hold-no-room"} {
		x := handle(t, h.H, h.C, party.HoldCarry{For: bob, Until: end.Unix(), Envelope: h.C.SealTo(t, h.B, party.Note{Text: "n"})})
		if x.Refused || x.Effect != want {
			t.Fatalf("want %s: %+v", want, x)
		}
	}
	if n := len(heldRecords(t, h.H)); n != mail.MaxHeldPerSender {
		t.Errorf("%d are held", n)
	}
	// the session of a sender that hears "no room" goes on waiting for bob
	send(t, h.C, "bobparty", "one more", mail.DefaultTTL)
	h.hank()
	c := h.carl()
	c.await("no room", effect("hold-full"))
	if s := h.holdsOf(h.C, party.TypeNote); s != "waiting: bob has not been online yet" {
		t.Error(s)
	}
	// room comes back when their time runs out
	h.clock.Advance(2 * time.Hour)
	c.await("held", effect("held"))
}

// spec: SPO-Xmail-INV-021, SPO-Xmail-INV-020
func TestHoldRefusesWhatIsOverAndCutsTheTime(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	bob, now := h.B.Identity.Fingerprint, h.clock.Now()
	env := h.C.SealTo(t, h.B, party.Note{Text: "n"})
	holdRefused(t, handle(t, h.H, h.C, party.HoldCarry{For: bob, Until: now.Unix(), Envelope: env}), "has run out")
	handle(t, h.H, h.C, party.HoldCarry{For: bob, Until: now.Add(1000 * 24 * time.Hour).Unix(), Envelope: env})
	handle(t, h.H, h.C, party.HoldCarry{For: bob, Until: now.Add(1000 * 24 * time.Hour).Unix(), Envelope: env}) // again: one copy
	if x := heldRecords(t, h.H); len(x) != 1 || !x[0].Until.Equal(now.Add(party.MaxLifetime)) {
		t.Errorf("%+v", x)
	}
	// from a file neither is taken
	for _, body := range []party.Body{party.HoldCarry{For: bob, Until: now.Add(time.Hour).Unix(), Envelope: env}, party.HoldHandover{From: bob, Envelope: env}} {
		x, err := deskOf(h.H, h.H.Signer()).Handle(ctx, envelopeport.FileReceived(h.C.SealTo(t, h.H, body)))
		if err != nil {
			t.Fatal(err)
		}
		holdRefused(t, x, "over the peer link only")
	}
}

// A party is revoked, or a grant is taken back, while something is held.
//
// spec: SPO-Xmail-INV-022
func TestHoldEndsWhileSomethingIsHeld(t *testing.T) {
	setup := func(t *testing.T) *holdWorld {
		h := newHoldWorld(t)
		h.agree()
		send(t, h.C, "bobparty", "hello", mail.DefaultTTL)
		k, c := h.hank(), h.carl()
		c.await("held", effect("held"))
		c.stop()
		k.stop()
		return h
	}
	nothingComes := func(t *testing.T, h *holdWorld) {
		h.hank()
		b := h.bob()
		time.Sleep(150 * time.Millisecond)
		if len(notes(inbox(t, h.B))) != 0 || count(b.events(), received(party.TypeNote)) != 0 {
			t.Error("bob has it")
		}
	}
	t.Run("the holder revokes the sender", func(t *testing.T) {
		h := setup(t)
		h.H.Revoke("carl")
		if n := len(heldRecords(t, h.H)); n != 0 {
			t.Errorf("%d are still held", n)
		}
		nothingComes(t, h)
	})
	t.Run("the holder revokes the recipient", func(t *testing.T) {
		h := setup(t)
		h.H.Revoke("bob")
		if n := len(heldRecords(t, h.H)); n != 0 {
			t.Errorf("%d are still held", n)
		}
		h.hank()
		h.carl()
		until(t, "carl is told", func() bool { return !holds(t, h.C).Allowed[0].Ready })
		if s := h.holdsOf(h.C, party.TypeNote); s != "waiting: bob has not been online yet" {
			t.Error(s)
		}
	})
	t.Run("the recipient revokes the holder", func(t *testing.T) {
		h := setup(t)
		h.B.Revoke("hank")
		nothingComes(t, h)
		if n := len(holds(t, h.B).Allowed); n != 0 {
			t.Errorf("%d grants are left", n)
		}
		if s := heldStatus(t, h.C, party.TypeNote); !strings.HasPrefix(s, "waiting: held by") {
			t.Error(s)
		}
		// carl's own copy still goes
		h.hub.Cut(h.C.Identity.Fingerprint, h.B.Identity.Fingerprint, false)
		h.carl().await("delivered", delivered(party.TypeNote))
	})
	t.Run("the sender revokes the holder", func(t *testing.T) {
		h := setup(t)
		h.C.Revoke("hank")
		if s := h.holdsOf(h.C, party.TypeNote); s != "waiting: bob has not been online yet" {
			t.Error(s)
		}
		// the copy may still arrive, so nothing says for sure that it did not
		h.clock.Advance(mail.DefaultTTL + time.Hour)
		if s := heldStatus(t, h.C, party.TypeNote); !strings.Contains(s, "held by hank's device, and no word came that bob has it") {
			t.Error(s)
		}
		send(t, h.C, "bobparty", "more", mail.DefaultTTL)
		c := h.carl()
		time.Sleep(100 * time.Millisecond)
		if n := count(c.events(), kind(session.GivenToHolder)); n != 0 {
			t.Error("a revoked holder was given something")
		}
	})
	t.Run("the sender takes the grant back", func(t *testing.T) {
		h := setup(t)
		if err := h.C.Node().EndHold(ctx, atCarl); err != nil {
			t.Fatal(err)
		}
		k, c := h.hank(), h.carl()
		k.await("carl's word", effect("hold-terms"))
		if n := len(heldRecords(t, h.H)); n != 0 {
			t.Errorf("%d are still held", n)
		}
		c.stop()
		nothingComes(t, h)
	})
	t.Run("the holder withdraws", func(t *testing.T) {
		h := setup(t)
		if err := h.H.Node().EndHold(ctx, atHank); err != nil {
			t.Fatal(err)
		}
		if n := len(heldRecords(t, h.H)); n != 0 {
			t.Errorf("%d are still held", n)
		}
		h.hank()
		h.carl().await("hank's word", effect("hold-terms"))
		if s := h.holdsOf(h.C, party.TypeNote); strings.Contains(s, "held") {
			t.Error(s)
		}
		if err := h.H.Node().EndHold(ctx, atHank); !errors.Is(err, mail.ErrNoHoldGrant) {
			t.Error(err)
		}
	})
}

// Anything for a pool cold key is never given to a holder, not even by a caller
// that asks for it, and is refused by the recipient when a holder brings it.
//
// spec: SPO-Xmail-SEC-007, SPO-Xmail-SEC-001
func TestHoldNeverCarriesForAColdKey(t *testing.T) {
	h := holdWorldOf(t, newWorldOpt(t, worldOpt{wide: true}))
	h.agree()
	cert, err := h.led.BuildPoolRetirement(pool.RetirementSpec{Pool: h.otherID, Epoch: 20})
	if err != nil {
		t.Fatal(err)
	}
	body := partyrig.Body(t, 1500, cert.Attachment(0))
	ref, err := h.C.Coordinator().Open(ctx, multisig.OpenRequest{Name: "retire-other", Body: body, TTL: 1500, Slots: []signing.Slot{{Name: "otherpool.node", Role: custody.RolePoolCold,
		KeyHash: chain.KeyHash(h.otherID), PartyFingerprint: h.C.FingerprintOf("bobparty")}}})
	if err != nil {
		t.Fatal(err)
	}
	file := partyrig.NewPipe(envelopeport.ViaFile)
	file.Down = true // the request stays in the outbox
	if res, err := h.C.Coordinator().RequestSignatures(ctx, multisig.RequestInput{Ref: ref}, file.Transport()); err != nil || res[0].Status != multisig.SlotRequested {
		t.Fatalf("%+v %v", res, err)
	}
	send(t, h.C, "bobparty", "a message goes", mail.DefaultTTL)
	h.hank()
	c := h.carl()
	if e := c.await("the message is given", kind(session.GivenToHolder)); e.Item.NeverOverNetwork || e.Item.Type != string(party.TypeNote) {
		t.Errorf("%+v", e.Item)
	}
	time.Sleep(100 * time.Millisecond)
	if n := count(c.events(), kind(session.GivenToHolder)); n != 1 {
		t.Errorf("%d items were given, want the message only", n)
	}
	items, err := h.C.Outbox().All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cold := 0
	for _, it := range items {
		if !it.NeverOverNetwork {
			continue
		}
		cold++
		err := h.C.Node().DoHold(ctx, multisig.HoldJob{Send: h.H.Identity.Fingerprint, Party: h.B.Identity.Fingerprint, Give: true, Item: it},
			func(context.Context, party.Fingerprint, []byte) error { t.Error("sent"); return nil })
		if !errors.Is(err, multisig.ErrNotDue) {
			t.Error(err)
		}
	}
	if cold != 1 {
		t.Fatalf("%d cold-key items", cold)
	}

	// A sender that gives one to the holder all the same: bob refuses it as one that
	// came over a network.
	forged := party.SigningRequest{Collection: party.CollectionID{7}, KeyRole: custody.RolePoolCold, KeyHash: [28]byte(h.otherID),
		Operation: "witness-transaction", TxBody: bodyMap(t, body), BodyHash: [32]byte(body.ID), TTLSlot: 1500, NetworkMagic: partyrig.Magic, Purpose: "retire"}
	x := handle(t, h.B, h.H, party.HoldHandover{From: h.C.Identity.Fingerprint, Envelope: partyrig.Seal(t, h.C, h.B, forged, 5*time.Minute)})
	if x.Refused || x.Effect != "refused" || x.Reason != party.RefuseColdKeyOverNetwork.String() {
		t.Errorf("%+v", x)
	}
	if pend, err := h.B.Signer().Pending(ctx); err != nil || len(pend) != 0 {
		t.Errorf("%v %v", pend, err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A holder sees one length for a text message and for a signing request, everybody
// who holds the item has the same bytes, and the recipient judges only what was
// inside. Without padding the lengths differ, which is what it is for.
//
// spec: SPO-Xmail-SEC-021
func TestHoldPaddingHidesWhatIsCarried(t *testing.T) {
	for _, plain := range []bool{false, true} {
		h := newHoldWorld(t)
		h.agree()
		n := h.C.Node()
		n.HoldUnpadded = plain
		send(t, h.C, "bobparty", "short", mail.DefaultTTL)
		h.open()
		h.ask()
		bob, hank := h.B.Identity.Fingerprint, h.H.Identity.Fingerprint
		var given [][]byte
		for range 2 { // asked again, for want of an answer, it gives the same bytes
			jobs, err := n.HoldJobs(ctx, func(fp party.Fingerprint) bool { return fp == hank }, func(fp party.Fingerprint) bool { return fp == bob })
			if err != nil || len(jobs) != 2 {
				t.Fatalf("%d jobs, %v", len(jobs), err)
			}
			for _, j := range jobs {
				if err := n.DoHold(ctx, j, func(_ context.Context, _ party.Fingerprint, env []byte) error {
					given = append(given, env)
					x, err := deskOf(h.H, h.H.Signer()).Handle(ctx, envelopeport.NetworkReceived(env))
					if err != nil || x.Effect != "holding" {
						t.Errorf("%+v %v", x, err)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			h.clock.Advance(mail.HoldAskAgain)
		}
		held := heldRecords(t, h.H)
		if len(held) != 2 {
			t.Fatalf("%d held", len(held))
		}
		if same := held[0].Size == held[1].Size; same == plain {
			t.Errorf("unpadded %v: %d and %d bytes", plain, held[0].Size, held[1].Size)
		}
		if !plain && held[0].Size < 8<<10 {
			t.Errorf("the limits count %d bytes", held[0].Size)
		}
		if same := len(given[0]) == len(given[1]); same == plain {
			t.Errorf("unpadded %v: on the way %d and %d bytes", plain, len(given[0]), len(given[1]))
		}
		b := h.bob()
		k := h.hank()
		b.await("the note", received(party.TypeNote))
		if e := b.await("the request", received(party.TypeSigningRequest)); e.Handled.Refused || e.Handled.Sender != h.C.Identity.Fingerprint {
			t.Errorf("%+v", e.Handled)
		}
		b.stop()
		k.stop()
		if got := notes(inbox(t, h.B)); len(got) != 1 || got[0] != "short" {
			t.Errorf("%q", got)
		}
	}
}

// The filling is no way around a check: what is inside is judged as if it had come
// without, and a padded envelope is taken from a holder only.
//
// spec: SPO-Xmail-SEC-021
func TestHoldPaddingIsNoWayAround(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	carl := h.C.Identity.Fingerprint
	pad := func(from *partyrig.Workspace, env []byte) []byte {
		return from.SealTo(t, h.B, party.HoldPadded{Envelope: env})
	}
	over := func(env []byte) multisig.Handled {
		return handle(t, h.B, h.H, party.HoldHandover{From: carl, Envelope: env})
	}
	note := h.C.SealTo(t, h.B, party.Note{Text: "once"})
	if x := over(pad(h.C, note)); x.Refused || x.Type != party.TypeNote {
		t.Fatalf("%+v", x)
	}
	if x := over(pad(h.C, note)); !x.Refused || !x.Repeat {
		t.Errorf("a repeat in another filling: %+v", x)
	}
	holdRefused(t, over(pad(h.C, h.H.SealTo(t, h.B, party.Note{Text: "as carl"}))), "from another party than it says")
	holdRefused(t, over(pad(h.H, note)), "from another party than it says")
	holdRefused(t, over(pad(h.C, pad(h.C, note))), "is not taken from a holder")
	holdRefused(t, over(pad(h.C, h.C.SealTo(t, h.B, party.HoldTerms{Serial: 9}))), "is not taken from a holder")
	holdRefused(t, over(pad(h.C, []byte("no envelope"))), "what it held is refused")
	for _, rcv := range []envelopeport.Received{envelopeport.NetworkReceived(pad(h.C, h.C.SealTo(t, h.B, party.Note{Text: "direct"}))), envelopeport.FileReceived(pad(h.C, note))} {
		if x, err := deskOf(h.B, h.bobSigner()).Handle(ctx, rcv); err != nil || !x.Refused {
			t.Errorf("a padded envelope that no holder brought: %+v %v", x, err)
		}
	}
	if got := notes(inbox(t, h.B)); len(got) != 1 {
		t.Errorf("%q", got)
	}
}

// A new identity ends the grants that named the old one, on every device; each says
// which, by the names its operator knows.
//
// spec: SPO-Xmail-INV-028
func TestHoldGrantsAreNotCarriedOverARotation(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	done, err := h.C.Node().RotateIdentity(ctx, "carl")
	if err != nil {
		t.Fatal(err)
	}
	if len(done.EndedHolds) != 1 || done.EndedHolds[0] != atCarl {
		t.Errorf("at the one that rotated: %+v", done.EndedHolds)
	}
	items, err := h.C.Outbox().All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		ws   *partyrig.Workspace
		desk multisig.Desk
		name string
		want multisig.HoldRequest
	}{{h.B, deskOf(h.B, h.bobSigner()), "coordinator", atBob}, {h.H, deskOf(h.H, h.H.Signer()), "carl", atHank}} {
		for _, it := range items {
			if it.Type == string(party.TypeRotation) && it.To == hex.EncodeToString(x.ws.Identity.Fingerprint[:]) {
				if r, err := x.desk.Handle(ctx, envelopeport.NetworkReceived(it.Envelope)); err != nil || r.Refused {
					t.Fatalf("%+v %v", r, err)
				}
			}
		}
		res, err := x.ws.Node().AcceptRotation(ctx, x.name, party.RotationAcceptance{Confirmation: done.New.String()[:19], CarryScope: true})
		if err != nil {
			t.Fatal(err)
		}
		got := res.EndedHolds
		if len(got) == 1 && got[0].Keeper == "" && got[0].One == x.want.Other {
			got[0].One, got[0].Other = got[0].Other, got[0].One // the pair has no order
		}
		if len(got) != 1 || got[0] != x.want {
			t.Errorf("at %s: %+v, want %+v", x.ws.Name, res.EndedHolds, x.want)
		}
		if v := holds(t, x.ws); len(v.Allowed)+len(v.Offered) != 0 {
			t.Errorf("a grant survived at %s: %+v", x.ws.Name, v)
		}
	}
}
