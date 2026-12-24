package multiparty

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/poolops"
	"github.com/mochipool/workbench/spo/internal/app/session"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/porttest"
	"github.com/mochipool/workbench/spo/test/fakelink"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// The user journeys of the mail between two operators, over the link in memory
// (test/fakelink) and the real stores, envelopes and replay logs.

// device is one operator's running session.
type device struct {
	t    *testing.T
	ws   *partyrig.Workspace
	link *fakelink.Link
	stop func()

	mu  sync.Mutex
	evs []session.Event
}

func deskOf(ws *partyrig.Workspace, signer multisig.Signer) multisig.Desk {
	return multisig.Desk{Coordinator: ws.Coordinator(), Signer: &signer}
}

// startClock tells when the session read the time first, which is its start.
type startClock struct {
	ports.Clock
	once *sync.Once
	read chan struct{}
}

func (c startClock) Now() time.Time {
	now := c.Clock.Now()
	c.once.Do(func() { close(c.read) })
	return now
}

// join starts a session of ws, which knows the other party under name. It returns
// when the session has noted its start: what a test does to the clock afterwards
// happens while the session runs.
func join(t *testing.T, hub *fakelink.Hub, ws, other *partyrig.Workspace, name string, handle multisig.Handler) *device {
	t.Helper()
	d := &device{t: t, ws: ws, link: hub.Link(ws.Identity.Fingerprint, map[string]party.Fingerprint{name: other.Identity.Fingerprint})}
	clock := startClock{ws.Clock, new(sync.Once), make(chan struct{})}
	s := &session.Session{Link: d.link, Outbox: ws.Outbox(), Handle: handle, Clock: clock, Timers: porttest.RealTimers{}, Poll: 10 * time.Millisecond,
		Retry: func(int) time.Duration { return 20 * time.Millisecond },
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
			if err := d.link.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(d.stop)
	<-clock.read
	return d
}

func (d *device) events() []session.Event {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]session.Event(nil), d.evs...)
}

func (d *device) await(what string, ok func(session.Event) bool) session.Event {
	d.t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		for _, e := range d.events() {
			if ok(e) {
				return e
			}
		}
	}
	d.t.Fatalf("%s: no event %q; got %+v", d.ws.Name, what, d.events())
	return session.Event{}
}

func delivered(ty party.Type) func(session.Event) bool {
	return func(e session.Event) bool { return e.Kind == session.Delivered && e.Item.Type == string(ty) }
}

func received(ty party.Type) func(session.Event) bool {
	return func(e session.Event) bool {
		return e.Kind == session.Received && e.Handled.Type == ty && !e.Handled.Refused
	}
}

func count(evs []session.Event, ok func(session.Event) bool) int {
	n := 0
	for _, e := range evs {
		if ok(e) {
			n++
		}
	}
	return n
}

func inbox(t *testing.T, ws *partyrig.Workspace) []mail.Entry {
	t.Helper()
	var out []mail.Entry
	if err := ws.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		out, err = appmail.Entries(r)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func notes(es []mail.Entry) []string {
	var out []string
	for _, e := range es {
		if e.Type == party.TypeNote {
			out = append(out, e.Text)
		}
	}
	return out
}

// status is what the operator of ws reads for the only item of that type.
func status(t *testing.T, ws *partyrig.Workspace, to *partyrig.Workspace, name string, ty party.Type) string {
	t.Helper()
	items, err := ws.Outbox().All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var routes map[party.Fingerprint]mail.Route
	if err := ws.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		routes, err = appmail.Routes(r)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now := ws.Clock.Now()
	out := ""
	for _, it := range items {
		if it.Type == string(ty) {
			if out != "" {
				t.Fatalf("more than one %s", ty)
			}
			out = mail.Status(it.Mail(now), name, routes[to.Identity.Fingerprint], now)
		}
	}
	if out == "" {
		t.Fatalf("no %s in the outbox of %s", ty, ws.Name)
	}
	return out
}

func send(t *testing.T, ws *partyrig.Workspace, to, text string, ttl time.Duration) {
	t.Helper()
	if _, err := ws.Node().QueueMail(ctx, []string{to}, party.Note{Text: text}, ttl); err != nil {
		t.Fatal(err)
	}
}

func (w *world) ask() {
	w.t.Helper()
	if _, err := w.C.Coordinator().RequestSignatures(ctx, multisig.RequestInput{Ref: poolRef, Purpose: "register mypool"}, multisig.Transport{}); err != nil {
		w.t.Fatal(err)
	}
}

// Journey (a): both are online. The request goes, the operator approves in
// another command while the session runs, and the collection is assembled.
//
// spec: SPO-Xmail-IF-003, SPO-Xmail-INV-003, SPO-Xmail-OUT-001, SPO-Xmail-INV-005
func TestMailBothOnlineRequestApproveAssembled(t *testing.T) {
	w := newWorld(t, nil)
	w.open()
	hub := fakelink.NewHub()
	bob := w.bobSigner()
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	b := join(t, hub, w.B, w.C, "coordinator", deskOf(w.B, bob).Handle)
	w.ask()
	b.await("the request", received(party.TypeSigningRequest))
	c.await("the acknowledgement of the request", delivered(party.TypeSigningRequest))
	if s := status(t, w.C, w.B, "bob", party.TypeSigningRequest); s != "delivered to bob's device at 2027-01-15 08:00 UTC" {
		t.Error(s)
	}
	w.reviewAndApprove(bob)
	e := c.await("the signature", received(party.TypeSigningResponse))
	if e.Handled.Effect != "filled" || !e.Handled.Complete {
		t.Fatalf("%+v", e.Handled)
	}
	b.await("the acknowledgement of the answer", delivered(party.TypeSigningResponse))
	for _, slot := range w.collection().Slots {
		if !slot.Filled() {
			t.Errorf("%s is not filled", slot.Name)
		}
	}
	if w.sub.count() != 0 {
		t.Error("a session submitted a transaction")
	}
	res, err := w.registerPool().Run(ctx, poolops.RegisterRequest{Pool: "mypool", Payer: "pay"})
	if err != nil || !res.Submitted {
		t.Fatalf("the assembled registration: %+v %v", res, err)
	}
	if in := inbox(t, w.C); len(in) != 1 || in[0].Type != party.TypeSigningResponse || in[0].Detail != "the signature is in place" {
		t.Errorf("%+v", in)
	}
}

// Journey (a), the other answer: bob declines and the coordinator reads why.
//
// spec: SPO-Xmail-OUT-001
func TestMailDeclinedRequestSaysSo(t *testing.T) {
	w := newWorld(t, nil)
	w.open()
	hub := fakelink.NewHub()
	bob := w.bobSigner()
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	b := join(t, hub, w.B, w.C, "coordinator", deskOf(w.B, bob).Handle)
	w.ask()
	e := b.await("the request", received(party.TypeSigningRequest))
	if _, err := bob.Refuse(ctx, e.Handled.Request); err != nil {
		t.Fatal(err)
	}
	c.await("the refusal", received(party.TypeSigningRefusal))
	c.await("the acknowledgement", delivered(party.TypeSigningRequest))
	if s := status(t, w.C, w.B, "bob", party.TypeSigningRequest); s != "declined by bob at 2027-01-15 08:00 UTC: "+party.RefuseDeclined.String() {
		t.Error(s)
	}
}

// Journey (b): the recipient is offline. The item waits and says since when; the
// recipient joins, has it once, and the sender reads that it was delivered.
//
// spec: SPO-Xmail-INV-003, SPO-Xmail-INV-005, SPO-Xmail-OUT-001
func TestMailWaitsForAnOfflinePeer(t *testing.T) {
	w := newWorld(t, nil)
	w.open()
	w.ask()
	if s := status(t, w.C, w.B, "bob", party.TypeSigningRequest); s != "waiting: bob has not been online yet" {
		t.Error(s)
	}
	hub := fakelink.NewHub()
	bob := w.bobSigner()
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	b := join(t, hub, w.B, w.C, "coordinator", deskOf(w.B, bob).Handle)
	c.await("the acknowledgement", delivered(party.TypeSigningRequest))
	b.stop()
	c.await("bob is offline", func(e session.Event) bool { return e.Kind == session.Offline })

	w.clock.Advance(3 * time.Hour)
	send(t, w.C, "bobparty", "are you there?", mail.DefaultTTL)
	if s := status(t, w.C, w.B, "bob", party.TypeNote); s != "waiting: bob has not been online since 2027-01-15 08:00 UTC" {
		t.Error(s)
	}
	c.stop() // and the sender's program restarts too: the queue is in the store
	c = join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	b = join(t, hub, w.B, w.C, "coordinator", deskOf(w.B, bob).Handle)
	c.await("the acknowledgement of the note", delivered(party.TypeNote))
	if s := status(t, w.C, w.B, "bob", party.TypeNote); s != "delivered to bob's device at 2027-01-15 11:00 UTC" {
		t.Error(s)
	}
	if in := inbox(t, w.B); len(in) != 2 || in[0].Type != party.TypeSigningRequest || in[1].Text != "are you there?" {
		t.Errorf("%+v", in)
	}
	time.Sleep(100 * time.Millisecond) // several rounds: nothing goes twice
	if n := count(b.events(), func(e session.Event) bool { return e.Kind == session.Received }); n != 1 {
		t.Errorf("%d envelopes arrived in bob's second session, want 1", n)
	}
	if pend, err := bob.Pending(ctx); err != nil || len(pend) != 1 {
		t.Errorf("%v %v", pend, err)
	}
}

// Journey (c): the time to live passes. The item says that it expired, and is not
// delivered late.
//
// spec: SPO-Xmail-INV-001, SPO-Xmail-INV-002, SPO-Xmail-OUT-001
func TestMailExpiredIsShownAndNeverSent(t *testing.T) {
	w := newWorld(t, nil)
	hub := fakelink.NewHub()
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	send(t, w.C, "bobparty", "lunch at noon?", time.Hour)
	w.clock.Advance(2 * time.Hour)
	c.await("expiry", func(e session.Event) bool {
		return e.Kind == session.Expired && e.Item.Type == string(party.TypeNote)
	})
	b := join(t, hub, w.B, w.C, "coordinator", deskOf(w.B, w.bobSigner()).Handle)
	send(t, w.C, "bobparty", "dinner?", time.Hour)
	b.await("the later note", received(party.TypeNote))
	c.await("its acknowledgement", delivered(party.TypeNote))
	if got := notes(inbox(t, w.B)); len(got) != 1 || got[0] != "dinner?" {
		t.Errorf("bob has %q", got)
	}
	items, err := w.C.Outbox().All(ctx)
	if err != nil || len(items) != 2 || items[0].State(w.clock.Now()) != mail.Expired || len(items[0].Envelope) != 0 {
		t.Fatalf("%+v %v", items, err)
	}
	if got := mail.Status(items[0].Mail(w.clock.Now()), "bob", mail.Route{}, w.clock.Now()); got != "expired at 2027-01-15 09:00 UTC: it was not delivered to bob, and it is not sent any more" {
		t.Error(got)
	}
	if !w.C.HasEvent("outbox-item-expired", "not delivered in time") {
		t.Error("no event says that it expired")
	}
}

// Journey (d): the connection is cut after bob's device took the note and before
// the acknowledgement. It is sent again, and bob has it once.
//
// spec: SPO-Xmail-INV-004, SPO-Xmail-INV-005, SPO-Xmail-OUT-001
func TestMailCutMidSendIsRepeatedAndTakenOnce(t *testing.T) {
	w := newWorld(t, nil)
	hub := fakelink.NewHub()
	desk := deskOf(w.B, w.bobSigner())
	first := make(chan struct{})
	var once sync.Once
	cut := func(ctx context.Context, rcv envelopeport.Received) (multisig.Handled, error) {
		h, err := desk.Handle(ctx, rcv)
		once.Do(func() {
			hub.Cut(w.C.Identity.Fingerprint, w.B.Identity.Fingerprint, true) // before the session answers
			close(first)
		})
		return h, err
	}
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	b := join(t, hub, w.B, w.C, "coordinator", cut)
	send(t, w.C, "bobparty", "once", mail.DefaultTTL)
	<-first
	c.await("no acknowledgement", func(e session.Event) bool { return e.Kind == session.NotAcknowledged })
	if s := status(t, w.C, w.B, "bob", party.TypeNote); !strings.HasPrefix(s, "waiting: bob's device did not acknowledge it at ") {
		t.Error(s)
	}
	hub.Cut(w.C.Identity.Fingerprint, w.B.Identity.Fingerprint, false)
	c.await("the acknowledgement", delivered(party.TypeNote))
	b.await("the repeat", func(e session.Event) bool { return e.Kind == session.Received && e.Handled.Repeat })
	if got := notes(inbox(t, w.B)); len(got) != 1 {
		t.Errorf("bob has %q", got)
	}
}

// Journey (e): a revoked party gets nothing and is not heard, over the link or
// around it.
//
// spec: SPO-Xmail-SEC-002
func TestMailRevokedPeer(t *testing.T) {
	w := newWorld(t, nil)
	hub := fakelink.NewHub()
	send(t, w.C, "bobparty", "before the revocation", mail.DefaultTTL)
	w.C.Revoke("bobparty")
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle) // a link that has not noticed yet
	b := join(t, hub, w.B, w.C, "coordinator", deskOf(w.B, w.bobSigner()).Handle)
	send(t, w.B, "coordinator", "let me in", mail.DefaultTTL)
	c.await("the refusal", func(e session.Event) bool { return e.Kind == session.Received && e.Handled.Refused })
	if in := inbox(t, w.C); len(in) != 0 {
		t.Errorf("%+v", in)
	}
	if _, err := w.C.Node().QueueMail(ctx, []string{"bobparty"}, party.Note{Text: "x"}, time.Hour); err == nil {
		t.Error("a note to a revoked party was queued")
	}
	time.Sleep(60 * time.Millisecond)
	if n := count(b.events(), func(e session.Event) bool { return e.Kind == session.Received }); n != 0 || len(inbox(t, w.B)) != 0 {
		t.Error("something was sent to a revoked party")
	}
	c.link.Enroll(nil) // the link reads the registry
	c.await("the end of the connection", func(e session.Event) bool { return e.Kind == session.Offline })
}

// Journey (f): service mode. Everything a peer may send arrives while nobody is at
// the keyboard. Nothing is approved, signed or answered, and the operator later finds
// it all.
//
// spec: SPO-Xmail-SEC-003, SPO-Xmail-IF-022, SPO-Xmail-INV-005
func TestMailServiceModeReceivesAndDecidesNothing(t *testing.T) {
	w := newWorld(t, nil)
	w.open()
	w.ask()
	send(t, w.C, "bobparty", "please look at the registration", mail.DefaultTTL)
	if _, err := w.C.Node().AskProof(ctx, "bobparty", 0); err != nil {
		t.Fatal(err)
	}
	hub := fakelink.NewHub()
	bob := w.bobSigner()
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	b := join(t, hub, w.B, w.C, "coordinator", deskOf(w.B, bob).Handle)
	for _, ty := range []party.Type{party.TypeSigningRequest, party.TypeNote, party.TypeProofChallenge} {
		c.await(string(ty), delivered(ty))
	}
	time.Sleep(60 * time.Millisecond)
	b.stop()
	if n := w.B.Gate.Count(); n != 0 {
		t.Errorf("the approval gate was asked %d times", n)
	}
	if items, err := w.B.Outbox().All(ctx); err != nil || len(items) != 0 {
		t.Errorf("bob's device answered by itself: %+v %v", items, err)
	}
	in := inbox(t, w.B)
	if len(in) != 3 {
		t.Fatalf("%+v", in)
	}
	for _, e := range in {
		if e.Read {
			t.Errorf("%s is marked read and nobody read it", e.Type)
		}
	}
	if pend, err := bob.Pending(ctx); err != nil || len(pend) != 1 {
		t.Errorf("%v %v", pend, err)
	}
	if rq, err := w.B.Node().ProofRequests(ctx); err != nil || len(rq) != 1 {
		t.Errorf("%v %v", rq, err)
	}
}

// Journey (g): a text message there and back, read and unread.
//
// spec: SPO-Xmail-IF-001, SPO-Xmail-INV-005
func TestMailTextRoundTrip(t *testing.T) {
	w := newWorld(t, nil)
	hub := fakelink.NewHub()
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	b := join(t, hub, w.B, w.C, "coordinator", deskOf(w.B, w.bobSigner()).Handle)
	send(t, w.C, "bobparty", "Shall we retire the old relay?\nI can do it on Friday.", mail.DefaultTTL)
	e := b.await("the note", received(party.TypeNote))
	if e.Handled.Text != "Shall we retire the old relay?\nI can do it on Friday." {
		t.Errorf("%q", e.Handled.Text)
	}
	send(t, w.B, "coordinator", "Yes, Friday.", mail.DefaultTTL)
	c.await("the answer", received(party.TypeNote))
	in := inbox(t, w.C)
	if len(in) != 1 || in[0].Text != "Yes, Friday." || in[0].Read {
		t.Fatalf("%+v", in)
	}
	if err := w.C.Store.Update(ctx, func(wr ports.NamedWriter) error {
		_, err := appmail.MarkRead(wr, hex.EncodeToString(in[0].ID[:4]), true)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if in = inbox(t, w.C); !in[0].Read {
		t.Error("still unread")
	}
	if len(inbox(t, w.B)) != 1 {
		t.Error("a note had another effect")
	}
}

// A device that cannot take something now does not acknowledge it: the sender
// keeps it, sends the rest, and sends it again.
//
// spec: SPO-Xmail-INV-004
func TestMailNotTakenIsKeptAndTheRestGoes(t *testing.T) {
	w := newWorld(t, nil)
	w.open()
	w.ask()
	send(t, w.C, "bobparty", "hello", mail.DefaultTTL)
	hub := fakelink.NewHub()
	bob := w.bobSigner()
	desk := deskOf(w.B, bob)
	var mu sync.Mutex
	ready := false
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	b := join(t, hub, w.B, w.C, "coordinator", func(ctx context.Context, rcv envelopeport.Received) (multisig.Handled, error) {
		mu.Lock()
		defer mu.Unlock()
		d := desk
		if !ready {
			d.Signer, d.NoSigner = nil, errors.New("no chain view")
		}
		return d.Handle(ctx, rcv)
	})
	c.await("the note", delivered(party.TypeNote)) // the request was queued before it
	e := b.await("not taken", func(e session.Event) bool { return e.Kind == session.NotTaken })
	if !errors.Is(e.Err, multisig.ErrNotNow) {
		t.Error(e.Err)
	}
	if in := inbox(t, w.B); len(in) != 1 {
		t.Errorf("%+v", in)
	}
	mu.Lock()
	ready = true
	mu.Unlock()
	c.await("the request", delivered(party.TypeSigningRequest))
}

// Journey: a peer asks for a newer wallet proof before the recorded one ends, gets
// it, and later the device whose wallet key is gone withdraws it. Who marks it is
// the device itself.
//
// spec: SPO-Xmail-IF-061, SPO-Xmail-IF-062
func TestMailProofRenewedThenRevokedByTheDevice(t *testing.T) {
	w := newWorld(t, nil)
	wal, bob, now := walletprooftest.NewWallet(7), w.B.Identity.Fingerprint, w.C.Clock.Now().Unix()
	first := wal.BindingStatement(bob, now, now+86400*3, false)
	if err := w.C.AcceptProof("bobparty", bob, first.Sign1, first.COSEKey); err != nil {
		t.Fatal(err)
	}
	hub := fakelink.NewHub()
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	b := join(t, hub, w.B, w.C, "coordinator", deskOf(w.B, w.bobSigner()).Handle)

	if _, err := w.C.Node().AskRenewal(ctx, []string{"bobparty"}); err != nil {
		t.Fatal(err)
	}
	b.await("the question", received(party.TypeProofRenewal))
	asks, _, err := w.B.Node().Renewals(ctx)
	if err != nil || len(asks) != 1 || asks[0].Has.Unix() != now+86400*3 {
		t.Fatalf("%+v %v", asks, err)
	}
	next := wal.BindingStatement(bob, now, now+86400*60, false)
	if _, err := w.B.Node().QueueMail(ctx, []string{"coordinator"}, party.WalletBinding{Statement: next.Sign1, Key: next.COSEKey}, mail.DefaultTTL); err != nil {
		t.Fatal(err)
	}
	c.await("the newer proof", received(party.TypeWalletBinding))
	if asks, _, err = w.B.Node().Renewals(ctx); err != nil || len(asks) != 0 {
		t.Errorf("an answered question is open: %+v %v", asks, err)
	}
	if err := w.C.AcceptProof("bobparty", bob, next.Sign1, next.COSEKey); err != nil {
		t.Fatal(err)
	}

	l, err := w.B.Kit.Local(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Destroy()
	sig, err := l.SignDeviceRevoke(now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.B.Node().QueueMail(ctx, []string{"coordinator"}, party.DeviceRevoke{NotBefore: now, Signature: sig}, mail.DefaultTTL); err != nil {
		t.Fatal(err)
	}
	if e := c.await("the revoke", received(party.TypeDeviceRevoke)); e.Handled.Refused || !strings.Contains(e.Handled.Reason, "the device itself ends its wallet proof: bobparty") {
		t.Errorf("%+v", e.Handled)
	}
}

func itemOf(t *testing.T, ws *partyrig.Workspace, ty party.Type) multisig.OutItem {
	t.Helper()
	items, err := ws.Outbox().All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(items) - 1; i >= 0; i-- {
		if items[i].Type == string(ty) {
			return items[i]
		}
	}
	t.Fatalf("%s has no %s", ws.Name, ty)
	return multisig.OutItem{}
}

func statusOf(it multisig.OutItem, now time.Time) string {
	return mail.Status(it.Mail(now), "bob", mail.Route{}, now)
}

// Journey: the operator changes their mind about something in the outbox. What waits
// is not sent; a request that was delivered is taken back with a notice, and the same
// party can be asked again.
//
// spec: SPO-Xmail-IF-063, SPO-Xmail-OUT-013
func TestMailTakenOutOfTheOutbox(t *testing.T) {
	w := newWorld(t, nil)
	w.open()
	hub := fakelink.NewHub()
	bob := w.bobSigner()
	send(t, w.C, "bobparty", "never mind", mail.DefaultTTL)
	note := itemOf(t, w.C, party.TypeNote)
	if r, err := w.C.Node().Remove(ctx, note.ID[:8]); err != nil || r.Forgotten || r.Told {
		t.Fatalf("%+v %v", r, err)
	}
	if s := statusOf(itemOf(t, w.C, party.TypeNote), w.clock.Now()); s != "withdrawn by you at 2027-01-15 08:00 UTC: it was not sent to bob" {
		t.Error(s)
	}
	w.ask()
	c := join(t, hub, w.C, w.B, "bobparty", deskOf(w.C, w.C.Signer()).Handle)
	b := join(t, hub, w.B, w.C, "coordinator", deskOf(w.B, bob).Handle)
	b.await("the request", received(party.TypeSigningRequest))
	c.await("the acknowledgement", delivered(party.TypeSigningRequest))
	if got := notes(inbox(t, w.B)); len(got) != 0 {
		t.Errorf("bob has %q", got)
	}
	first := itemOf(t, w.C, party.TypeSigningRequest)
	r, err := w.C.Node().Remove(ctx, first.ID)
	if err != nil || !r.Told {
		t.Fatalf("%+v %v", r, err)
	}
	b.await("the notice", func(e session.Event) bool { return e.Kind == session.Received && e.Handled.Effect == "withdrawn" })
	c.await("its acknowledgement", delivered(party.TypeCollectionClosed))
	if s := statusOf(itemOf(t, w.C, party.TypeSigningRequest), w.clock.Now()); !strings.Contains(s, "bob may have it already") {
		t.Error(s)
	}
	// asked again, without --renew, and answered
	w.ask()
	if again := itemOf(t, w.C, party.TypeSigningRequest); again.ID == first.ID {
		t.Fatal("nobody was asked again")
	}
	until(t, "the second request at bob", func() bool {
		ps, err := bob.Pending(ctx)
		return err == nil && len(ps) == 1 && hex.EncodeToString(ps[0].ID[:]) != first.ID
	})
	w.reviewAndApprove(bob)
	if e := c.await("the signature", received(party.TypeSigningResponse)); e.Handled.Effect != "filled" {
		t.Errorf("%+v", e.Handled)
	}
	b.await("its acknowledgement", delivered(party.TypeSigningResponse))
	// what is done only loses its line; the answered request cannot be taken back
	if r, err := w.C.Node().Remove(ctx, itemOf(t, w.C, party.TypeSigningRequest).ID); err != nil || !r.Forgotten || r.Told {
		t.Errorf("%+v %v", r, err)
	}
	if _, slot := multisig.ItemSlot(r.Item); !w.collection().Slots[slot].Filled() {
		t.Error("the signature is gone")
	}
}

// The peer acknowledges a request in the moment its sender takes it out: it is told,
// once, and also when the acknowledgement is lost.
//
// spec: SPO-Xmail-IF-063, SPO-Xmail-INV-860
func TestMailRequestTakenOutWhileItIsSent(t *testing.T) {
	lost := errors.New("no acknowledgement")
	for name, ack := range map[string]error{"acknowledged": nil, "the acknowledgement is lost": lost} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			w.open()
			w.ask()
			it := itemOf(t, w.C, party.TypeSigningRequest)
			err := w.C.Outbox().Deliver(ctx, it.ID, func(context.Context, party.Fingerprint, []byte) error {
				if r, err := w.C.Node().Remove(ctx, it.ID); err != nil || !r.Told {
					t.Errorf("%+v %v", r, err)
				}
				return ack
			}, func(error) bool { return true })
			if !errors.Is(err, ack) {
				t.Fatal(err)
			}
			want := "delivered to bob's device"
			if ack != nil {
				want = "withdrawn by you at 2027-01-15 08:00 UTC: it is not sent any more, but bob may have it already"
			}
			if s := statusOf(itemOf(t, w.C, party.TypeSigningRequest), w.clock.Now()); !strings.HasPrefix(s, want) {
				t.Error(s)
			}
			items, err := w.C.Outbox().All(ctx)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, x := range items {
				if x.Type == string(party.TypeCollectionClosed) && x.State(w.clock.Now()) == mail.Waiting {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%d notices wait", n)
			}
		})
	}
}

// Security review, round six (X3): a signature that is on its way, to the
// coordinator, to a holder or into a file, was taken back as if it had not left: the
// request waited again and the outbox said "delivered" too.
//
// spec: SPO-Xmail-IF-063, SPO-Xmail-INV-860
func TestReviewAnAnswerOnItsWayIsNotTakenBack(t *testing.T) {
	answered := func(t *testing.T) (*holdWorld, multisig.OutItem) {
		t.Helper()
		h := newHoldWorld(t)
		h.agree()
		h.open()
		h.ask()
		bob := h.bobSigner()
		if _, err := deskOf(h.B, bob).Handle(ctx, envelopeport.NetworkReceived(itemOf(t, h.C, party.TypeSigningRequest).Envelope)); err != nil {
			t.Fatal(err)
		}
		h.reviewAndApprove(bob)
		return h, itemOf(t, h.B, party.TypeSigningResponse)
	}
	type sender = func(context.Context, party.Fingerprint, []byte) error
	for name, way := range map[string]func(h *holdWorld, id string, send sender) error{
		"to the coordinator": func(h *holdWorld, id string, send sender) error {
			return h.B.Outbox().Deliver(ctx, id, send, func(error) bool { return true })
		},
		"to a holder": func(h *holdWorld, id string, send sender) error {
			hank := h.H.Identity.Fingerprint
			jobs, err := h.B.Node().HoldJobs(ctx, func(p party.Fingerprint) bool { return p == hank }, func(p party.Fingerprint) bool { return p != hank })
			if err != nil {
				return err
			}
			for _, j := range jobs {
				if j.Give && j.Item.ID == id {
					return h.B.Node().DoHold(ctx, j, send)
				}
			}
			return fmt.Errorf("no job: %+v", jobs)
		},
		"into a file": func(h *holdWorld, _ string, send sender) error {
			_, err := h.B.Outbox().Flush(ctx, envelopeport.FileTransport(fileOf(send)))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, ans := answered(t)
			tried := false
			if err := way(h, ans.ID, func(context.Context, party.Fingerprint, []byte) error {
				tried = true
				if r, err := h.B.Node().Remove(ctx, ans.ID); !errors.Is(err, multisig.ErrAnswerLeft) {
					t.Errorf("taken back while it was sent: %+v %v", r, err)
				}
				return nil
			}); err != nil || !tried {
				t.Fatal(tried, err)
			}
			if ps, err := h.bobSigner().Pending(ctx); err != nil || len(ps) != 0 {
				t.Errorf("the answered request waits again: %+v %v", ps, err)
			}
		})
	}
	t.Run("nothing was sent", func(t *testing.T) {
		h, ans := answered(t)
		off := errors.New("not connected")
		if err := h.B.Outbox().Deliver(ctx, ans.ID, func(context.Context, party.Fingerprint, []byte) error { return off }, func(error) bool { return false }); !errors.Is(err, off) {
			t.Fatal(err)
		}
		if r, err := h.B.Node().Remove(ctx, ans.ID); err != nil || !r.Undecided {
			t.Errorf("%+v %v", r, err)
		}
	})
	t.Run("taken out first", func(t *testing.T) {
		h, ans := answered(t)
		if _, err := h.B.Node().Remove(ctx, ans.ID); err != nil {
			t.Fatal(err)
		}
		err := h.B.Outbox().Deliver(ctx, ans.ID, func(context.Context, party.Fingerprint, []byte) error {
			t.Error("it was sent")
			return nil
		}, func(error) bool { return true })
		if !errors.Is(err, multisig.ErrNotDue) {
			t.Error(err)
		}
	})
}

// fileOf is the sender of a file transport that hands what it is given to a function.
type fileOf func(context.Context, party.Fingerprint, []byte) error

func (f fileOf) Send(ctx context.Context, to party.Fingerprint, env []byte) error {
	return f(ctx, to, env)
}

// An answer is taken back only before it leaves, and its request waits again. What
// the peer needs to hear is not taken out.
//
// spec: SPO-Xmail-IF-063
func TestMailAnswerTakenOut(t *testing.T) {
	w := newWorld(t, nil)
	w.open()
	w.ask()
	bob := w.bobSigner()
	req := itemOf(t, w.C, party.TypeSigningRequest)
	if _, err := deskOf(w.B, bob).Handle(ctx, envelopeport.NetworkReceived(req.Envelope)); err != nil {
		t.Fatal(err)
	}
	w.reviewAndApprove(bob)
	ans := itemOf(t, w.B, party.TypeSigningResponse)
	if r, err := w.B.Node().Remove(ctx, ans.ID); err != nil || !r.Undecided {
		t.Fatalf("%+v %v", r, err)
	}
	if ps, err := bob.Pending(ctx); err != nil || len(ps) != 1 {
		t.Fatalf("the request does not wait again: %+v %v", ps, err)
	}
	// the same request once more brings no answer out
	if _, err := deskOf(w.B, bob).Handle(ctx, envelopeport.NetworkReceived(req.Envelope)); err != nil {
		t.Fatal(err)
	}
	if s := itemOf(t, w.B, party.TypeSigningResponse).State(w.clock.Now()); s != mail.Withdrawn {
		t.Errorf("the withdrawn signature is %s", s)
	}
	w.reviewAndApprove(bob)
	ans = itemOf(t, w.B, party.TypeSigningResponse)
	lost := errors.New("no acknowledgement")
	_ = w.B.Outbox().Deliver(ctx, ans.ID, func(context.Context, party.Fingerprint, []byte) error { return lost }, func(error) bool { return true })
	if _, err := w.B.Node().Remove(ctx, ans.ID); !errors.Is(err, multisig.ErrAnswerLeft) {
		t.Errorf("a signature that may have left was taken back: %v", err)
	}
	if err := w.C.Outbox().Deliver(ctx, req.ID, func(context.Context, party.Fingerprint, []byte) error { return nil }, func(error) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := w.C.Node().Remove(ctx, req.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.C.Node().Remove(ctx, itemOf(t, w.C, party.TypeCollectionClosed).ID); !errors.Is(err, multisig.ErrKeepNotice) {
		t.Errorf("the notice was taken out: %v", err)
	}
}
