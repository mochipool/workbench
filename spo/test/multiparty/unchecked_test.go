package multiparty

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// The signer's chain provider gives no answer while a request arrives. Nothing was
// found against the request, so it is not refused: it is kept, unchecked, and
// checked again (finding J4-1).

// uncheckedFixture is a request over the network that spends an input bob's
// provider says nothing about.
func uncheckedFixture(t *testing.T) (f *fixture, in chain.Utxo, h multisig.Handled) {
	t.Helper()
	f = newFixture(t, payAndStake)
	in = chain.Utxo{TxID: chain.TxID{0xaa}, Lovelace: 10_000_000}
	f.utxos.fail = context.DeadlineExceeded
	h = f.send(f.signer(), f.request(f.stakeBody(in), custody.RoleStake, f.bobHash), envelopeport.ViaNetwork)
	if h.Refused || h.Effect != "stored-unchecked" {
		t.Fatalf("handled = %+v, want it kept", h)
	}
	return f, in, h
}

func (f *fixture) notices(t *testing.T) (n int) {
	t.Helper()
	items, err := f.B.Outbox().Pending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.Type != string(party.TypeSigningRefusal) || !it.Notice {
			t.Errorf("an item that is no notice waits for the coordinator: %+v", it)
		}
		n++
	}
	return n
}

// It is listed as unchecked, cannot be reviewed or approved, and nothing is
// refused; when the provider answers, a review checks it and it can be signed.
//
// spec: SPO-Xparty-PRE-007, SPO-Xparty-INV-201, SPO-Xparty-INV-016
func TestUncheckedRequestIsKeptAndCheckedAtReview(t *testing.T) {
	f, in, h := uncheckedFixture(t)
	pend, _ := f.signer().Pending(ctx)
	if len(pend) != 1 || !pend[0].Unchecked || pend[0].UncheckedWhy == "" {
		t.Fatalf("pending = %+v", pend)
	}
	if f.B.HasEvent("request-refused", "") || !f.B.HasEvent("request-not-checked", "deadline") {
		t.Errorf("events: %v", f.B.Events())
	}
	if n := f.notices(t); n != 1 {
		t.Errorf("%d notices", n)
	}
	_, err := f.signer().ReviewRequest(ctx, h.Request)
	if !errors.Is(err, multisig.ErrNotChecked) || errors.Is(err, multisig.ErrCannotReview) {
		t.Fatalf("review: %v", err)
	}
	// the same envelope again changes nothing
	if pend, _ := f.signer().Pending(ctx); len(pend) != 1 {
		t.Fatalf("pending after a failed review = %+v", pend)
	}
	f.utxos.fail = nil
	f.utxos.put(f.testnetAddr(other28), in)
	rv := f.review()
	if !rv.Flow.Checked {
		t.Fatalf("flow = %+v", rv.Flow)
	}
	// the provider goes away again between the review and the approval
	a, err := rv.Approval()
	if err != nil {
		t.Fatal(err)
	}
	f.utxos.fail = context.DeadlineExceeded
	if _, err := f.signer().Approve(ctx, a); !errors.Is(err, multisig.ErrNotChecked) || f.B.Gate.Count() != 0 {
		t.Fatalf("approve with no chain view: %v", err)
	}
	f.utxos.fail = nil
	if pend, _ := f.signer().Pending(ctx); len(pend) != 1 || pend[0].Unchecked {
		t.Fatalf("pending = %+v", pend)
	}
	if _, err := f.signer().Approve(ctx, a); err != nil {
		t.Fatal(err)
	}
}

// Recheck is what a session calls: it stops asking a provider that is away, makes
// a request ready, and refuses in silence, body dropped, what a check fails for
// certain.
//
// spec: SPO-Xparty-PRE-007, SPO-Xparty-INV-201, SPO-Xparty-INV-022
func TestUncheckedRequestIsCheckedWhenTheProviderAnswers(t *testing.T) {
	f, in, h := uncheckedFixture(t)
	got, err := f.signer().Recheck(ctx)
	if err != nil || got.Waiting != 1 || len(got.Ready)+len(got.Refused) != 0 {
		t.Fatalf("recheck with the provider away: %+v, %v", got, err)
	}
	f.utxos.fail = nil
	f.utxos.put(f.testnetAddr(other28), in)
	got, err = f.signer().Recheck(ctx)
	if err != nil || len(got.Ready) != 1 || got.Ready[0] != h.Request {
		t.Fatalf("recheck: %+v, %v", got, err)
	}
	if got, err = f.signer().Recheck(ctx); err != nil || len(got.Ready)+got.Waiting != 0 {
		t.Fatalf("a second recheck: %+v, %v", got, err)
	}

	for name, arrange := range map[string]func(f *fixture, in chain.Utxo){
		"spent": func(f *fixture, in chain.Utxo) { f.utxos.put(f.testnetAddr(other28), in); f.utxos.spend(in) },
		"a script": func(f *fixture, in chain.Utxo) {
			f.utxos.put(headerAddr(t, 0x70, bytes.Repeat([]byte{0x5c}, 28)), in)
		},
	} {
		for _, by := range []string{"recheck", "review"} {
			t.Run(name+" by "+by, func(t *testing.T) {
				f, in, h := uncheckedFixture(t)
				f.utxos.fail = nil
				arrange(f, in)
				if by == "recheck" {
					if got, err := f.signer().Recheck(ctx); err != nil || len(got.Refused) != 1 {
						t.Fatalf("recheck: %+v, %v", got, err)
					}
				} else if _, err := f.signer().ReviewRequest(ctx, h.Request); !errors.Is(err, multisig.ErrRefusedNow) {
					t.Fatalf("review: %v", err)
				}
				if pend, _ := f.signer().Pending(ctx); len(pend) != 0 {
					t.Fatalf("still pending: %+v", pend)
				}
				if !f.B.HasEvent("request-refused", "") {
					t.Error("no event for the refusal")
				}
				if n := f.notices(t); n != 1 { // the notice of the arrival, and no word of the refusal
					t.Errorf("%d items for the coordinator", n)
				}
				if raw := f.signerRecord(); bytes.Contains(raw, []byte(`"body":`)) {
					t.Error("the refused request kept its body")
				}
			})
		}
	}
}

// What a check fails for certain is refused on arrival, also when the provider
// gives no answer for another input: unknown hides nothing.
//
// spec: SPO-Xparty-PRE-007
func TestUncheckedRequestDoesNotHideADefiniteFailure(t *testing.T) {
	f := newFixture(t, payAndStake)
	unknown := chain.Utxo{TxID: chain.TxID{0x01}, Lovelace: 10_000_000}
	spent := chain.Utxo{TxID: chain.TxID{0x02}, Lovelace: 10_000_000}
	f.utxos.put(f.testnetAddr(other28), spent)
	f.utxos.spend(spent)
	body := f.builtBody(txbuild.BodySpec{Inputs: []chain.Utxo{unknown, spent}, Outputs: []txbuild.Output{{Address: f.testnetAddr(other28), Lovelace: 19_800_000}}})
	req := f.request(body, custody.RoleStake, f.bobHash)
	f.silentRefusal(f.send(f.signer(), req, envelopeport.ViaNetwork), party.RefuseCannotResolveInputs, req.TxBody)
}

// The notice says that the device could not look at the chain, and nothing about
// what it holds or whom it trusts: a request for a key it does not have, or out of
// scope, gets the same one, and is refused here as before.
//
// spec: SPO-Xparty-INV-201, SPO-Xparty-INV-006
func TestUncheckedNoticeTellsNothingPrivate(t *testing.T) {
	in := chain.Utxo{TxID: chain.TxID{0xaa}, Lovelace: 10_000_000}
	for name, tc := range map[string]struct {
		scope func(*world) party.Scope
		hash  func(f *fixture) chain.KeyHash
	}{
		"a key it does not hold": {payAndStake, func(*fixture) chain.KeyHash { return other28 }},
		"out of scope":           {scoped(true, true, custody.RolePayment), func(f *fixture) chain.KeyHash { return f.bobHash }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, tc.scope)
			f.utxos.fail = context.DeadlineExceeded
			h := f.send(f.signer(), f.request(f.stakeBody(in), custody.RoleStake, tc.hash(f)), envelopeport.ViaNetwork)
			if h.Effect != "refused" {
				t.Fatalf("handled = %+v", h)
			}
			if pend, _ := f.signer().Pending(ctx); len(pend) != 0 {
				t.Fatalf("pending = %+v", pend)
			}
			if n := f.notices(t); n != 1 {
				t.Errorf("%d notices", n)
			}
		})
	}
	// a file that a person carried gets no notice: its carrier sees the state
	f := newFixture(t, payAndStake)
	f.utxos.fail = context.DeadlineExceeded
	body := f.builtBody(txbuild.BodySpec{Inputs: []chain.Utxo{f.own}, Outputs: []txbuild.Output{{Address: f.testnetAddr(other28), Lovelace: 49_800_000}}})
	if h := f.send(f.signer(), f.request(body, custody.RolePayment, f.payHash), envelopeport.ViaFile); h.Effect != "stored-unchecked" {
		t.Fatalf("handled = %+v", h)
	}
	if n := f.notices(t); n != 0 {
		t.Errorf("%d notices for a file", n)
	}
}

// One coordinator can make a signer keep a bounded number of unchecked requests;
// the next is not taken, so its sender's device keeps it. Another coordinator is
// not affected.
//
// spec: SPO-Xparty-INV-201, SPO-Xparty-INV-022
func TestUncheckedRequestsAreBoundedPerCoordinator(t *testing.T) {
	f := newFixture(t, scoped(true, true, custody.RoleStake))
	c2 := f.secondCoordinator()
	f.utxos.fail = context.DeadlineExceeded
	body := rawBody(1500, 1, [][]byte{f.plainOut(f.testnetAddr(other28), 9_800_000)})
	req := func() party.SigningRequest { return f.requestRaw(body, nil, custody.RoleStake, f.bobHash) }
	for i := range party.MaxUncheckedPerSender {
		if h := f.send(f.signer(), req(), envelopeport.ViaNetwork); h.Effect != "stored-unchecked" {
			t.Fatalf("request %d: %+v", i, h)
		}
	}
	over := f.send(f.signer(), req(), envelopeport.ViaNetwork)
	if !over.Refused || !over.Later || !strings.Contains(over.Reason, multisig.ErrQuota.Error()) {
		t.Fatalf("over the bound: %+v", over)
	}
	if n := f.notices(t); n != party.MaxUncheckedPerSender {
		t.Errorf("%d notices", n)
	}
	h, err := f.signer().Handle(ctx, envelopeport.NetworkReceived(partyrig.Seal(t, c2, f.B, req(), 5*time.Minute)))
	if err != nil || h.Effect != "stored-unchecked" {
		t.Fatalf("another coordinator: %+v, %v", h, err)
	}
	if party.MaxUncheckedPerSender >= party.MaxPendingPerSender || party.MaxUncheckedBytesPerSender >= party.MaxUncheckedPerSender*party.DefaultMaxTxSize {
		t.Error("the bounds do not bound")
	}
}

// On the coordinator's side the notice is no refusal: the item says that it
// arrived and is not checked yet, the slot still takes the signature of the same
// request, and nothing says "not checked" after it came.
//
// spec: SPO-Xparty-INV-201, SPO-Xmail-OUT-001
func TestCoordinatorIsToldThatARequestIsNotCheckedYet(t *testing.T) {
	w := newWorld(t, nil)
	w.open()
	bob := w.bobSigner()
	utxos := &utxoSet{fail: context.DeadlineExceeded}
	bob.Resolver = multisig.OwnProvider(utxos)
	co := w.coordinator()
	if _, err := co.RequestSignatures(ctx, multisig.RequestInput{Ref: poolRef}, envelopeport.Transport{}); err != nil {
		t.Fatal(err)
	}
	move := func(from *partyrig.Workspace, to func(ctx context.Context, rcv envelopeport.Received) (multisig.Handled, error)) (h multisig.Handled) {
		t.Helper()
		due, err := from.Outbox().Due(ctx)
		if err != nil || len(due) != 1 {
			t.Fatalf("due = %+v, %v", due, err)
		}
		if err := from.Outbox().Deliver(ctx, due[0].ID, func(_ context.Context, _ party.Fingerprint, env []byte) error {
			var err error
			h, err = to(ctx, envelopeport.NetworkReceived(env))
			return err
		}, func(error) bool { return false }); err != nil {
			t.Fatal(err)
		}
		return h
	}
	status := func() string {
		t.Helper()
		items, err := w.C.Outbox().All(ctx)
		if err != nil || len(items) == 0 { // the closing notice follows the request
			t.Fatalf("outbox = %+v, %v", items, err)
		}
		return mail.Status(items[0].Mail(w.clock.Now()), "bob", mail.Route{}, w.clock.Now())
	}
	if h := move(w.C, bob.Handle); h.Effect != "stored-unchecked" {
		t.Fatalf("bob: %+v", h)
	}
	if s := status(); !strings.HasPrefix(s, "delivered to bob's device") {
		t.Fatalf("status = %q", s)
	}
	if h := move(w.B, co.Handle); h.Effect != "not-checked" || h.Refused {
		t.Fatalf("alice: %+v", h)
	}
	if s := status(); !strings.Contains(s, "arrived on bob's device, not yet checked") || strings.Contains(s, "declined") {
		t.Fatalf("status = %q", s)
	}
	res, err := co.RequestSignatures(ctx, multisig.RequestInput{Ref: poolRef}, envelopeport.Transport{})
	if err != nil || res[len(res)-1].Status != multisig.SlotAlreadyRequested {
		t.Fatalf("asked again: %+v, %v", res, err)
	}
	bob.Resolver = multisig.OwnProvider(partyrig.ForeignInputs{})
	w.reviewAndApprove(bob)
	if h := move(w.B, co.Handle); h.Effect != "filled" {
		t.Fatalf("the signature: %+v", h)
	}
	if s := status(); strings.Contains(s, "not yet checked") {
		t.Fatalf("status after the answer = %q", s)
	}
}
