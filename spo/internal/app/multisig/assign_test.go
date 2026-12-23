package multisig_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// Who is asked for a slot changes, the transaction and what is signed do not. The
// party asked before is told; its answer has no effect; the other one is asked.
//
// spec: SPO-Xparty-INV-203
func TestASlotIsGivenToAnotherParty(t *testing.T) {
	s := newScene(t, sceneOpt{kind: envelopeport.ViaNetwork})
	before := s.collection()
	s.request()
	if hs := s.bobHandles(); len(hs) != 1 || hs[0].Effect != "stored" {
		t.Fatalf("%+v", hs)
	}
	s.bobApproves() // his answer is under way when alice changes her mind

	got, err := s.C.Coordinator().Assign(ctx, s.ref, "bob.staking", "xav")
	if err != nil || got.From != s.fp("bob") || got.To != s.fp("xav") || !got.Withdrawn || got.Unchanged {
		t.Fatalf("%+v %v", got, err)
	}
	after := s.collection()
	if after.Body.ID != before.Body.ID || after.ID != before.ID || after.Slots[0].KeyHash != before.Slots[0].KeyHash || after.Slots[0].PartyFingerprint != s.fp("xav") || after.Slots[0].Filled() {
		t.Fatalf("%+v", after)
	}
	if !eventWith(events(s.C), "slot-assigned||"+s.fp("xav").String()+"|bob.staking, before: "+s.fp("bob").String()) {
		t.Errorf("no audit event: %q", events(s.C))
	}
	if again, err := s.C.Coordinator().Assign(ctx, s.ref, "bob.staking", "xav"); err != nil || !again.Unchanged {
		t.Errorf("twice: %+v %v", again, err)
	}

	// bob's signature comes: it is late, not an impersonation, and fills nothing
	s.bobFlush()
	if hs := s.coordHandles(); len(hs) != 1 || hs[0].Effect != "late-response" || hs[0].Refused {
		t.Fatalf("%+v", hs)
	}
	if s.collection().Slots[0].Filled() {
		t.Fatal("a withdrawn request filled the slot")
	}
	// the notice reaches him, and the old request is not sent again with it
	if _, err := s.C.Outbox().Flush(ctx, s.cb.Transport()); err != nil {
		t.Fatal(err)
	}
	if hs := s.bobHandles(); len(hs) != 1 || hs[0].Effect != "withdrawn" {
		t.Fatalf("%+v", hs)
	}

	// xavier is asked, and not bob
	res := s.request()
	if !onlyFirstAsked(res) || res[0].Status != multisig.SlotRequested || res[0].Party != s.fp("xav") {
		t.Fatalf("%+v", res)
	}
	s.cb.Take()

	// and back: bob is asked anew, and his new answer counts
	if got, err := s.C.Coordinator().Assign(ctx, s.ref, "bob.staking", "bob"); err != nil || !got.Withdrawn {
		t.Fatalf("%+v %v", got, err)
	}
	s.request()
	var pending int
	for _, h := range func() (out []multisig.Handled) {
		for _, env := range s.cb.Take() {
			if h, err := s.B.Signer().Handle(ctx, partyrig.Received(env, s.cb.Kind)); err == nil {
				out = append(out, h)
			}
		}
		return
	}() {
		if h.Effect == "stored" {
			pending++
		}
	}
	if pending != 1 {
		t.Fatalf("%d requests stored", pending)
	}
	s.bobApproves()
	s.bobFlush()
	if hs := s.coordHandles(); !slices.ContainsFunc(hs, func(h multisig.Handled) bool { return h.Effect == "filled" && h.Complete }) {
		t.Fatalf("%+v", hs)
	}
	if _, err := s.C.Coordinator().Assign(ctx, s.ref, "bob.staking", "xav"); !errors.Is(err, multisig.ErrNotOpen) {
		t.Errorf("a complete collection was changed: %v", err)
	}
}

// A withdrawn request waits for nobody and cannot be approved; one that never left
// causes no notice; what cannot be given away is refused with nothing changed.
//
// spec: SPO-Xparty-INV-203, SPO-Xparty-PRE-004
func TestAWithdrawnRequestAndWhatCannotBeAssigned(t *testing.T) {
	s := newScene(t, sceneOpt{cold: true})
	for _, c := range []struct {
		slot, to string
		want     error
	}{
		{"mypool.node", "xav", multisig.ErrNotAssignable},
		{"nobody.staking", "xav", signing.ErrUnknownSlot},
		{"bob.staking", "stranger", multisig.ErrNotSigner},
	} {
		if _, err := s.C.Coordinator().Assign(ctx, s.ref, c.slot, c.to); !errors.Is(err, c.want) {
			t.Errorf("%s to %s: %v", c.slot, c.to, err)
		}
	}
	if got, err := s.C.Coordinator().Assign(ctx, s.ref, "bob.staking", multisig.AssignedExternal); err != nil || got.Withdrawn || got.To != (party.Fingerprint{}) {
		t.Fatalf("nothing was asked, so nothing is withdrawn: %+v %v", got, err)
	}
	if s.collection().Slots[0].Assigned() {
		t.Error("still assigned")
	}

	s = newScene(t, sceneOpt{})
	s.request()
	s.bobHandles()
	pend, err := s.B.Signer().Pending(ctx)
	if err != nil || len(pend) != 1 {
		t.Fatal(pend, err)
	}
	rv, err := s.B.Signer().ReviewRequest(ctx, pend[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := rv.Approval()
	if got, err := s.C.Coordinator().Assign(ctx, s.ref, "bob.staking", multisig.AssignedExternal); err != nil || !got.Withdrawn {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := s.C.Outbox().Flush(ctx, s.cb.Transport()); err != nil {
		t.Fatal(err)
	}
	if hs := s.bobHandles(); len(hs) != 1 || hs[0].Effect != "withdrawn" {
		t.Fatalf("%+v", hs)
	}
	if left, _ := s.B.Signer().Pending(ctx); len(left) != 0 {
		t.Errorf("still waiting: %+v", left)
	}
	if _, err := s.B.Signer().Approve(ctx, a); !errors.Is(err, multisig.ErrRequestClosed) {
		t.Errorf("a withdrawn request was signed: %v", err)
	}
	// xavier cannot withdraw what alice asked
	s = newScene(t, sceneOpt{})
	s.request()
	s.bobHandles()
	pend, _ = s.B.Signer().Pending(ctx)
	s.B.Enroll(s.X, "xav", []party.Role{party.RoleCoordinator}, []string{s.bech})
	s.X.Enroll(s.B, "bob", []party.Role{party.RoleSigner}, []string{s.bech})
	now := s.clock.Now()
	env := s.sealFrom(s.X, s.B, party.CollectionClosed{Collection: s.cid(), Outcome: party.OutcomeWithdrawn, Request: pend[0].ID}, now, now.Add(party.HoldWrapLifetime))
	h, err := s.B.Signer().Handle(ctx, envelopeport.NetworkReceived(env))
	if err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, h, "no request of that coordinator")
	if left, _ := s.B.Signer().Pending(ctx); len(left) != 1 {
		t.Errorf("a stranger withdrew it: %+v", left)
	}
}
