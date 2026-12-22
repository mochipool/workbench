package multiparty

import (
	"bytes"
	"fmt"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// Security review, round three: the holder peer.

func waitingWords(t *testing.T, ws *partyrig.Workspace, ty party.Type) (n int) {
	t.Helper()
	items, err := ws.Outbox().All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.Type == string(ty) && it.State(ws.Clock.Now()) == mail.Waiting {
			n++
		}
	}
	return n
}

// A sender and a holder that work together bring bob envelopes he refuses. Those
// leave nothing in his replay log, and each one made a receipt that waited a week.
//
// spec: SPO-Xmail-INV-024
func TestReviewReceiptsOfOnePeerAreBounded(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	carl := h.C.Identity.Fingerprint
	for i := range 80 {
		a := party.CollectionClosed{Collection: party.CollectionID{byte(i + 1)}, Outcome: party.OutcomeDiscarded}
		_ = handle(t, h.B, h.H, party.HoldHandover{From: carl, Envelope: h.C.SealTo(t, h.B, a)})
	}
	if n := waitingWords(t, h.B, party.TypeHoldReceipt); n != 64 {
		t.Errorf("%d receipts wait for carl, want 64", n)
	}
}

// An end that no clock can hold is not kept for ever.
//
// spec: SPO-Xmail-INV-020
func TestReviewHoldTimeThatOverflows(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	now := h.clock.Now()
	for i, end := range []int64{math.MaxInt64, math.MaxInt64 - 62135596800, 1 << 62, 1 << 40} {
		env := h.C.SealTo(t, h.B, party.Note{Text: string(rune('a' + i))})
		x := handle(t, h.H, h.C, party.HoldCarry{For: h.B.Identity.Fingerprint, Until: end, Envelope: env})
		if x.Refused != (end == math.MaxInt64) {
			t.Errorf("until %d: %+v", end, x)
		}
	}
	all := heldRecords(t, h.H)
	if len(all) != 3 {
		t.Errorf("%d are held", len(all))
	}
	for _, x := range all {
		if x.Until.After(now.Add(party.MaxLifetime)) {
			t.Errorf("held until %s", x.Until)
		}
	}
}

// Many connections at once: the limits of one sender hold, and an envelope that comes
// from every side at the same moment is taken once and gets one receipt.
//
// spec: SPO-Xmail-INV-021, SPO-Xmail-INV-023
func TestReviewHoldUnderConcurrency(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	carl, bob, end := h.C.Identity.Fingerprint, h.B.Identity.Fingerprint, h.clock.Now().Add(time.Hour).Unix()
	at := func(ws, from *partyrig.Workspace, bodies []party.Body) {
		var wg sync.WaitGroup
		for _, b := range bodies {
			env := from.SealTo(t, ws, b)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := deskOf(ws, ws.Signer()).Handle(ctx, envelopeport.NetworkReceived(env)); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
	}
	var carries, handovers []party.Body
	for i := range mail.MaxHeldPerSender + 8 {
		carries = append(carries, party.HoldCarry{For: bob, Until: end, Envelope: h.C.SealTo(t, h.B, party.Note{Text: fmt.Sprint(i)})})
	}
	at(h.H, h.C, carries)
	if n := len(heldRecords(t, h.H)); n != mail.MaxHeldPerSender {
		t.Errorf("%d are held", n)
	}
	same := h.C.SealTo(t, h.B, party.Note{Text: "once"})
	for range 8 {
		handovers = append(handovers, party.HoldHandover{From: carl, Envelope: same})
	}
	at(h.B, h.H, handovers)
	if got, n := notes(inbox(t, h.B)), waitingWords(t, h.B, party.TypeHoldReceipt); len(got) != 1 || n != 1 {
		t.Errorf("bob has %q and %d receipts wait", got, n)
	}
}

// A peer that takes nothing leaves the mail of its victim to others its room, also at
// a real holder: the share follows from what the three operators agreed.
//
// spec: SPO-Xmail-INV-026
func TestHoldShareOfEachRecipient(t *testing.T) {
	h := newHoldWorld(t)
	h.agree()
	carl, bob, end := h.C.Identity.Fingerprint, h.B.Identity.Fingerprint, h.clock.Now().Add(time.Hour).Unix()
	dora := partyrig.New(t, "dora", h.clock, h.chain.Chain)
	both, scope := []party.Role{party.RoleCoordinator, party.RoleSigner}, party.Scope{KeyRoles: []custody.Role{custody.RoleStake}, Unscoped: true}
	h.C.EnrollScoped(dora, "dora", both, scope)
	h.H.EnrollScoped(dora, "dora", both, scope)
	dora.EnrollScoped(h.H, "hank", both, scope)
	dora.EnrollScoped(h.C, "carl", both, scope)
	grant(t, h.C, multisig.HoldRequest{Keeper: "hank", One: "dora"})
	grant(t, dora, multisig.HoldRequest{Keeper: "hank", One: "carl"})
	grant(t, h.H, multisig.HoldRequest{One: "carl", Other: "dora"})
	give := func(to *partyrig.Workspace, i int) string {
		t.Helper()
		x := handle(t, h.H, h.C, party.HoldCarry{For: to.Identity.Fingerprint, Until: end, Envelope: h.C.SealTo(t, to, party.Note{Text: fmt.Sprint(i)})})
		if x.Refused {
			t.Fatalf("%+v", x)
		}
		return x.Effect
	}
	// what the two said to the holder
	terms := func(from *partyrig.Workspace, may ...party.Fingerprint) {
		t.Helper()
		slices.SortFunc(may, func(a, b party.Fingerprint) int { return bytes.Compare(a[:], b[:]) })
		if x := handle(t, h.H, from, party.HoldTerms{Serial: 1 << 40, May: may}); x.Refused {
			t.Fatalf("%+v", x)
		}
	}
	terms(h.C, bob, dora.Identity.Fingerprint)
	terms(dora, carl)
	for i := range mail.MaxHeldPerSender {
		if e := give(h.B, i); (e == "holding") != (i < mail.MaxHeldPerSender/2) {
			t.Fatalf("item %d for bob: %s", i, e)
		}
	}
	for i := range mail.MaxHeldPerSender / 2 {
		if e := give(dora, i); e != "holding" {
			t.Fatalf("item %d for dora: %s", i, e)
		}
	}
}
