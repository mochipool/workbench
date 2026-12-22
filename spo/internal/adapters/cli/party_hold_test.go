package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/test/fakelink"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// Three operators at their terminals agree on a holder, the holder's session hands
// over what it holds, and one of them ends it.
//
// spec: SPO-Xmail-IF-040, SPO-Xmail-IF-044, SPO-Xmail-IF-042
func TestHoldThroughTheCommands(t *testing.T) {
	p := newProofPair(t)
	wh := partyrig.New(t, "hank", p.wa.Clock, p.wa.Chain)
	scope := party.Scope{KeyRoles: []custody.Role{custody.RoleStake}, Unscoped: true}
	both := []party.Role{party.RoleCoordinator, party.RoleSigner}
	for _, w := range []*partyrig.Workspace{p.wa, p.wb} {
		w.EnrollScoped(wh, "hank", both, scope)
	}
	wh.EnrollScoped(p.wa, "alice", both, scope)
	wh.EnrollScoped(p.wb, "bob", both, scope)
	fa, fb, fh := p.wa.Identity.Fingerprint, p.wb.Identity.Fingerprint, wh.Identity.Fingerprint
	hub := fakelink.NewHub()
	alice := linkedAll(t, hub, p.wa, map[string]party.Fingerprint{"hank": fh})
	bob := linkedAll(t, hub, p.wb, map[string]party.Fingerprint{"hank": fh})
	hank := linkedAll(t, hub, wh, map[string]party.Fingerprint{"alice": fa, "bob": fb})
	a, b, h := alice(), bob(), hank()

	wantText(t, "none", a.must(a.term(), "party", "hold", "list"), "Nobody holds mail for you, and you hold none.")
	if _, err := a.run(a.term(), "party", "hold", "allow", "nobody", "--for", "bob", "--yes"); err == nil || !strings.Contains(err.Error(), `no enrolled party is named "nobody"`) {
		t.Error(err)
	}
	if _, err := a.run(a.term(), "party", "hold", "allow", "hank", "--for", "hank", "--yes"); err == nil || !strings.Contains(err.Error(), "three different devices") {
		t.Error(err)
	}
	if _, err := a.run(a.term(), "party", "hold", "deny", "hank", "--for", "bob"); err == nil || !strings.Contains(err.Error(), "no such hold grant") {
		t.Error(err)
	}
	if out, err := a.run(a.term("n"), "party", "hold", "allow", "hank", "--for", "bob"); err == nil || !strings.Contains(out, "It learns who of you writes to whom") {
		t.Errorf("%v %s", err, out)
	}
	wantText(t, "still none", a.must(a.term(), "party", "hold", "list"), "Nobody holds mail for you, and you hold none.")
	wantText(t, "allow", a.must(a.term(), "party", "hold", "allow", "hank", "--for", "bob", "--yes"), "It learns who of you writes to whom, when, roughly how large", "a holder that kept copies", "hank may hold the mail between you and bob.")
	wantText(t, "waits", a.must(a.term(), "party", "hold", "list"), "hank may hold the mail between you and bob: not active: hank has not said that it holds")
	wantText(t, "offer", h.must(h.term(), "party", "hold", "offer", "alice", "bob"), "This device holds the mail between alice and bob, once both allow it.")
	b.must(b.term("y"), "party", "hold", "allow", "hank", "--for", "alice")
	if out := h.must(h.term(), "party", "hold", "list"); !strings.Contains(out, "not active: not yet allowed by ") {
		t.Error(out)
	}

	stopA, stopB, stopH := background(t, alice(), "session"), background(t, bob(), "session"), background(t, hank(), "serve")
	active := func(f *pfix, want string) {
		t.Helper()
		out := ""
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if out = f.must(f.term(), "party", "hold", "list"); strings.Contains(out, want) {
				return
			}
		}
		t.Fatalf("no %q in %s", want, out)
	}
	active(a, "hank may hold the mail between you and bob: active")
	active(b, "hank may hold the mail between you and alice: active")
	active(h, ": active")
	if err := stopB(); err != nil {
		t.Error(err)
	}
	if err := stopA(); err != nil {
		t.Error(err)
	}
	if err := stopH(); err != nil {
		t.Error(err)
	}

	// Alice's device gives hank a message for bob.
	env := p.wa.SealTo(t, p.wb, party.Note{Text: "by way of hank"})
	carry := p.wa.SealTo(t, wh, party.HoldCarry{For: fb, Until: wh.Clock.Now().Add(time.Hour).Unix(), Envelope: env})
	if x, err := wh.Coordinator().Handle(context.Background(), envelopeport.NetworkReceived(carry)); err == nil && !x.Refused {
		t.Error("a coordinator alone took an envelope to hold")
	}
	hs := hank()
	stopH = background(t, hs, "serve")
	link := hub.Link(fa, map[string]party.Fingerprint{"hank": fh})
	awaitText(t, hs, "alice is online")
	if err := link.Send(context.Background(), fh, p.wa.SealTo(t, wh, party.HoldCarry{For: fb, Until: wh.Clock.Now().Add(time.Hour).Unix(), Envelope: env})); err != nil {
		t.Fatal(err)
	}
	awaitText(t, hs, "this device holds an envelope from alice for bob")
	wantText(t, "held", h.must(h.term(), "party", "hold", "list"), "Held now (1):", "  from alice for bob, ", " bytes, since ")
	bs := bob()
	stopB = background(t, bs, "session")
	awaitText(t, bs, "hank's device had held it")
	awaitText(t, bs, "    | by way of hank")
	awaitText(t, hs, "an envelope of alice that this device held was handed over to bob's device")

	wantText(t, "withdraw", h.must(h.term(), "party", "hold", "withdraw", "bob", "alice"), "holds nothing between bob and alice any more")
	awaitText(t, bs, "a word on holding mail from hank")
	wantText(t, "ended", b.must(b.term(), "party", "hold", "list"), "not active: hank has not said that it holds")
	wantText(t, "deny", b.must(b.term(), "party", "hold", "deny", "hank", "--for", "alice"), "hank may no longer hold the mail between you and alice.")
	if err := stopB(); err != nil {
		t.Error(err)
	}
	if err := stopH(); err != nil {
		t.Error(err)
	}
}

// --for-all lists every pair before it asks, gives exactly those, and is taken back
// in one step.
//
// spec: SPO-Xmail-IF-064
func TestPartyHoldForAll(t *testing.T) {
	p := newProofPair(t)
	w := p.wa
	both := []party.Role{party.RoleCoordinator, party.RoleSigner}
	scope := party.Scope{KeyRoles: []custody.Role{custody.RoleStake}, Unscoped: true}
	for _, n := range []string{"hank", "carol", "gone"} {
		w.EnrollScoped(partyrig.New(t, n, w.Clock, w.Chain), n, both, scope)
	}
	a := p.fa
	a.must(a.term(), "party", "revoke", "gone", "--yes")
	for _, args := range [][]string{{}, {"--for", "bob", "--for-all"}} {
		if _, err := a.run(a.term("y"), append([]string{"party", "hold", "allow", "hank"}, args...)...); err == nil || !strings.Contains(err.Error(), "--for NAME, or --for-all") {
			t.Errorf("%v: %v", args, err)
		}
	}
	out, err := a.run(a.term("n"), "party", "hold", "allow", "hank", "--for-all")
	if err == nil || !strings.Contains(out, "hank learns of these 2 pairs") || !strings.Contains(out, "  you and bob\n") || !strings.Contains(out, "  you and carol\n") || strings.Contains(out, "gone") || strings.Contains(out, "you and hank\n") {
		t.Fatalf("%v\n%s", err, out)
	}
	wantText(t, "nothing yet", a.must(a.term(), "party", "hold", "list"), "Nobody holds mail for you")
	a.must(a.term(), "party", "hold", "allow", "hank", "--for", "carol", "--yes")
	wantText(t, "the rest", a.must(a.term("y"), "party", "hold", "allow", "hank", "--for-all"), "hank learns of these 1 pairs", "Allowed already: carol", "hank may hold the mail between you and bob.")
	wantText(t, "none left", a.must(a.term(), "party", "hold", "allow", "hank", "--for-all"), "There is no pair to add: hank may hold for 2 already.")
	wantText(t, "deny", a.must(a.term(), "party", "hold", "deny", "hank", "--for-all"), "hank may no longer hold the mail between you and ")
	wantText(t, "empty", a.must(a.term(), "party", "hold", "list"), "Nobody holds mail for you")
	if _, err := a.run(a.term(), "party", "hold", "deny", "hank", "--for-all"); err == nil {
		t.Error("nothing to deny was denied")
	}
}
