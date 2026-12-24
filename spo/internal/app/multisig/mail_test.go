package multisig_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

func desk(w *partyrig.Workspace) multisig.Desk {
	s := w.Signer()
	return multisig.Desk{Coordinator: w.Coordinator(), Signer: &s}
}

func (s *scene) entries(w *partyrig.Workspace) []mail.Entry {
	s.t.Helper()
	var out []mail.Entry
	if err := w.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		out, err = appmail.Entries(r)
		return err
	}); err != nil {
		s.t.Fatal(err)
	}
	return out
}

// mails has bob send a body and the coordinator's desk take it, over a network.
func (s *scene) mails(body party.Body) multisig.Handled {
	s.t.Helper()
	h, err := desk(s.C).Handle(ctx, partyrig.Received(s.sealFrom(s.B, s.C, body, s.clock.Now(), s.clock.Now().Add(time.Hour)), envelopeport.ViaNetwork))
	if err != nil {
		s.t.Fatal(err)
	}
	return h
}

func (s *scene) recorded() (*party.WalletProof, bool) {
	s.t.Helper()
	var p party.Party
	var gone bool
	if err := s.C.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		if p, err = s.C.Registry.ByName(r, "bob"); err != nil {
			return err
		}
		rv, err := parties.ReadRevokes(r)
		if err == nil && p.Proof != nil {
			_, gone = rv.Revoked(*p.Proof)
		}
		return err
	}); err != nil {
		s.t.Fatal(err)
	}
	return p.Proof, gone
}

// A newer wallet proof arrives as an offer. The recorded one changes only when the
// operator confirms the fingerprint; then a revoke signed by the wallet ends it, an
// older binding is refused from then on, and a later one is taken.
//
// spec: SPO-Xmail-IF-010, SPO-Xmail-IF-011, SPO-Xmail-SEC-003
func TestWalletBindingOfferedAcceptedAndRevoked(t *testing.T) {
	s := newScene(t, sceneOpt{})
	w, bob, now := walletprooftest.NewWallet(1), s.fp("bob"), s.clock.Now().Unix()
	b := w.BindingStatement(bob, now, now+86400*30, false)
	if h := s.mails(party.WalletBinding{Statement: b.Sign1, Key: b.COSEKey}); h.Refused || h.Effect != "proof-offered" {
		t.Fatalf("%+v", h)
	}
	if p, _ := s.recorded(); p != nil {
		t.Fatal("an offer changed the registry")
	}
	offers, err := s.C.Node().ProofOffers(ctx)
	if err != nil || len(offers) != 1 || offers[0].Name != "bob" || offers[0].WalletKey != party.WalletKey(w.Key) {
		t.Fatalf("%+v %v", offers, err)
	}
	if err := s.C.AcceptProof("bob", bob, offers[0].Statement, offers[0].Key); err != nil {
		t.Fatal(err)
	}
	if err := s.C.Node().DropOffer(ctx, "bob", offers[0].Statement); err != nil {
		t.Fatal(err)
	}
	if err := s.C.Node().DropOffer(ctx, "bob", offers[0].Statement); !errors.Is(err, multisig.ErrNoOffer) {
		t.Error(err)
	}
	if h := s.mails(party.WalletBinding{Statement: b.Sign1, Key: b.COSEKey}); h.Effect != "proof-known" {
		t.Errorf("%+v", h)
	}
	if p, gone := s.recorded(); p == nil || gone {
		t.Fatalf("%+v %v", p, gone)
	}

	s.clock.Advance(time.Hour)
	at := s.clock.Now().Unix()
	r := w.RevokeStatement(bob, false, at)
	if h := s.mails(party.WalletRevoke{Statement: r.Sign1, Key: r.COSEKey}); h.Refused || h.Effect != "proof-revoked" || h.Reason != "ends the wallet proof of bob" {
		t.Fatalf("%+v", h)
	}
	if p, gone := s.recorded(); p == nil || !gone {
		t.Fatal("the revoked proof is not shown as revoked, or it was dropped")
	}
	old := w.BindingStatement(bob, at, at+86400*30, false)
	if h := s.mails(party.WalletBinding{Statement: old.Sign1, Key: old.COSEKey}); !h.Refused || !strings.Contains(h.Reason, "revoked this wallet proof") {
		t.Errorf("a binding from before the revoke: %+v", h)
	}
	if err := s.C.AcceptProof("bob", bob, b.Sign1, b.COSEKey); !errors.Is(err, parties.ErrProofRevoked) {
		t.Errorf("the revoked binding was recorded again: %v", err)
	}
	next := w.BindingStatement(bob, at+1, at+86400*30, false)
	if h := s.mails(party.WalletBinding{Statement: next.Sign1, Key: next.COSEKey}); h.Effect != "proof-offered" {
		t.Errorf("%+v", h)
	}
	if err := s.C.AcceptProof("bob", bob, next.Sign1, next.COSEKey); err != nil {
		t.Error(err)
	}
	if p, gone := s.recorded(); p == nil || gone {
		t.Error("the later binding counts as revoked")
	}
	if h := s.mails(party.WalletRevoke{Statement: r.Sign1, Key: r.COSEKey}); h.Refused || h.Effect != "proof-revoke-noted" {
		t.Errorf("the old revoke again: %+v", h)
	}
	if _, gone := s.recorded(); gone {
		t.Error("an old revoke ended a later proof")
	}
}

// What does not hold is refused, and what does not concern us is not stored.
//
// spec: SPO-Xmail-IF-010, SPO-Xmail-IF-011, SPO-Xmail-SEC-003
func TestWalletMessagesThatAreRefused(t *testing.T) {
	s := newScene(t, sceneOpt{})
	w, bob, now := walletprooftest.NewWallet(1), s.fp("bob"), s.clock.Now().Unix()
	other := w.BindingStatement(s.fp("xav"), now, now+86400*30, false)
	r := w.RevokeStatement(bob, true, now)
	future := w.RevokeStatement(bob, true, now+86400)
	broken := append([]byte(nil), r.Sign1...)
	broken[len(broken)-1] ^= 1
	for name, c := range map[string]struct {
		b    party.Body
		want string
	}{
		"a binding of another device":          {party.WalletBinding{Statement: other.Sign1, Key: other.COSEKey}, "does not hold"},
		"a revoke by a wallet nobody here has": {party.WalletRevoke{Statement: r.Sign1, Key: r.COSEKey}, "vouches for no party enrolled here"},
		"a revoke from the future":             {party.WalletRevoke{Statement: future.Sign1, Key: future.COSEKey}, "does not hold"},
		"a revoke with a broken signature":     {party.WalletRevoke{Statement: broken, Key: r.COSEKey}, "does not hold"},
		"a revoke that is a binding":           {party.WalletRevoke{Statement: other.Sign1, Key: other.COSEKey}, "does not hold"},
	} {
		if h := s.mails(c.b); !h.Refused || !strings.Contains(h.Reason, c.want) {
			t.Errorf("%s: %+v", name, h)
		}
	}
	if in := s.entries(s.C); len(in) != 0 {
		t.Errorf("a refused message entered the inbox: %+v", in)
	}
	// a revoke before the operator took the offer removes the offer
	b := w.BindingStatement(bob, now, now+86400*30, false)
	s.mails(party.WalletBinding{Statement: b.Sign1, Key: b.COSEKey})
	if h := s.mails(party.WalletRevoke{Statement: r.Sign1, Key: r.COSEKey}); h.Refused {
		t.Fatalf("%+v", h)
	}
	if offers, err := s.C.Node().ProofOffers(ctx); err != nil || len(offers) != 0 {
		t.Errorf("%+v %v", offers, err)
	}
}

// The signature of a cold key that answers a request by file stays for a file. A
// refusal, which signs nothing, may go over the link.
//
// spec: SPO-Xmail-SEC-001
func TestAnswerOfAColdKeyIsNotDueForTheLink(t *testing.T) {
	s := newScene(t, sceneOpt{cold: true})
	cold := func() string {
		env := s.forgedRequest(func(r *party.SigningRequest) {
			r.KeyRole, r.KeyHash = custody.RolePoolCold, [28]byte(s.poolID)
		})
		h, err := s.B.Signer().Handle(ctx, envelopeport.FileReceived(env))
		if err != nil || h.Effect != "stored" {
			t.Fatalf("%+v %v", h, err)
		}
		return hex.EncodeToString(h.Request[:])
	}
	cold()
	s.bobApproves()
	items, err := s.B.Outbox().All(ctx)
	if err != nil || len(items) != 1 || !items[0].NeverOverNetwork || items[0].Type != string(party.TypeSigningResponse) {
		t.Fatalf("%+v %v", items, err)
	}
	if due, err := s.B.Outbox().Due(ctx); err != nil || len(due) != 0 {
		t.Fatalf("due for the link: %+v %v", due, err)
	}
	err = s.B.Outbox().Deliver(ctx, items[0].ID, func(context.Context, party.Fingerprint, []byte) error {
		t.Error("a cold key's signature was sent over a network")
		return nil
	}, func(error) bool { return true })
	if !errors.Is(err, multisig.ErrNotDue) {
		t.Error(err)
	}
	cold()
	pend, err := s.B.Signer().Pending(ctx)
	if err != nil || len(pend) != 1 {
		t.Fatal(pend, err)
	}
	if _, err := s.B.Signer().Refuse(ctx, pend[0].ID); err != nil {
		t.Fatal(err)
	}
	if due, err := s.B.Outbox().Due(ctx); err != nil || len(due) != 1 || due[0].Type != string(party.TypeSigningRefusal) {
		t.Errorf("%+v %v", due, err)
	}
}

// One party's notes are bounded: a read one makes room, and with none read the next
// is not taken, which is no refusal, so that its sender keeps it.
//
// spec: SPO-Xmail-INV-006
func TestNotesOfOnePartyAreBounded(t *testing.T) {
	s := newScene(t, sceneOpt{})
	for i := range mail.MaxNotesPerPeer {
		if h := s.mails(party.Note{Text: fmt.Sprintf("note %d", i)}); h.Refused {
			t.Fatalf("%d: %+v", i, h)
		}
	}
	env := s.sealFrom(s.B, s.C, party.Note{Text: "one more"}, s.clock.Now(), s.clock.Now().Add(time.Hour))
	if _, err := desk(s.C).Handle(ctx, partyrig.Received(env, envelopeport.ViaNetwork)); !errors.Is(err, appmail.ErrInboxFull) {
		t.Fatalf("%v", err)
	}
	first := s.entries(s.C)[0].ID
	if err := s.C.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, err := appmail.MarkRead(w, hex.EncodeToString(first[:]), true)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if h, err := desk(s.C).Handle(ctx, partyrig.Received(env, envelopeport.ViaNetwork)); err != nil || h.Refused {
		t.Fatalf("the same envelope after one was read: %+v %v", h, err)
	}
	in := s.entries(s.C)
	if len(in) != mail.MaxNotesPerPeer || in[0].ID == first || in[len(in)-1].Text != "one more" {
		t.Errorf("%d entries, the last %q", len(in), in[len(in)-1].Text)
	}
}

// The desk gives each message to the role it is for, by file as over the link, and
// needs a chain view for none of the common ones.
//
// spec: SPO-Xmail-IF-003, SPO-Xmail-SEC-002
func TestDeskWithoutAChainView(t *testing.T) {
	s := newScene(t, sceneOpt{})
	d := desk(s.C)
	d.Coordinator.Chain, d.Signer, d.NoSigner = multisig.Chain{}, nil, errors.New("no provider")
	take := func(b party.Body) (multisig.Handled, error) {
		return d.Handle(ctx, partyrig.Received(s.sealFrom(s.B, s.C, b, s.clock.Now(), s.clock.Now().Add(time.Hour)), envelopeport.ViaFile))
	}
	if h, err := take(party.Note{Text: "hi"}); err != nil || h.Effect != "note" {
		t.Errorf("%+v %v", h, err)
	}
	if _, err := take(party.CollectionClosed{Outcome: party.OutcomeDiscarded}); !errors.Is(err, multisig.ErrNotNow) {
		t.Errorf("%v", err)
	}
	if h, err := take(party.LinkHello{Dial: party.NodeKey{1}, Listen: party.NodeKey{2}}); err == nil && !h.Refused {
		t.Errorf("a hello of the link as mail: %+v", h)
	}
	if h, err := d.Handle(ctx, partyrig.Received([]byte("junk"), envelopeport.ViaNetwork)); err != nil || !h.Refused || h.HasSender {
		t.Errorf("%+v %v", h, err)
	}
	d.Coordinator.Offline = true
	if _, err := d.Handle(ctx, partyrig.Received([]byte("junk"), envelopeport.ViaNetwork)); !errors.Is(err, multisig.ErrOffline) {
		t.Errorf("%v", err)
	}
}

// Announcements handed over while the machine still has its old identity are done
// after the rotation; the others wait for a file, and say so.
//
// spec: SPO-Xmail-IF-005
func TestRotationDeliveredBeforeTheIdentityChanges(t *testing.T) {
	s := newScene(t, sceneOpt{})
	var env []byte
	old := s.C.Identity.Fingerprint
	done, err := s.C.Node().RotateDelivering(ctx, "", func(ctx context.Context, as []partyport.SealedAnnouncement) map[party.MessageID]bool {
		out := map[party.MessageID]bool{}
		for _, a := range as {
			if a.To == s.fp("bob") {
				env, out[a.ID] = a.Envelope, true
			}
		}
		return out
	})
	if err != nil || done.Old != old || len(done.Delivered) != 1 || done.Delivered[0] != "bob" || len(done.Announced) != 1 {
		t.Fatalf("%+v %v", done, err)
	}
	if h, err := desk(s.B).Handle(ctx, partyrig.Received(env, envelopeport.ViaNetwork)); err != nil || h.Effect != "rotation-pending" {
		t.Fatalf("%+v %v", h, err)
	}
	items, err := s.C.Outbox().All(ctx)
	if err != nil || len(items) != 2 {
		t.Fatal(items, err)
	}
	now := s.clock.Now()
	for _, it := range items {
		got := mail.Status(it.Mail(now), "peer", mail.Route{}, now)
		want := "waiting for a file: peer knows this device by its old identity"
		if it.AckedAt != 0 {
			want = "delivered to peer's device at "
		}
		if !strings.HasPrefix(got, want) {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// A device ends its own wallet proof on arrival, whatever wallet signed it, and an
// offer from before; it cannot end that of another device.
//
// spec: SPO-Xmail-IF-061, SPO-Xmail-SEC-003
func TestDeviceRevokesItsOwnProofs(t *testing.T) {
	s := newScene(t, sceneOpt{})
	bob, now := s.fp("bob"), s.clock.Now().Unix()
	w, w2 := walletprooftest.NewWallet(1), walletprooftest.NewWallet(2)
	b := w.BindingStatement(bob, now, now+86400*30, false)
	if err := s.C.AcceptProof("bob", bob, b.Sign1, b.COSEKey); err != nil {
		t.Fatal(err)
	}
	offer := w2.BindingStatement(bob, now, now+86400*40, false)
	s.mails(party.WalletBinding{Statement: offer.Sign1, Key: offer.COSEKey})
	s.clock.Advance(time.Hour)
	at := s.clock.Now().Unix()
	sign := func(w *partyrig.Workspace, at int64) party.DeviceRevoke {
		t.Helper()
		l, err := w.Kit.Local(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Destroy()
		sig, err := l.SignDeviceRevoke(at)
		if err != nil {
			t.Fatal(err)
		}
		return party.DeviceRevoke{NotBefore: at, Signature: sig}
	}
	good := sign(s.B, at)
	other := good
	other.NotBefore--
	for name, m := range map[string]party.DeviceRevoke{
		"signed by another device": sign(s.C, at), "another time": other, "from the future": sign(s.B, at+86400),
	} {
		if h := s.mails(m); !h.Refused || !strings.Contains(h.Reason, "does not hold") {
			t.Errorf("%s: %+v", name, h)
		}
	}
	if _, gone := s.recorded(); gone {
		t.Fatal("a refused revoke ended the proof")
	}
	if h := s.mails(good); h.Refused || h.Effect != "proof-revoked" || h.Reason != "the device itself ends its wallet proof: bob" {
		t.Fatalf("%+v", h)
	}
	// Security review, round six (X4): a newer one each second ended the same proof
	// again, each time as an important event.
	if h := s.mails(sign(s.B, at+1)); h.Refused || h.Effect != "proof-revoke-noted" {
		t.Errorf("a revoke that ends nothing more: %+v", h)
	}
	if err := s.C.Store.View(ctx, func(r ports.NamedReader) error {
		rv, err := parties.ReadRevokes(r)
		if err != nil {
			return err
		}
		p, err := s.C.Registry.ByName(r, "bob")
		if err != nil {
			return err
		}
		if got, gone := rv.Revoked(*p.Proof); !gone || !got.ByDevice || got.At.Unix() != at+1 {
			t.Errorf("%+v %v", got, gone)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if offers, err := s.C.Node().ProofOffers(ctx); err != nil || len(offers) != 0 {
		t.Errorf("an offer from before the revoke waits: %+v %v", offers, err)
	}
	old := w2.BindingStatement(bob, at, at+86400*30, false)
	if h := s.mails(party.WalletBinding{Statement: old.Sign1, Key: old.COSEKey}); !h.Refused || !strings.Contains(h.Reason, "the device revoked this wallet proof") {
		t.Errorf("%+v", h)
	}
	next := w2.BindingStatement(bob, at+2, at+86400*30, false)
	if h := s.mails(party.WalletBinding{Statement: next.Sign1, Key: next.COSEKey}); h.Effect != "proof-offered" {
		t.Errorf("%+v", h)
	}
	if err := s.C.AcceptProof("bob", bob, next.Sign1, next.COSEKey); err != nil {
		t.Fatal(err)
	}
	if h := s.mails(sign(s.B, at)); h.Refused || h.Effect != "proof-revoke-noted" {
		t.Errorf("the old revoke again: %+v", h)
	}
	if _, gone := s.recorded(); gone {
		t.Error("an old revoke ended a later proof")
	}
}

// A question for a newer proof is listed once and goes away with time or with the
// party.
//
// spec: SPO-Xmail-IF-062
func TestProofRenewalIsListedOnce(t *testing.T) {
	s := newScene(t, sceneOpt{})
	if h := s.mails(party.ProofRenewal{Until: 5}); h.Refused || h.Effect != "proof-renewal-asked" {
		t.Fatalf("%+v", h)
	}
	if h := s.mails(party.ProofRenewal{Until: 6}); h.Refused || h.Effect != "proof-renewal-again" {
		t.Fatalf("%+v", h)
	}
	if in := s.entries(s.C); len(in) != 1 {
		t.Errorf("%d inbox entries for one open question", len(in))
	}
	wanted := func() []multisig.Renewal {
		t.Helper()
		w, _, err := s.C.Node().Renewals(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	if w := wanted(); len(w) != 1 || w[0].Name != "bob" || w[0].Has.Unix() != 6 {
		t.Fatalf("%+v", w)
	}
	s.clock.Advance(mail.DefaultTTL + time.Hour)
	if w := wanted(); len(w) != 0 {
		t.Errorf("a question that ran out is listed: %+v", w)
	}
	if err := s.C.Node().DropRenewal(ctx, "bob"); !errors.Is(err, multisig.ErrNoRenewal) {
		t.Error(err)
	}
}
