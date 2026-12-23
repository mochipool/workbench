package multisig_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/envelope"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// Security review, round six: rotations with a stolen identity key.

// rogue is a party of the coordinator whose private keys the test has, as a thief
// has those of a device.
type rogue struct {
	s   *scene
	old *envelope.Private
	to  party.Identity
}

func newRogue(t *testing.T, s *scene, node *party.NodeKey) *rogue {
	t.Helper()
	old, err := envelope.Generate("rogue", node, s.clock.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(old.Destroy)
	doc, err := envelope.EncodeDocument(old)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := s.C.Kit.ParseDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	existing := registry(t, s.C)
	if err := s.C.Store.Update(ctx, func(w ports.NamedWriter) error {
		p, err := party.Enroll(party.Enrollment{Document: parsed, Name: "rogue", Roles: []party.Role{party.RoleSigner}, Confirmation: old.Fingerprint().String()[:19]},
			existing, s.clock.Now())
		if err != nil {
			return err
		}
		return s.C.Registry.Put(w, p)
	}); err != nil {
		t.Fatal(err)
	}
	own, err := s.C.Kit.ParseDocument(s.C.Identity.Document)
	if err != nil {
		t.Fatal(err)
	}
	return &rogue{s: s, old: old, to: own.Identity}
}

// next is a new identity in place of the rogue's, with the statement of both.
func (r *rogue) next(node *party.NodeKey) (party.Fingerprint, []byte) {
	r.s.t.Helper()
	n, err := envelope.Generate("rogue", node, r.s.clock.Now(), rand.Reader)
	if err != nil {
		r.s.t.Fatal(err)
	}
	defer n.Destroy()
	stmt, err := envelope.NewRotation(r.old, n, r.s.clock.Now())
	if err != nil {
		r.s.t.Fatal(err)
	}
	return n.Fingerprint(), stmt
}

func (r *rogue) send(m party.RotationAnnouncement) multisig.Handled {
	r.s.t.Helper()
	env, _, err := envelope.Seal(r.old, r.to, m, r.s.clock.Now(), r.s.clock.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		r.s.t.Fatal(err)
	}
	h, err := r.s.C.Coordinator().Handle(ctx, partyrig.Received(env, envelopeport.ViaFile))
	if err != nil {
		r.s.t.Fatal(err)
	}
	return h
}

// X1: every peer has the same statement, so whoever has the replaced identity's key
// and one peer's copy could announce the genuine new identity with an address of
// their own choice, and the fingerprint the operator confirms was right. The new
// identity signs its address.
//
// spec: SPO-Xparty-SEC-860
func TestReviewTheAddressOfARotationIsTheNewIdentitys(t *testing.T) {
	s := newScene(t, sceneOpt{})
	r := newRogue(t, s, &party.NodeKey{0xd, 1})
	_, stmt := r.next(&party.NodeKey{0xd, 2})
	parsed, err := envelope.ParseRotation(stmt)
	if err != nil {
		t.Fatal(err)
	}
	var stolen [64]byte
	if err := r.old.Keys().Use(func(b []byte) error {
		copy(stolen[:], ed25519.Sign(ed25519.NewKeyFromSeed(b[:32]), party.RotationAddressMessage(parsed.Content, "tc-thief")))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for name, sig := range map[string][64]byte{"with the stolen key": stolen, "the statement's": parsed.NewSig} {
		mustRefuse(t, r.send(party.RotationAnnouncement{Statement: stmt, Address: "tc-thief", AddressSig: sig}), "signature")
		if pend, _ := s.C.Node().PendingRotations(ctx); len(pend) != 0 {
			t.Fatalf("%s: it waits: %+v", name, pend)
		}
	}
	if h := r.send(party.RotationAnnouncement{Statement: stmt}); h.Refused {
		t.Fatalf("the control: %+v", h)
	}
}

// X2: whoever has the old key can put an announcement of his own in the place of the
// genuine one. The groups the operator types do not match, and the genuine one cannot
// come again: the operator is told what that means.
//
// spec: SPO-Xparty-SEC-861
func TestReviewTwoAnnouncementsForTwoIdentities(t *testing.T) {
	s := newScene(t, sceneOpt{})
	r := newRogue(t, s, nil)
	pending := func() multisig.PendingRotation {
		t.Helper()
		p, err := s.C.Node().RotationOf(ctx, "rogue")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	genuine, stmt := r.next(nil)
	for range 2 { // sealed twice: still one identity
		if h := r.send(party.RotationAnnouncement{Statement: stmt}); h.Refused {
			t.Fatalf("%+v", h)
		}
	}
	if p := pending(); p.Disputed || p.New.Fingerprint() != genuine {
		t.Fatalf("%+v", p)
	}
	_, thiefs := r.next(nil)
	for _, st := range [][]byte{thiefs, thiefs, stmt} {
		if h := r.send(party.RotationAnnouncement{Statement: st}); h.Refused {
			t.Fatalf("%+v", h)
		}
		if !pending().Disputed {
			t.Error("nothing says that another identity was announced")
		}
	}
	if _, err := s.C.Node().AcceptRotation(ctx, "rogue", party.RotationAcceptance{Confirmation: genuine.String()[:19]}); err != nil {
		t.Errorf("the typed groups decide: %v", err)
	}
}
