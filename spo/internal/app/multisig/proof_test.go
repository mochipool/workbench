package multisig_test

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// signProof is the answer to a challenge about a wallet, signed by the wallets.
func signProof(c walletproof.Challenge, cred walletproof.Credential, script []byte, by ...byte) party.ProofAnswer {
	a := party.ProofAnswer{Nonce: c.Nonce, IsScript: cred.Script, Wallet: cred.Hash, Script: script}
	for _, n := range by {
		s := walletprooftest.NewWallet(n).ChallengeAnswer(walletproof.ChallengeStatement{Challenge: c, Wallet: cred})
		a.Signatures = append(a.Signatures, party.ProofSignature{Statement: s.Sign1, Key: s.COSEKey})
	}
	return a
}

func keyProof(c walletproof.Challenge, n byte) party.ProofAnswer {
	return signProof(c, walletproof.Credential{Hash: walletprooftest.NewWallet(n).Key}, nil, n)
}

// asks has the coordinator challenge bob and gives bob the envelope.
func (s *scene) asks() (walletproof.Challenge, multisig.ProofRequest) {
	s.t.Helper()
	c, err := s.C.Node().AskProof(ctx, "bob", 0)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := s.C.Outbox().Flush(ctx, s.cb.Transport()); err != nil {
		s.t.Fatal(err)
	}
	for _, h := range s.bobHandles() {
		if h.Refused || h.Effect != "proof-asked" {
			s.t.Fatalf("bob: %+v", h)
		}
	}
	r, err := s.B.Node().ProofRequestOf(ctx, "coord")
	if err != nil || r.Challenge != c {
		s.t.Fatalf("%+v, %v", r, err)
	}
	return c, r
}

// gives seals an answer from bob's real identity, whatever is in it, and hands it
// to the coordinator: what a peer that lies can do.
func (s *scene) gives(a party.ProofAnswer) multisig.Handled {
	s.t.Helper()
	env := s.sealFrom(s.B, s.C, a, s.clock.Now(), s.clock.Now().Add(time.Hour))
	h, err := s.C.Coordinator().Handle(ctx, partyrig.Received(env, envelopeport.ViaNetwork))
	if err != nil {
		s.t.Fatal(err)
	}
	return h
}

func (s *scene) proofOfBob() (multisig.PeerProof, bool) {
	s.t.Helper()
	all, _, err := s.C.Node().PeerProofs(ctx)
	if err != nil {
		s.t.Fatal(err)
	}
	p, ok := all[s.fp("bob")]
	return p, ok
}

// The whole way over the party envelopes: asked, listed, answered, verified. The
// signer role asks the coordinator just as well. Nothing in the registry
// changes: a proof is a label.
//
// spec: SPO-Xparty-INV-101, SPO-Xparty-INV-104
func TestFreshProofBothWays(t *testing.T) {
	s := newScene(t, sceneOpt{})
	before := registry(t, s.C)
	c, req := s.asks()
	if _, waiting, err := s.C.Node().PeerProofs(ctx); err != nil || waiting[s.fp("bob")].Unix() != c.Until {
		t.Fatalf("waiting %v, %v", waiting, err)
	}
	if _, err := s.B.Node().AnswerProof(ctx, req, keyProof(c, 1)); err != nil {
		t.Fatal(err)
	}
	s.bobFlush()
	h := s.coordHandles()
	if len(h) != 1 || h[0].Refused || h[0].Effect != "proof-accepted" {
		t.Fatalf("%+v", h)
	}
	p, ok := s.proofOfBob()
	if !ok || p.Standing != peerproof.StandingProven || p.Wallet.Hash != walletprooftest.NewWallet(1).Key || !p.At.Equal(s.clock.Now()) {
		t.Fatalf("%+v", p)
	}
	if _, err := s.B.Node().ProofRequestOf(ctx, "coord"); !errors.Is(err, multisig.ErrNoChallenge) {
		t.Fatalf("the challenge is still listed: %v", err)
	}
	after := registry(t, s.C)
	if len(before) != len(after) || len(after[0].Roles) != len(before[0].Roles) || after[0].Proof != nil {
		t.Fatal("a proof changed the registry")
	}
	// long after the window the record still says what was shown, and when
	s.clock.Advance(100 * 24 * time.Hour)
	if p, ok := s.proofOfBob(); !ok || p.Damaged != "" || p.Standing != peerproof.StandingProven {
		t.Fatalf("%+v", p)
	}

	// the other way: the signer asks, the coordinator answers
	c, err := s.B.Node().AskProof(ctx, "coord", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.bobFlush()
	if h := s.coordHandles(); len(h) != 1 || h[0].Effect != "proof-asked" {
		t.Fatalf("%+v", h)
	}
	req, err = s.C.Node().ProofRequestOf(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.C.Node().AnswerProof(ctx, req, keyProof(c, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.C.Outbox().Flush(ctx, s.cb.Transport()); err != nil {
		t.Fatal(err)
	}
	if h := s.bobHandles(); len(h) != 1 || h[0].Effect != "proof-accepted" {
		t.Fatalf("%+v", h)
	}
}

// A copied or old proof has no second life: the same answer again, an answer to
// a replaced challenge, one nobody asked for, a late one and another party's are
// refused, and the label stays as it was.
//
// spec: SPO-Xparty-INV-101, SPO-Xwalletproof-SEC-101
func TestProofCannotBeReplayed(t *testing.T) {
	s := newScene(t, sceneOpt{})
	mustRefuse(t, s.gives(keyProof(walletproof.Challenge{Network: partyrig.Magic, Nonce: [32]byte{1}, Verifier: s.C.Identity.Fingerprint, Device: s.fp("bob"),
		From: s.clock.Now().Unix(), Until: s.clock.Now().Unix() + 3600}, 1)), "no open challenge")

	old, _ := s.asks()
	c, _ := s.asks() // replaces the first
	mustRefuse(t, s.gives(keyProof(old, 1)), "no open challenge")
	if h := s.gives(keyProof(c, 1)); h.Refused {
		t.Fatalf("%+v", h)
	}
	mustRefuse(t, s.gives(keyProof(c, 1)), "no open challenge") // a new message id, the same answer

	// xavier shows what bob signed for the coordinator
	x, err := s.C.Node().AskProof(ctx, "xav", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.C.Outbox().Flush(ctx, s.cb.Transport()); err != nil {
		t.Fatal(err)
	}
	s.cb.Take() // xavier's mail, which bob does not get
	stolen := keyProof(c, 1)
	stolen.Nonce = x.Nonce
	env := s.sealFrom(s.X, s.C, stolen, s.clock.Now(), s.clock.Now().Add(time.Hour))
	h, err := s.C.Coordinator().Handle(ctx, partyrig.Received(env, envelopeport.ViaNetwork))
	if err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, h, "another challenge, device or wallet")

	late, _ := s.asks()
	s.clock.Advance(time.Hour + time.Second)
	mustRefuse(t, s.gives(keyProof(late, 1)), "no open challenge")
	if p, ok := s.proofOfBob(); !ok || p.Wallet.Hash != walletprooftest.NewWallet(1).Key {
		t.Fatalf("%+v", p)
	}
}

// A pool cold key proves nothing, on either side: the answering workspace that
// knows it refuses to send it, and the asking one refuses it when a scope names
// the pool.
//
// spec: SPO-Xparty-INV-104
func TestColdKeyProvesNothing(t *testing.T) {
	s := newScene(t, sceneOpt{cold: true})
	c, req := s.asks()
	// bob's store knows the key as a pool cold key
	n := s.B.Node()
	cold := s.B.AddKey(custody.RolePoolCold, "other")
	if err := n.Proofs.CheckKey(ctx, party.WalletKey(cold)); !errors.Is(err, peerproof.ErrColdKey) {
		t.Fatalf("the key check passed a cold key: %v", err)
	}
	n.Proofs.CheckKey = func(_ context.Context, k party.WalletKey) error { return peerproof.ErrColdKey }
	if _, err := n.AnswerProof(ctx, req, keyProof(c, 1)); !errors.Is(err, peerproof.ErrColdKey) {
		t.Fatalf("answered with a cold key: %v", err)
	}
	// the coordinator has no history of the key, but a scope names its pool
	id := walletprooftest.NewWallet(1).Key
	s.C.SetScope("xav", party.Scope{KeyRoles: []custody.Role{custody.RoleStake}, Pools: []string{chain.PoolID(id).Bech32()}})
	mustRefuse(t, s.gives(keyProof(c, 1)), "cold key")
	if _, ok := s.proofOfBob(); ok {
		t.Fatal("the refused answer left a label")
	}
}

// Without the wiring nothing is asked and nothing is taken.
//
// spec: SPO-Xparty-INV-104
func TestProofNeedsItsKeyCheck(t *testing.T) {
	s := newScene(t, sceneOpt{})
	n := s.C.Node()
	n.Proofs = multisig.ProofKit{}
	if _, err := n.AskProof(ctx, "bob", 0); !errors.Is(err, multisig.ErrNoProofKit) {
		t.Fatal(err)
	}
	c, _ := s.asks()
	env := s.sealFrom(s.B, s.C, keyProof(c, 1), s.clock.Now(), s.clock.Now().Add(time.Hour))
	co := s.C.Coordinator()
	co.Proofs = multisig.ProofKit{}
	h, err := co.Handle(ctx, partyrig.Received(env, envelopeport.ViaFile))
	if err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, h, "not available")
}

// A multi-signature wallet: too few keys are a partial label, enough are a
// proof, and a time bound is judged at the chain's slot, never at a guess.
//
// spec: SPO-Xparty-INV-102, SPO-Xparty-INV-103
func TestScriptProofOverTheEnvelope(t *testing.T) {
	s := newScene(t, sceneOpt{})
	sig := func(n byte) nativescript.Script {
		return nativescript.Script{Kind: nativescript.Sig, Key: nativescript.KeyHash(walletprooftest.NewWallet(n).Key)}
	}
	two := nativescript.Script{Kind: nativescript.AtLeast, Required: 2, Subs: []nativescript.Script{sig(1), sig(2), sig(3)}}
	give := func(sc nativescript.Script, by ...byte) multisig.Handled {
		c, _ := s.asks()
		b := sc.Encode()
		return s.gives(signProof(c, walletproof.Credential{Script: true, Hash: nativescript.Hash(0, b)}, b, by...))
	}
	if h := give(two, 1); h.Effect != "proof-partial" {
		t.Fatalf("%+v", h)
	}
	if p, _ := s.proofOfBob(); !strings.HasPrefix(p.StandingText(), "partly proven, 1 of 2") {
		t.Fatalf("%q", p.StandingText())
	}
	if h := give(two, 1, 3); h.Effect != "proof-accepted" {
		t.Fatalf("%+v", h)
	}
	mustRefuse(t, give(two, 1, 9), "not by a key of the script")

	locked := nativescript.Script{Kind: nativescript.All, Subs: []nativescript.Script{sig(1), {Kind: nativescript.After, Slot: 2000}}}
	if h := give(locked, 1); h.Effect != "proof-unproven" { // the tip is at 1000
		t.Fatalf("%+v", h)
	}
	s.chain.SetSlot(2000)
	if h := give(locked, 1); h.Effect != "proof-accepted" {
		t.Fatalf("%+v", h)
	}
	s.chain.Down = true // the clock alone does not tell the slot
	if h := give(locked, 1); h.Effect != "proof-unproven" {
		t.Fatalf("%+v", h)
	}
	if p, _ := s.proofOfBob(); !strings.Contains(p.StandingText(), "slot is not known") {
		t.Fatalf("%q", p.StandingText())
	}
}

// A revoked party has no label, and a peer's new identity does not inherit one.
//
// spec: SPO-Xparty-INV-104
func TestRevokedPartyHasNoProof(t *testing.T) {
	s := newScene(t, sceneOpt{})
	c, _ := s.asks()
	if h := s.gives(keyProof(c, 1)); h.Refused {
		t.Fatalf("%+v", h)
	}
	s.C.Revoke("bob")
	if _, ok := s.proofOfBob(); ok {
		t.Fatal("a revoked party still has a wallet label")
	}
	if _, err := s.C.Node().AskProof(ctx, "bob", 0); err == nil {
		t.Fatal("a revoked party was asked")
	}
}

// A damaged record proves nothing: the evidence is verified again on every read.
//
// spec: SPO-Xparty-INV-104
func TestStoredProofIsVerifiedAgain(t *testing.T) {
	s := newScene(t, sceneOpt{})
	c, _ := s.asks()
	if h := s.gives(keyProof(c, 1)); h.Refused {
		t.Fatalf("%+v", h)
	}
	ref := ports.NamedRef{Name: "state", Kind: ports.PeerProofs}
	if err := s.C.Store.Update(ctx, func(w ports.NamedWriter) error {
		b, err := w.Get(ref)
		if err != nil {
			return err
		}
		k := walletprooftest.NewWallet(1).Key
		other := walletprooftest.NewWallet(2).Key
		return w.Put(ref, []byte(strings.Replace(string(b), hex.EncodeToString(k[:]), hex.EncodeToString(other[:]), 1)))
	}); err != nil {
		t.Fatal(err)
	}
	if p, ok := s.proofOfBob(); !ok || p.Damaged == "" || p.Standing != peerproof.StandingNotProven {
		t.Fatalf("%+v", p)
	}
}
