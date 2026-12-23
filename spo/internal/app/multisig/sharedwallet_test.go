package multisig_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// oneAddress says that every output is at one address.
type oneAddress chain.Address

func (oneAddress) Source() chain.Source { return "test" }

func (a oneAddress) ResolveUtxos(_ context.Context, refs []chain.OutRef) (map[chain.OutRef]chain.Reading[chain.ResolvedUtxo], error) {
	out := map[chain.OutRef]chain.Reading[chain.ResolvedUtxo]{}
	for _, r := range refs {
		out[r] = chain.Value(chain.ResolvedUtxo{Address: chain.Address(a), Lovelace: 100_000_000})
	}
	return out, nil
}

// club is a 2 of 3 shared wallet whose members are three parties of the coordinator.
type club struct {
	t      *testing.T
	C      *partyrig.Workspace
	member map[string]*partyrig.Workspace
	key    map[string]chain.KeyHash
	in     txflow.Collecting
	to, bk *partyrig.Pipe
	wallet sharedwallet.Wallet
}

func newClub(t *testing.T) *club { t.Helper(); return newClubOf(t, false) }

// newClubOf is the club, with a stake part of its own script when staked.
func newClubOf(t *testing.T, staked bool) *club {
	t.Helper()
	clock := partyrig.NewClock(t0)
	ch := partyrig.NewChain(clock.Now())
	c := &club{t: t, C: partyrig.New(t, "coord", clock, ch), member: map[string]*partyrig.Workspace{}, key: map[string]chain.KeyHash{},
		to: partyrig.NewPipe(envelopeport.ViaNetwork), bk: partyrig.NewPipe(envelopeport.ViaNetwork)}
	w := sharedwallet.Wallet{Required: 2, Staked: staked}
	names, vkeys := []string{"ann", "bea", "cid"}, [][]byte(nil)
	for _, n := range names {
		m := partyrig.New(t, n, clock, ch)
		c.member[n], c.key[n] = m, m.AddKey(custody.RolePayment, n)
		c.C.Enroll(m, n, []party.Role{party.RoleSigner}, nil)
		var vk []byte
		if err := m.Store.View(ctx, func(r ports.NamedReader) (err error) {
			vk, err = r.Get(ports.NamedRef{Name: n, Kind: ports.AddrVKey})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		e, err := keyfile.ParseEnvelope(vk)
		if err != nil {
			t.Fatal(err)
		}
		k, err := e.Key32()
		if err != nil {
			t.Fatal(err)
		}
		w.Members = append(w.Members, sharedwallet.Member{Name: n, Key: [32]byte(k)})
		vkeys = append(vkeys, vk)
	}
	addr, err := w.Address(0)
	if err != nil {
		t.Fatal(err)
	}
	own := party.SharedWallet{Name: "club", Address: string(addr), Script: w.ScriptHash(), Required: 2}
	for _, m := range w.Members {
		own.Members = append(own.Members, [28]byte(m.Hash()))
	}
	for _, m := range c.member {
		m.EnrollScoped(c.C, "coord", []party.Role{party.RoleCoordinator}, party.Scope{KeyRoles: []custody.Role{custody.RolePayment}, Wallets: [][28]byte{own.Script}})
		m.Shared, m.Resolver = []party.SharedWallet{own}, oneAddress(addr)
	}
	c.in = txflow.Collecting{TTL: 1500, Needed: 2, Summary: txport.TxSummary{Kind: "payment"}, Queued: txport.QueuedTx{Type: "Transaction", FromName: "club"}}
	for i, n := range names {
		c.in.Slots = append(c.in.Slots, txflow.Slot{Label: n, Key: custody.KeyRef{Role: custody.RolePayment}, Hash: c.key[n], VKey: vkeys[i]})
	}
	c.in.Body = c.body(func(s *txbuild.BodySpec) { s.SpendScripts = [][]byte{w.ScriptJSON()} }, addr)
	c.wallet = w
	return c
}

func (c *club) body(edit func(*txbuild.BodySpec), to chain.Address) txbuild.TxBody {
	c.t.Helper()
	s := txbuild.BodySpec{Inputs: []chain.Utxo{{TxID: chain.TxID{0x60}, Lovelace: 100_000_000}}, Fee: 200_000, TTL: 1500,
		Outputs: []txbuild.Output{{Address: to, Lovelace: 99_800_000}}}
	edit(&s)
	b, err := native.Ledger{}.BuildBody(s)
	if err != nil {
		c.t.Fatal(err)
	}
	return b
}

func (c *club) open(name string, edit func(*txflow.Collecting)) (multisig.CollectionRef, error) {
	in := c.in
	in.Slots = slices.Clone(in.Slots)
	if edit != nil {
		edit(&in)
	}
	return c.C.Coordinator().OpenCollecting(ctx, name, in)
}

// ask gives the member the slot, asks for it, and has the member handle the request.
func (c *club) ask(ref multisig.CollectionRef, n string) {
	c.t.Helper()
	if _, err := c.C.Coordinator().Assign(ctx, ref, n, n); err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.C.Coordinator().RequestSignatures(ctx, multisig.RequestInput{Ref: ref, Purpose: "pay"}, c.to.Transport()); err != nil {
		c.t.Fatal(err)
	}
	for _, env := range c.to.Take() {
		if h, err := c.member[n].Signer().Handle(ctx, partyrig.Received(env, envelopeport.ViaNetwork)); err != nil || h.Effect != "stored" {
			c.t.Fatalf("%s: %+v %v", n, h, err)
		}
	}
}

func (c *club) approve(n string) multisig.Handled {
	c.t.Helper()
	s := c.member[n].Signer()
	pend, err := s.Pending(ctx)
	if err != nil || len(pend) != 1 {
		c.t.Fatalf("%s: %+v %v", n, pend, err)
	}
	rv, err := s.ReviewRequest(ctx, pend[0].ID)
	if err != nil {
		c.t.Fatal(err)
	}
	a, err := rv.Approval()
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := s.Approve(ctx, a); err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.member[n].Outbox().Flush(ctx, c.bk.Transport()); err != nil {
		c.t.Fatal(err)
	}
	return c.answer()
}

func (c *club) answer() multisig.Handled {
	c.t.Helper()
	envs := c.bk.Take()
	if len(envs) != 1 {
		c.t.Fatalf("%d envelopes", len(envs))
	}
	h, err := c.C.Coordinator().Handle(ctx, partyrig.Received(envs[0], envelopeport.ViaNetwork))
	if err != nil {
		c.t.Fatal(err)
	}
	return h
}

func (c *club) session(ref multisig.CollectionRef) signing.Session {
	c.t.Helper()
	in, err := c.C.Coordinator().Standalone(ctx, ref.Name)
	if err != nil {
		c.t.Fatal(err)
	}
	return in.Coll
}

// Two of the three who were asked are enough. The third answer, as good as the
// others, has no effect: the fee was counted for two. Then nobody else is asked.
//
// spec: SPO-Xparty-INV-605, SPO-Xparty-SEC-604
func TestTheThresholdOfASharedWalletIsMet(t *testing.T) {
	c := newClub(t)
	ref, err := c.open("pay", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.ask(ref, "ann")
	c.ask(ref, "bea")
	c.ask(ref, "cid")
	if h := c.approve("ann"); h.Refused || h.Complete {
		t.Fatalf("%+v", h)
	}
	if s := c.session(ref); s.StillNeeded() != 1 || len(s.Missing()) != 2 {
		t.Fatalf("%d of %v", s.StillNeeded(), s.Missing())
	}
	if h := c.approve("bea"); h.Refused || !h.Complete {
		t.Fatalf("%+v", h)
	}
	if h := c.approve("cid"); h.Refused || h.Effect != "acknowledged" || h.Reason != signing.ErrEnough.Error() {
		t.Fatalf("the third: %+v", h)
	}
	s := c.session(ref)
	ws, err := s.Witnesses()
	if err != nil || len(ws) != 2 || !s.Enough() || s.Missing() != nil || s.Slots[2].Filled() {
		t.Fatalf("%d witnesses, %v, %+v", len(ws), err, s.Slots)
	}
	if _, err := c.C.Coordinator().RequestSignatures(ctx, multisig.RequestInput{Ref: ref, Purpose: "pay"}, c.to.Transport()); !errors.Is(err, signing.ErrEnough) {
		t.Errorf("asked again: %v", err)
	}
	if _, err := c.C.Coordinator().Assign(ctx, ref, "cid", ""); !errors.Is(err, signing.ErrEnough) {
		t.Errorf("assigned again: %v", err)
	}
	if _, err := s.Fill(signing.Fill{Slot: "cid", ExpectVersion: s.Version, Witness: c.member["cid"].SignID(custody.RolePayment, "cid", s.Body.ID)}, 1000); !errors.Is(err, signing.ErrEnough) {
		t.Errorf("a third by file: %v", err)
	}
}

// A signature by a key that is not in the script is taken from nobody, nor is the
// good signature of a member for another transaction or another member's slot.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-INV-605
func TestAttackSignaturesThatAreNotAMembers(t *testing.T) {
	c := newClub(t)
	ref, err := c.open("pay", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.ask(ref, "ann")
	s := c.session(ref)
	pend, err := c.member["ann"].Signer().Pending(ctx)
	if err != nil || len(pend) != 1 {
		t.Fatal(pend, err)
	}
	asked := pend[0].ID
	eve := partyrig.New(t, "eve", partyrig.NewClock(t0), partyrig.NewChain(t0))
	eve.AddKey(custody.RolePayment, "eve")
	for name, w := range map[string]txbuild.Witness{
		"no member":           eve.SignID(custody.RolePayment, "eve", s.Body.ID),
		"another member":      c.member["bea"].SignID(custody.RolePayment, "bea", s.Body.ID),
		"another transaction": c.member["ann"].SignID(custody.RolePayment, "ann", [32]byte{1}),
	} {
		body := party.SigningResponse{Collection: multisig.CollectionID(ref, s), Slot: 0, Request: asked, Witness: party.EncodeWitness(w.VKey, w.Signature)}
		c.bk.Put(partyrig.Seal(t, c.member["ann"], c.C, body, time.Hour))
		if h := c.answer(); !h.Refused {
			t.Errorf("%s: %+v", name, h)
		}
		if c.session(ref).Slots[0].Filled() {
			t.Fatalf("%s: it was stored", name)
		}
	}
}

// The transaction decides who its members are and how many must sign.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-SEC-600
func TestAttackACollectionThatIsNotASharedWalletsPayment(t *testing.T) {
	c := newClub(t)
	eve := partyrig.New(t, "eve", partyrig.NewClock(t0), partyrig.NewChain(t0))
	evil := eve.AddKey(custody.RolePayment, "eve")
	for name, edit := range map[string]func(*txflow.Collecting){
		"a key that is no member":     func(in *txflow.Collecting) { in.Slots[1].Hash = evil },
		"fewer than the script asks":  func(in *txflow.Collecting) { in.Needed = 1 },
		"more than the script asks":   func(in *txflow.Collecting) { in.Needed = 3 },
		"too few members":             func(in *txflow.Collecting) { in.Slots = in.Slots[:1] },
		"no script at all":            func(in *txflow.Collecting) { in.Body = c.body(func(*txbuild.BodySpec) {}, c.addr()) },
		"a stake key among them":      func(in *txflow.Collecting) { in.Slots[1].Key.Role = custody.RoleStake },
		"a party without a threshold": func(in *txflow.Collecting) { in.Needed, in.Slots[1].Party = 0, c.C.FingerprintOf("bea") },
	} {
		if _, err := c.open("bad", edit); err == nil {
			t.Errorf("%s: opened", name)
			c.C.Coordinator().Discard(ctx, "bad")
		}
	}
	// Without a threshold a payment key is a payment key: by file only.
	ref, err := c.open("plain", func(in *txflow.Collecting) { in.Needed = 0 })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.C.Coordinator().Assign(ctx, ref, "ann", "ann"); !errors.Is(err, multisig.ErrNotAssignable) {
		t.Errorf("a payment key was given to a party: %v", err)
	}
}

func (c *club) addr() chain.Address { return chain.Address(c.member["ann"].Shared[0].Address) }
