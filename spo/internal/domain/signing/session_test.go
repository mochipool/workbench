package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

type signer struct {
	priv ed25519.PrivateKey
}

func newSigner() signer {
	_, p, _ := ed25519.GenerateKey(nil)
	return signer{p}
}

func (s signer) hash() txbuild.KeyHash { return txbuild.HashKey(s.priv.Public().(ed25519.PublicKey)) }

func (s signer) witness(body txbuild.TxBody) txbuild.Witness {
	var w txbuild.Witness
	copy(w.VKey[:], s.priv.Public().(ed25519.PublicKey))
	copy(w.Signature[:], ed25519.Sign(s.priv, body.ID[:]))
	return w
}

type rig struct {
	cold, pay, owner signer
	body             txbuild.TxBody
	c                Session
}

func newRig(t *testing.T) rig {
	t.Helper()
	r := rig{cold: newSigner(), pay: newSigner(), owner: newSigner()}
	cbor := []byte("a transaction body")
	r.body = txbuild.TxBody{CBOR: cbor, ID: sha256.Sum256(cbor)}
	c, err := open(Session{ID: 1700000000, Type: PoolRegistration, TTL: 1000, PayName: "pay", PayAmount: 505_000_000, PayReturn: 100,
		Body: r.body, Slots: []Slot{
			{Name: "mypool.node", Role: custody.RolePoolCold, KeyHash: r.cold.hash()},
			{Name: "pay", Role: custody.RolePayment, KeyHash: r.pay.hash()},
			{Name: "alice.staking", Role: custody.RoleStake, KeyHash: r.owner.hash(), PartyFingerprint: identity.Fingerprint{9, 9}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	return r
}

func (r rig) fill(t *testing.T, c Session, slot string, s signer, tip uint64) (Session, error) {
	t.Helper()
	return c.Fill(Fill{Slot: slot, Witness: s.witness(r.body), ExpectVersion: c.Version}, tip)
}

func open(s Session) (Session, error) { return Open(s, Unchecked) }

// spec: SPO-05c-INV-001, SPO-05c-INV-003, SPO-05c-INV-005, SPO-05c-OUT-002, SPO-Xparty-PRE-003
func TestOpeningACollection(t *testing.T) {
	r := newRig(t)
	if r.c.Version != 1 || r.c.State(10) != OpenIncomplete || len(r.c.Missing()) != 3 {
		t.Fatalf("%+v", r.c)
	}
	if got := strings.Join(r.c.Missing(), ","); got != "mypool.node,pay,alice.staking" {
		t.Errorf("slot order %s", got)
	}
	bad := []func(c *Session){
		func(c *Session) { c.ID = 0 },
		func(c *Session) { c.Type = "x" },
		func(c *Session) { c.Body = txbuild.TxBody{} },
		func(c *Session) { c.Slots = nil },
		func(c *Session) { c.Slots = append(c.Slots, c.Slots[0]) },
		func(c *Session) { w := txbuild.Witness{}; c.Slots[0].Witness = &w },
		func(c *Session) { c.Slots[1].Name = "" },
	}
	for i, f := range bad {
		c := Session{ID: 1, Type: PoolRegistration, Body: r.body, Slots: []Slot{{Name: "a"}, {Name: "b"}}}
		f(&c)
		if _, err := open(c); !errors.Is(err, ErrMalformed) {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

// spec: SPO-05d-INV-006, SPO-05d-SEC-003, SPO-Xparty-PRE-005, SPO-Xidentity-SEC-001
func TestFillVerifiesBeforeTouchingTheSlot(t *testing.T) {
	r := newRig(t)
	other := newSigner()
	cases := []struct {
		name string
		fill Fill
		want error
	}{
		{"a witness of another key", Fill{Slot: "pay", Witness: other.witness(r.body), ExpectVersion: 1}, txbuild.ErrWitnessKey},
		{"the cold key's witness in the payer's slot", Fill{Slot: "pay", Witness: r.cold.witness(r.body), ExpectVersion: 1}, txbuild.ErrWitnessKey},
		{"a signature over another body", Fill{Slot: "pay", Witness: r.pay.witness(txbuild.TxBody{ID: chain.TxID{9}}), ExpectVersion: 1}, txbuild.ErrWitnessSignature},
		{"a corrupted signature", func() Fill {
			w := r.pay.witness(r.body)
			w.Signature[3] ^= 1
			return Fill{Slot: "pay", Witness: w, ExpectVersion: 1}
		}(), txbuild.ErrWitnessSignature},
		{"an unknown slot", Fill{Slot: "ghost", Witness: r.pay.witness(r.body), ExpectVersion: 1}, ErrUnknownSlot},
		{"a stale version", Fill{Slot: "pay", Witness: r.pay.witness(r.body), ExpectVersion: 7}, ErrVersionConflict},
	}
	for _, c := range cases {
		got, err := r.c.Fill(c.fill, 10)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if got.Version != 1 || len(got.Missing()) != 3 {
			t.Errorf("%s: the collection changed", c.name)
		}
	}
	// The refusals are custody's: Fill holds no check of its own.
	if _, err := r.c.Fill(cases[0].fill, 10); !errors.Is(err, custody.ErrWitnessKey) {
		t.Errorf("a wrong key is refused by another check than custody's: %v", err)
	}
	if _, err := r.c.Fill(cases[2].fill, 10); !errors.Is(err, custody.ErrWitnessSignature) {
		t.Errorf("a wrong signature is refused by another check than custody's: %v", err)
	}
	// The input is never mutated: a fill returns a new collection.
	next, err := r.fill(t, r.c, "pay", r.pay, 10)
	if err != nil || next.Version != 2 || len(r.c.Missing()) != 3 || len(next.Missing()) != 2 {
		t.Fatalf("%v %+v", err, next)
	}
}

// spec: SPO-Xparty-INV-014
func TestFillIsACompareAndSet(t *testing.T) {
	r := newRig(t)
	a, err := r.fill(t, r.c, "pay", r.pay, 10)
	if err != nil {
		t.Fatal(err)
	}
	// A second response read from the same version loses.
	if _, err := r.fill(t, r.c, "mypool.node", r.cold, 10); err != nil {
		t.Fatal(err) // it is a different slot on the same base: the base is version 1
	}
	if _, err := r.c.Fill(Fill{Slot: "pay", Witness: r.pay.witness(r.body), ExpectVersion: a.Version - 1}, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Fill(Fill{Slot: "pay", Witness: r.pay.witness(r.body), ExpectVersion: 1}, 10); !errors.Is(err, ErrVersionConflict) {
		t.Errorf("stale: %v", err)
	}
	// The same slot again at the current version: refused unless overwrite is confirmed.
	if _, err := a.Fill(Fill{Slot: "pay", Witness: r.pay.witness(r.body), ExpectVersion: a.Version}, 10); !errors.Is(err, ErrSlotFilled) {
		t.Errorf("filled: %v", err)
	}
	if b, err := a.Fill(Fill{Slot: "pay", Witness: r.pay.witness(r.body), ExpectVersion: a.Version, Overwrite: true}, 10); err != nil || b.Version != 3 {
		t.Errorf("overwrite: %v", err)
	}
}

// spec: SPO-05d-INV-003, SPO-Xparty-INV-015, SPO-05c-INV-008
func TestStatesAndExpiry(t *testing.T) {
	r := newRig(t)
	if r.c.State(999) != OpenIncomplete || r.c.State(1000) != Expired || r.c.State(1<<64-1) != Expired {
		t.Error("the collection is expired when the tip has reached the ttl slot, at any tip")
	}
	c, _ := r.fill(t, r.c, "mypool.node", r.cold, 10)
	c, _ = r.fill(t, c, "pay", r.pay, 10)
	if c.State(10) != OpenIncomplete {
		t.Error("one slot is still empty")
	}
	c, err := r.fill(t, c, "alice.staking", r.owner, 10)
	if err != nil || c.State(10) != OpenComplete {
		t.Fatalf("%v %s", err, c.State(10))
	}
	ws, err := c.Witnesses()
	if err != nil || len(ws) != 3 {
		t.Fatalf("%v", err)
	}
	if _, err := r.c.Witnesses(); err == nil {
		t.Error("witnesses of an incomplete collection")
	}
	// Expired: no response is accepted and nothing assembles.
	if _, err := r.fill(t, r.c, "pay", r.pay, 1001); !errors.Is(err, ErrNotOpen) {
		t.Errorf("expired: %v", err)
	}
	if c.State(1001) != Expired {
		t.Error("a complete collection expires too")
	}
	// Submitted and Discarded are terminal and accept no response.
	for _, end := range []State{Submitted, Discarded} {
		closed, err := c.Close(end)
		if err != nil || closed.State(10) != end {
			t.Errorf("close %s: %v", end, err)
		}
		if _, err := r.fill(t, closed, "pay", r.pay, 10); !errors.Is(err, ErrNotOpen) {
			t.Errorf("%s accepted a fill: %v", end, err)
		}
	}
	if _, err := c.Close(OpenComplete); err == nil {
		t.Error("closed as open")
	}
}

// A collection is expired when the tip has reached its TTL slot, as the signer
// holds a request expired.
// spec: SPO-Xparty-INV-015
func TestStateAtTipExpiresAtTheTTLSlot(t *testing.T) {
	c, err := open(Session{ID: 1, Type: GenericTransaction, TTL: 1000, Body: txbuild.TxBody{CBOR: []byte{1}, ID: chain.TxID{1}},
		Slots: []Slot{{Name: "a"}}})
	if err != nil {
		t.Fatal(err)
	}
	for tip, want := range map[uint64]State{999: OpenIncomplete, 1000: Expired, 1001: Expired, 1<<64 - 1: Expired} {
		if got := c.StateAtTip(tip); got != want {
			t.Errorf("tip %d: %s, want %s", tip, got, want)
		}
	}
}
