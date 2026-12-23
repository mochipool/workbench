package ownproof_test

import (
	"errors"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/ownproof"
	"github.com/mochipool/workbench/spo/internal/app/proofsign"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
)

// A revoke of this device ends its own binding, and the binding made right after
// it starts later than the revoke, so that peers take it. A revoke of another
// device leaves the own binding alone.
//
// spec: SPO-Xmail-IF-011
func TestRevokeWithAVaultKey(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.Bind(ctx, r.key, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Revoke(ctx, r.key, proofsign.RevokeTarget{Device: walletprooftest.Device(9)}); err != nil {
		t.Fatal(err)
	}
	if r.state().Binding == nil {
		t.Fatal("the revoke of another device dropped the own binding")
	}
	res, err := r.svc.Revoke(ctx, r.key, proofsign.RevokeTarget{Device: r.svc.Device})
	if err != nil {
		t.Fatal(err)
	}
	if r.state().Binding != nil {
		t.Fatal("the revoked binding is still there")
	}
	r.clk.advance(2 * time.Second)
	next, err := r.svc.Bind(ctx, r.key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if next.Binding.From <= res.Revoke.NotBefore {
		t.Errorf("the new binding from %d is covered by the revoke of %d", next.Binding.From, res.Revoke.NotBefore)
	}
	if _, err := r.svc.Revoke(ctx, r.key, proofsign.RevokeTarget{All: true}); err != nil {
		t.Fatal(err)
	}
	if r.state().Binding != nil {
		t.Error("a revoke of every device left this one's binding")
	}
}

// The external wallet's way, and a pool id is refused on both.
//
// spec: SPO-Xmail-IF-011
func TestRevokeWithAnExternalWallet(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.Bind(ctx, r.key, 0); err != nil {
		t.Fatal(err)
	}
	ext := proofsign.ExternalWallet{KeyHash: r.wallet.Key}
	self := proofsign.RevokeTarget{Device: r.svc.Device}
	// the answer to a printed binding is not an answer to a revoke
	r.clk.advance(2 * time.Second)
	if _, err := r.svc.PrintBinding(ctx, ext, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.ImportRevoke(ctx, []byte{1}, []byte{1}); !errors.Is(err, ownproof.ErrNoPrepared) {
		t.Errorf("a revoke imported against a printed binding: %v", err)
	}
	p, err := r.svc.PrintRevoke(ctx, ext, self)
	if err != nil {
		t.Fatal(err)
	}
	if r.state().Binding == nil {
		t.Error("printing already dropped the binding")
	}
	if _, err := r.svc.ImportRevoke(ctx, r.wallet.Sign1(p.Payload, false), r.wallet.COSEKey()); err != nil {
		t.Fatal(err)
	}
	if st := r.state(); st.Binding != nil || st.Prepared != nil {
		t.Errorf("%+v", st)
	}
	r.pools = map[[28]byte]bool{walletproof.KeyHash(r.wallet.Key): true}
	if _, err := r.svc.Revoke(ctx, r.key, self); !errors.Is(err, ownproof.ErrPoolID) {
		t.Errorf("a pool id signed a revoke: %v", err)
	}
	if _, err := r.svc.PrintRevoke(ctx, ext, self); !errors.Is(err, ownproof.ErrPoolID) {
		t.Errorf("a revoke was printed for a pool id: %v", err)
	}
}

// The device withdraws its own proofs without the wallet; the next binding starts
// after the revoke.
//
// spec: SPO-Xmail-IF-061
func TestRevokeByTheDevice(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.Bind(ctx, r.key, 0); err != nil {
		t.Fatal(err)
	}
	signed := r.signed
	fail := func(int64) ([64]byte, error) { return [64]byte{}, errors.New("no key") }
	if _, err := r.svc.RevokeByDevice(ctx, fail); err == nil || r.state().Binding == nil {
		t.Fatalf("a revoke that was not signed changed the record: %v", err)
	}
	m, err := r.svc.RevokeByDevice(ctx, func(int64) ([64]byte, error) { return [64]byte{1}, nil })
	if err != nil || m.NotBefore != r.clk.Now().Unix() || m.Signature != [64]byte{1} {
		t.Fatalf("%+v %v", m, err)
	}
	if r.state().Binding != nil || r.signed != signed {
		t.Error("the binding stayed, or the wallet signed")
	}
	next, err := r.svc.Bind(ctx, r.key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if next.Binding.From <= m.NotBefore {
		t.Errorf("the new binding from %d is covered by the revoke of %d", next.Binding.From, m.NotBefore)
	}
}
