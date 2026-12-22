package relayself_test

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/relaybinding"
	"github.com/mochipool/workbench/spo/internal/app/relayself"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relaybind/relaybindtest"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// A prepared binding request for another device (from before a rotation) is
// dropped with a notice, never imported here.
//
// spec: SPO-Xrelaybind-OUT-097
func TestForeignPreparedIsDropped(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.PrintBinding(ctx, relaybinding.ExternalWallet{KeyHash: r.wallet.Key}, 0); err != nil {
		t.Fatal(err)
	}
	other := r.service(r.store)
	other.Device = relaybindtest.Device(2)
	st, err := other.Load(ctx)
	if err != nil || st.Prepared != nil || !st.ForeignPrepared {
		t.Fatalf("prepared %+v, notice %v, %v", st.Prepared, st.ForeignPrepared, err)
	}
	if _, err := other.ImportBinding(ctx, []byte{1}, []byte{1}); !errors.Is(err, relayself.ErrNoPrepared) {
		t.Fatalf("an import into another device's request: %v", err)
	}
}

// Every path that names a wallet key refuses a key that is a pool id this
// workspace knows (its own pool known only by id included), before anything is
// signed or printed; a pool id added between print and import refuses the
// import; without a pool-id source nothing is signed.
//
// spec: SPO-Xrelaybind-SEC-075
func TestPoolIDIsRefusedOnEveryWalletPath(t *testing.T) {
	r := newRig(t)
	ext := relaybinding.ExternalWallet{KeyHash: r.wallet.Key}
	r.pools = map[[28]byte]bool{r.wallet.Key: true}
	if _, err := r.svc.Bind(ctx, r.key, 0); !errors.Is(err, relayself.ErrPoolID) {
		t.Errorf("bind: %v", err)
	}
	if _, err := r.svc.PrintBinding(ctx, ext, 0); !errors.Is(err, relayself.ErrPoolID) {
		t.Errorf("print: %v", err)
	}
	addr := relaybinding.ExternalWallet{Address: r.wallet.EnterpriseAddress(0)}
	if _, err := r.svc.PrintBinding(ctx, addr, 0); !errors.Is(err, relayself.ErrPoolID) {
		t.Errorf("print for an address: %v", err)
	}
	if _, err := r.svc.CheckExternal(ctx, ext); !errors.Is(err, relayself.ErrPoolID) {
		t.Errorf("check: %v", err)
	}
	if r.signed != 0 || r.state().Prepared != nil {
		t.Fatalf("a refused path signed %d or stored something", r.signed)
	}
	// the pool becomes known between print and import
	r.pools = nil
	p, err := r.svc.PrintBinding(ctx, ext, 0)
	if err != nil {
		t.Fatal(err)
	}
	r.pools = map[[28]byte]bool{r.wallet.Key: true}
	if _, err := r.svc.ImportBinding(ctx, r.wallet.Sign1(p.Payload, false), r.wallet.COSEKey()); !errors.Is(err, relayself.ErrPoolID) {
		t.Errorf("import binding: %v", err)
	}
	if st := r.state(); st.Binding != nil {
		t.Fatal("a refused import stored something")
	}
	r.svc.PoolIDs = nil
	r.pools = nil
	if _, err := r.svc.Bind(ctx, r.key, 0); !errors.Is(err, relayself.ErrNoPoolSource) {
		t.Errorf("no pool-id source: %v", err)
	}
}

// CheckExternal says whether the workspace knows the key, so the command asks
// for the typed confirmation for one it does not know.
//
// spec: SPO-Xrelaybind-SEC-075
func TestCheckExternalSaysWhetherTheKeyIsKnown(t *testing.T) {
	r := newRig(t)
	known, err := r.svc.CheckExternal(ctx, relaybinding.ExternalWallet{KeyHash: r.wallet.Key})
	if err != nil || !known {
		t.Fatalf("a key with a payment history: %v %v", known, err)
	}
	r.svc.Sign.History = func(context.Context, identity.Ref) (custody.RoleHistory, bool, error) {
		return custody.RoleHistory{}, false, nil
	}
	known, err = r.svc.CheckExternal(ctx, relaybinding.ExternalWallet{KeyHash: r.wallet.Key})
	if err != nil || known {
		t.Fatalf("a key this workspace has no history of: %v %v", known, err)
	}
}

// The rotation of this device's party identity drops the binding and the
// prepared request, in the rotation's own transaction, because both name the
// replaced device; the new device starts without one and binds as any device
// does. A workspace that never bound gets no record.
//
// spec: SPO-Xrelaybind-SEC-076
func TestRotationDropsTheBindingOfTheOldDevice(t *testing.T) {
	r := newRig(t)
	old, next := relaybindtest.Device(r.dev), relaybindtest.Device(2)
	rotate := func(dev party.Fingerprint) (dropped bool, until int64, err error) {
		err = r.store.Update(ctx, func(w ports.NamedWriter) error {
			var err error
			dropped, until, err = r.svc.OnRotated(w, dev)
			return err
		})
		return dropped, until, err
	}
	if dropped, _, err := rotate(old); err != nil || dropped {
		t.Fatalf("nothing bound: %v %v", dropped, err)
	}
	if err := r.store.View(ctx, func(rd ports.NamedReader) error { _, err := rd.Get(own); return err }); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("a rotation made a record: %v", err)
	}
	res, err := r.svc.Bind(ctx, r.key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.PrintBinding(ctx, relaybinding.ExternalWallet{KeyHash: r.wallet.Key}, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rotate(next); err == nil || r.state().Binding == nil {
		t.Fatal("a rotation of another device was taken")
	}
	if dropped, until, err := rotate(old); err != nil || !dropped || until != res.Binding.Until {
		t.Fatalf("the rotation: %v %d %v", dropped, until, err)
	}
	ns := r.service(r.store)
	ns.Device = next
	if s, err := ns.Status(ctx); err != nil || s.Binding != nil || s.Foreign != nil || s.Prepared != nil || s.ForeignPrepared {
		t.Fatalf("status after the rotation: %+v %v", s, err)
	}
	if _, err := ns.Bind(ctx, r.key, 0); err != nil {
		t.Fatalf("bind after the rotation: %v", err)
	}
}
