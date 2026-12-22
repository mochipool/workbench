package assets

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// A mint and a burn under a policy whose key is elsewhere open a collection: nothing is
// sent, and the change of the asset record waits under the transaction's id. When the
// collection does not open, nothing waits.
//
// spec: SPO-Xparty-PRE-600
func TestMintAndBurnAreSignedElsewhere(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	w.policy("free", 0)
	if err := w.store.Update(ctx, func(nw ports.NamedWriter) error {
		return nw.Delete(ports.NamedRef{Name: "free", Kind: ports.PolicySKey})
	}); err != nil {
		t.Fatal(err)
	}
	pending := func() []string {
		l, err := filepath.Glob(filepath.Join(w.dir, "*.pending"))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	if _, err := (MintAsset{Base: w.base(false)}).Run(ctx, mintReq("free.tok", "5")); !errors.Is(err, ErrPolicyFiles) {
		t.Fatalf("no key and no collection: %v", err)
	}
	b := w.base(false)
	boom := errors.New("the name is taken")
	b.Collect = func(context.Context, txflow.Collecting) error { return boom }
	if _, err := (MintAsset{Base: b}).Run(ctx, mintReq("free.tok", "5")); !errors.Is(err, boom) || len(pending()) != 0 {
		t.Errorf("a collection that does not open: %v, waiting %v", err, pending())
	}
	var got *txflow.Collecting
	b.Collect = func(_ context.Context, x txflow.Collecting) error { got = &x; return nil }
	res, err := MintAsset{Base: b}.Run(ctx, mintReq("free.tok", "5"))
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || len(got.Slots) != 2 || got.Slots[0].Key.Role != custody.RolePolicy || res.Submitted || res.Queued || len(w.sub.got) != 0 {
		t.Errorf("%+v %+v", got, res)
	}
	if !w.exists(res.TxID.String()+".pending") || w.exists("free.tok.asset") {
		t.Error("the change of the record does not wait")
	}

	holds(w, res.PolicyID, "tok", 5)
	got = nil
	burnt, err := BurnAsset{Base: b}.Run(ctx, mintReq("free.tok", "2"))
	if err != nil || got == nil || burnt.Submitted || !w.exists(burnt.TxID.String()+".pending") {
		t.Errorf("burn: %v %+v", err, burnt)
	}
}
