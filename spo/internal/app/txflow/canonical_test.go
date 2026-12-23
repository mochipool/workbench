package txflow

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// swapCanon stands for a device tool whose `transaction transform` answers with
// the bytes it is set to, as a changed body.
type swapCanon struct {
	keyport.Signer // never called
	other          []byte
}

func (s swapCanon) Canonicalize(_ context.Context, _ txbuild.TxBody, _ txport.HardwareTxOptions) (txbuild.TxBody, bool, error) {
	return txbuild.TxBody{CBOR: s.other, ID: chain.TxID{0xee}}, true, nil
}

// viewsOf is a transaction viewer that knows the views of some transactions by
// their bytes, and fails on any other.
type viewsOf map[string]txview.TxView

func (v viewsOf) BodyOf(tx []byte) ([]byte, error) { return tx, nil }
func (v viewsOf) View(body []byte) (txview.TxView, error) {
	if w, ok := v[string(body)]; ok {
		return w, nil
	}
	return txview.TxView{}, errors.New("not a transaction body")
}
func (viewsOf) AuxOf([]byte) ([]byte, error)                   { return nil, nil }
func (viewsOf) ViewAux([]byte) (txview.AuxView, error)         { return txview.AuxView{}, nil }
func (viewsOf) ScriptsOf([]byte) ([][]byte, error)             { return nil, nil }
func (viewsOf) ActionsOf([]byte) ([]governance.Action, error)  { return nil, nil }
func (viewsOf) PlutusOf([]byte) (txbuild.PlutusWitness, error) { return txbuild.PlutusWitness{}, nil }

// A body that the device tool brought to its canonical form is taken only when
// it is the transaction that was built: the same view in every field, sets in
// any order. Another transaction, one that cannot be read, or no viewer to
// compare with, is refused, and the refusal says that nothing was signed.
//
// spec: SPO-Xcustody-SEC-993
func TestACanonicalBodyMustBeTheBuiltTransaction(t *testing.T) {
	ours, reordered, theirs := []byte("built"), []byte("canonical"), []byte("a different transaction altogether")
	in := []txview.ViewInput{{TxID: [32]byte{1}}, {TxID: [32]byte{2}}}
	view := txview.TxView{Inputs: in, Outputs: []txview.ViewOutput{{Address: "addr_test1x", Lovelace: 10_000_000}}, Fee: 170_000}
	same := view
	same.Inputs = []txview.ViewInput{in[1], in[0]}
	other := view
	other.Outputs = []txview.ViewOutput{{Address: "addr_test1attacker", Lovelace: 10_000_000}}
	v := viewsOf{string(ours): view, string(reordered): same, string(theirs): other}
	build := func(txbuild.BodySpec) (txbuild.TxBody, error) { return txbuild.TxBody{CBOR: ours}, nil }
	run := func(v txport.HardwareCanonicalizer, viewer viewsOf) (txbuild.TxBody, error) {
		if viewer == nil {
			return CanonicalBodies(context.Background(), v, nil, build, txport.HardwareTxOptions{})(txbuild.BodySpec{})
		}
		return CanonicalBodies(context.Background(), v, viewer, build, txport.HardwareTxOptions{})(txbuild.BodySpec{})
	}

	got, err := run(swapCanon{other: reordered}, v)
	if err != nil || string(got.CBOR) != string(reordered) {
		t.Fatalf("the same transaction in canonical order: %q %v", got.CBOR, err)
	}
	_, err = run(swapCanon{other: theirs}, v)
	if !errors.Is(err, ErrCanonicalDiffers) || !strings.Contains(err.Error(), "outputs differ") || !strings.Contains(err.Error(), "nothing was signed") {
		t.Fatalf("another transaction: %v", err)
	}
	if _, err = run(swapCanon{other: []byte("unreadable")}, v); !errors.Is(err, ErrCanonicalDiffers) {
		t.Fatalf("an unreadable body: %v", err)
	}
	if _, err = run(swapCanon{other: theirs}, nil); !errors.Is(err, ErrMisconfigured) {
		t.Fatalf("no viewer: %v", err)
	}
}
