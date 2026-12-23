package txbuild

import (
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// A UTxO that holds a reference script is not spent: the script would be lost
// with it and the fee computed here does not pay for it. The selection leaves
// it out and says how many; when nothing else is left it refuses and says why.
//
// spec: SPO-Xledger-PRE-996, SPO-Xledger-OUT-997
func TestAReferenceScriptIsNeverSpent(t *testing.T) {
	ref := utxo(2, 3_000_000)
	ref.HasReferenceScript = true
	plain := utxo(1, 5_000_000)
	got, err := SelectAll.Select([]chain.Utxo{plain, ref})
	if err != nil || len(got) != 1 || got[0].TxID != plain.TxID {
		t.Fatalf("%+v %v", got, err)
	}
	if n := HeldBack([]chain.Utxo{plain, ref, ref}); n != 2 {
		t.Errorf("held back %d", n)
	}
	if HeldBackNote(0) != "" || !strings.Contains(HeldBackNote(2), "2 UTxO(s) of the paying address hold a reference script and are not spent") {
		t.Errorf("%q", HeldBackNote(2))
	}
	_, err = SelectAll.Select([]chain.Utxo{ref, ref})
	if !errors.Is(err, ErrOnlyReferenceScripts) || !strings.Contains(err.Error(), "2 UTxO(s)") || !strings.Contains(err.Error(), "destroy its script") {
		t.Fatalf("%v", err)
	}
	if _, err := SelectAll.Select(nil); !errors.Is(err, ErrNoFunds) {
		t.Fatalf("%v", err)
	}
}
