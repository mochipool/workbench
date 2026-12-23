package transferfile

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/transfer"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// The online side snapshots an address that has a UTxO with a reference
// script; the offline side reads the file, and the selection leaves that UTxO
// out, as it does online (SPO-Xledger-PRE-996).
//
// spec: SPO-Xledger-INV-981, SPO-Ptx-MODE-004
func TestOfflineSelectionLeavesTheReferenceScriptOut(t *testing.T) {
	ref, _ := chain.ParseTxID(hashA)
	other, _ := chain.ParseTxID(hashB)
	live := []chain.Utxo{
		{TxID: ref, Index: 1, Lovelace: 20_000_000, HasReferenceScript: true},
		{TxID: other, Index: 0, Lovelace: 5_000_000},
	}
	b := transfer.Empty()
	if err := b.StartNew(transfer.Context{OnlineCLI: "11.2.3.0", OnlineNode: "light", Parameters: []byte(params), Era: "conway"}, "light", "d"); err != nil {
		t.Fatal(err)
	}
	if err := b.PutPayment(transfer.PaymentEntry{Address: addr, Name: "w", Outputs: transfer.OutputsFromChain(live)}, "d"); err != nil {
		t.Fatal(err)
	}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	f := write(t, string(raw))
	us, err := f.Utxos(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := txbuild.SelectAll.Select(us)
	if err != nil {
		t.Fatal(err)
	}
	if len(sel) != 1 || sel[0].TxID != other || txbuild.HeldBack(us) != 1 {
		t.Errorf("the offline selection is %+v of %+v", sel, us)
	}
}

// cardano-cli's own referenceScript field is read whoever wrote the file, and
// null is no script; so is the port's list. A file that says neither is read
// as holding none; a list that is not one is refused.
//
// spec: SPO-Xledger-INV-981
func TestTheTransferFileReadsEitherFormOfAReferenceScript(t *testing.T) {
	head := `{"protocol": {"parameters": ` + params + `, "era": "conway"}, "address": {"` + addr + `": {"name": "w", "type": "payment", "utxoJSON": {` +
		`"` + hashA + `#1": {"address": "` + addr + `", "value": {"lovelace": "20000000"}`
	tail := `}, "` + hashB + `#0": {"address": "` + addr + `", "value": {"lovelace": "5000000"}, "referenceScript": null}}`
	for name, c := range map[string]struct {
		file string
		want bool
	}{
		"cardano-cli's field": {head + `, "referenceScript": {"script": {"cborHex": "8200581c00000000000000000000000000000000000000000000000000000000", "description": "", "type": "SimpleScript"}, "scriptLanguage": "SimpleScriptLanguage"}` + tail + `}}}`, true},
		"the port's list":     {head + tail + `, "spoReferenceScripts": ["` + hashA + `#1"]}}}`, true},
		"neither":             {head + tail + `}}}`, false},
	} {
		us, err := write(t, c.file).Utxos(context.Background(), addr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// Sorted by key: hashB#0 first.
		if len(us) != 2 || us[1].HasReferenceScript != c.want || us[0].HasReferenceScript {
			t.Errorf("%s: %+v", name, us)
		}
	}
	bad := head + tail + `, "spoReferenceScripts": {"` + hashA + `#1": true}}}}`
	if _, err := write(t, bad).Utxos(context.Background(), addr); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("a damaged list: %v", err)
	}
}
