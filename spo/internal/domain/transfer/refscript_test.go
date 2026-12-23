package transfer

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// addressEntry returns the raw fields of address.<a> of a bundle.
func addressEntry(t *testing.T, b *Bundle, a string) map[string]json.RawMessage {
	t.Helper()
	var doc struct {
		Address map[string]map[string]json.RawMessage `json:"address"`
	}
	must(t, json.Unmarshal([]byte(marshal(t, b)), &doc))
	return doc.Address[a]
}

// The snapshot of a payment address says which UTxOs hold a reference script,
// in the port's own field next to utxoJSON, and reading it gives the fact back.
// utxoJSON keeps upstream's shape. A later snapshot without one removes the
// field.
//
// spec: SPO-Xledger-INV-981
func TestTheSnapshotKeepsTheReferenceScripts(t *testing.T) {
	withScript := u(hashA, 1, 20_000_000)
	withScript.HasReferenceScript = true
	live := []chain.Utxo{withScript, u(hashB, 0, 5_000_000)}

	b := fresh(t)
	must(t, b.PutPayment(PaymentEntry{Address: addr, Name: "w", Outputs: OutputsFromChain(live)}, d1))
	e := addressEntry(t, b, addr)
	var listed []string
	if err := json.Unmarshal(e[KeyReferenceScripts], &listed); err != nil || len(listed) != 1 || listed[0] != hashA+"#1" {
		t.Errorf("%s = %s (%v)", KeyReferenceScripts, e[KeyReferenceScripts], err)
	}
	if strings.Contains(string(e["utxoJSON"]), "eference") {
		t.Errorf("utxoJSON is not in upstream's shape: %s", e["utxoJSON"])
	}

	stored, err := b.StoredUtxos(addr)
	must(t, err)
	holds := map[string]bool{}
	for _, o := range stored {
		holds[o.Ref()] = o.ReferenceScript
	}
	if !holds[hashA+"#1"] || holds[hashB+"#0"] {
		t.Errorf("read back: %v", holds)
	}
	if err := SameUtxoSet(stored, live); err != nil {
		t.Errorf("the same set: %v", err)
	}
	if refs := UnstatedReferenceScripts(stored, live); len(refs) != 0 {
		t.Errorf("a snapshot that says so has nothing unstated: %v", refs)
	}

	// The chain says the UTxO holds no script, the snapshot says it does.
	plain := []chain.Utxo{u(hashA, 1, 20_000_000), u(hashB, 0, 5_000_000)}
	if err := SameUtxoSet(stored, plain); !errors.Is(err, ErrStale) {
		t.Errorf("a reference script the chain does not have: %v", err)
	}

	// A new snapshot without one drops the field.
	must(t, b.PutPayment(PaymentEntry{Address: addr, Name: "w", Outputs: OutputsFromChain(plain)}, d2))
	if v, ok := addressEntry(t, b, addr)[KeyReferenceScripts]; ok {
		t.Errorf("the field stays after a snapshot without reference scripts: %s", v)
	}
}

// A file that does not say (upstream's, or an older spo's) is taken as
// written: nothing is refused, and execute names the UTxOs that hold a script
// on the chain. cardano-cli's own referenceScript field, not null, is read
// whoever wrote the file; null is not a script; a damaged list is an error.
//
// spec: SPO-Xledger-INV-981
func TestASnapshotThatDoesNotSayIsTakenAsWritten(t *testing.T) {
	withScript := u(hashA, 1, 20_000_000)
	withScript.HasReferenceScript = true
	live := []chain.Utxo{withScript, u(hashB, 0, 5_000_000)}

	old := `{"address": {"` + addr + `": {"name": "w", "type": "payment", "utxoJSON": {` +
		`"` + hashA + `#1": {"address": "` + addr + `", "value": {"lovelace": "20000000"}},` +
		`"` + hashB + `#0": {"address": "` + addr + `", "value": {"lovelace": "5000000"}}}}}}`
	b, err := Parse([]byte(old))
	must(t, err)
	stored, err := b.StoredUtxos(addr)
	must(t, err)
	if err := SameUtxoSet(stored, live); err != nil {
		t.Errorf("a file that cannot say is refused: %v", err)
	}
	if refs := UnstatedReferenceScripts(stored, live); len(refs) != 1 || refs[0] != hashA+"#1" {
		t.Errorf("unstated: %v", refs)
	}

	cli := `{"address": {"` + addr + `": {"utxoJSON": {` +
		`"` + hashA + `#1": {"address": "` + addr + `", "value": {"lovelace": "20000000"}, "referenceScript": {"script": {"cborHex": "8200581c00000000000000000000000000000000000000000000000000000000", "description": "", "type": "SimpleScript"}, "scriptLanguage": "SimpleScriptLanguage"}},` +
		`"` + hashB + `#0": {"address": "` + addr + `", "value": {"lovelace": "5000000"}, "referenceScript": null}}}}}`
	b, err = Parse([]byte(cli))
	must(t, err)
	stored, err = b.StoredUtxos(addr)
	must(t, err)
	if len(stored) != 2 || !stored[0].ReferenceScript || stored[1].ReferenceScript {
		t.Errorf("cardano-cli's field: %+v", stored)
	}

	bad := `{"address": {"` + addr + `": {"utxoJSON": {"` + hashA + `#1": {"value": {"lovelace": "1"}}}, "` + KeyReferenceScripts + `": "` + hashA + `#1"}}}`
	b, err = Parse([]byte(bad))
	must(t, err)
	if _, err := b.StoredUtxos(addr); err == nil {
		t.Error("a list that is not a list of references is read")
	}
}
