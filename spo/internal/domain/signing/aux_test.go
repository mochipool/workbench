package signing

import (
	"errors"
	"testing"

	"golang.org/x/crypto/blake2b"

	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// The auxiliary data matches the body's hash, or it is refused.
// spec: SPO-Xparty-PR-002
func TestCheckAuxData(t *testing.T) {
	aux := []byte{0xa1, 0x01, 0x02}
	sum := blake2b.Sum256(aux)
	if err := CheckAuxData(txview.TxView{AuxDataHash: &sum}, aux); err != nil {
		t.Fatal(err)
	}
	if err := CheckAuxData(txview.TxView{}, nil); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		v   txview.TxView
		aux []byte
	}{
		"hash, no data": {txview.TxView{AuxDataHash: &sum}, nil},
		"mismatch":      {txview.TxView{AuxDataHash: &sum}, []byte{0xa1, 0x01, 0x03}},
		"data, no hash": {txview.TxView{}, aux},
	} {
		if err := CheckAuxData(tc.v, tc.aux); !errors.Is(err, ErrAuxData) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
