package governance

import (
	"errors"
	"math"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// sizeFee answers one fee for every body.
type sizeFee chain.Lovelace

func (f sizeFee) EstimateFee(chain.ProtocolParameters, txbuild.TxBody, uint) (chain.Lovelace, error) {
	return chain.Lovelace(f), nil
}
func (sizeFee) EstimateSize(txbuild.TxBody, uint) (int, error) { return 0, nil }

// The fee of a script transaction is the fee of its size plus the price of the
// units; a sum that does not fit is refused, not wrapped to a small fee.
//
// spec: SPO-Xledger-INV-999
func TestTheScriptFeeDoesNotWrap(t *testing.T) {
	f, err := scriptFees{FeeEstimator: sizeFee(200_000), extra: 50_000}.EstimateFee(chain.ProtocolParameters{}, txbuild.TxBody{}, 1)
	if err != nil || f != 250_000 {
		t.Fatalf("%d %v", f, err)
	}
	f, err = scriptFees{FeeEstimator: sizeFee(200_000), extra: math.MaxUint64 - 100_000}.EstimateFee(chain.ProtocolParameters{}, txbuild.TxBody{}, 1)
	if !errors.Is(err, txbuild.ErrOverflow) {
		t.Fatalf("%d %v", f, err)
	}
}
