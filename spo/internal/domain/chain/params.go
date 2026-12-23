package chain

import (
	"errors"
	"fmt"
)

// The bounds a protocol parameter must keep to before anything is computed from
// it (SPO-Xchain-PRE-990). They are generous: every public network and any sane
// private one is far inside them, so only an absurd answer, from a provider
// that lies or is broken, is refused. The deposits are not bounded: the ledger
// refuses a transaction whose deposit is not its own.
const (
	// MaxTxFeePerByte is the most minFeeA may be (mainnet: 44).
	MaxTxFeePerByte Lovelace = 10_000
	// MaxTxFeeFixed is the most minFeeB may be, 10 ADA (mainnet: 155381).
	MaxTxFeeFixed Lovelace = 10_000_000
	// MaxCoinsPerUTxOByte is the most coinsPerUTxOByte may be (mainnet: 4310),
	// about 4.6 times mainnet's price. It is tighter than the other bounds
	// because it is not a fee: an output that carries a token to somebody else
	// is given the minimum it must hold, so a provider that lies inside the bound
	// hands that recipient the operator's ADA and no fee rule sees it. At this
	// bound an output of one token holds 4.74 ADA, under 5
	// (TestAOneTokenOutputAtTheBoundHoldsUnderFiveADA in adapters/native); at
	// 100 000, the bound before, it held 23.7. A governance change of the price
	// beyond the bound needs a release of this program that raises it.
	MaxCoinsPerUTxOByte Lovelace = 20_000
	// MinMaxTxSize and MaxMaxTxSize bound maxTxSize (mainnet: 16384).
	MinMaxTxSize uint64 = 1_000
	MaxMaxTxSize uint64 = 1 << 20
	// MaxRefScriptCostPerByte is the most minFeeRefScriptCostPerByte may be, in
	// lovelace per byte (mainnet: 15).
	MaxRefScriptCostPerByte uint64 = 10_000
)

// ErrImplausibleParameters: a protocol parameter is outside the bounds of
// CheckParameters. Nothing is built, signed or written from such an answer.
var ErrImplausibleParameters = errors.New("the protocol parameters are not plausible")

// CheckParameters refuses protocol parameters that no network has: a fee, a
// price of a UTxO byte or of a reference-script byte above its bound, or a
// maximum transaction size outside its bounds. The error names the parameter,
// its value, the bound and the source.
//
// spec: SPO-Xchain-PRE-990
func CheckParameters(p ProtocolParameters, src Source) error {
	refuse := func(name string, value any, bound string) error {
		return fmt.Errorf("%w: %s from %s is %v, %s; nothing was built, signed or written", ErrImplausibleParameters, name, src, value, bound)
	}
	switch {
	case p.TxFeePerByte > MaxTxFeePerByte:
		return refuse("the fee per byte (minFeeA)", fmt.Sprintf("%d lovelace", p.TxFeePerByte), fmt.Sprintf("above the bound of %d lovelace (mainnet: 44)", MaxTxFeePerByte))
	case p.TxFeeFixed > MaxTxFeeFixed:
		return refuse("the fixed fee (minFeeB)", fmt.Sprintf("%d lovelace", p.TxFeeFixed), fmt.Sprintf("above the bound of %d lovelace, 10 ADA (mainnet: 155381)", MaxTxFeeFixed))
	case p.CoinsPerUTxOByte > MaxCoinsPerUTxOByte:
		return refuse("the price of a UTxO byte (coinsPerUTxOByte)", fmt.Sprintf("%d lovelace", p.CoinsPerUTxOByte), fmt.Sprintf("above the bound of %d lovelace (mainnet: 4310; a token output to somebody else holds the minimum this price sets, so a price beyond the bound needs a release of this program that raises it)", MaxCoinsPerUTxOByte))
	case p.MaxTxSize < MinMaxTxSize || p.MaxTxSize > MaxMaxTxSize:
		return refuse("the maximum transaction size (maxTxSize)", fmt.Sprintf("%d bytes", p.MaxTxSize), fmt.Sprintf("outside the bounds of %d to %d bytes (mainnet: 16384)", MinMaxTxSize, MaxMaxTxSize))
	}
	if r := p.MinFeeRefScriptCostPerByte; r.Den != 0 {
		if q := r.Num / r.Den; q > MaxRefScriptCostPerByte || q == MaxRefScriptCostPerByte && r.Num%r.Den != 0 {
			return refuse("the price of a reference-script byte (minFeeRefScriptCostPerByte)", fmt.Sprintf("%d/%d lovelace", r.Num, r.Den), fmt.Sprintf("above the bound of %d lovelace (mainnet: 15)", MaxRefScriptCostPerByte))
		}
	} else if r.Num != 0 {
		return refuse("the price of a reference-script byte (minFeeRefScriptCostPerByte)", fmt.Sprintf("%d/0", r.Num), "not a number")
	}
	return nil
}
