package chain

import (
	"errors"
	"strings"
	"testing"
)

// scriptPrice sets the price of a reference-script byte to num/den.
func scriptPrice(num, den uint64) func(*ProtocolParameters) {
	return func(p *ProtocolParameters) { p.MinFeeRefScriptCostPerByte = Rational{Num: num, Den: den} }
}

func mainnetLike() ProtocolParameters {
	return ProtocolParameters{TxFeePerByte: 44, TxFeeFixed: 155381, CoinsPerUTxOByte: 4310, MaxTxSize: 16384,
		StakeAddressDeposit: 2_000_000, StakePoolDeposit: 500_000_000, MinFeeRefScriptCostPerByte: Rational{Num: 15, Den: 1}}
}

// The parameters of a real network pass, and so do the bounds themselves. One
// step beyond any bound is refused with the parameter, its value, the bound and
// the source in the message. The deposits are not bounded.
//
// spec: SPO-Xchain-PRE-990
func TestProtocolParametersOutsideTheirBoundsAreRefused(t *testing.T) {
	if err := CheckParameters(mainnetLike(), "koios mainnet"); err != nil {
		t.Fatal(err)
	}
	edge := mainnetLike()
	edge.TxFeePerByte, edge.TxFeeFixed, edge.CoinsPerUTxOByte, edge.MaxTxSize = MaxTxFeePerByte, MaxTxFeeFixed, MaxCoinsPerUTxOByte, MaxMaxTxSize
	edge.MinFeeRefScriptCostPerByte = Rational{Num: 3 * MaxRefScriptCostPerByte, Den: 3}
	edge.StakePoolDeposit, edge.DRepDeposit, edge.GovActionDeposit = 1<<62, 1<<62, 1<<62
	if err := CheckParameters(edge, "x"); err != nil {
		t.Fatalf("at the bounds: %v", err)
	}
	small := mainnetLike()
	small.MaxTxSize = MinMaxTxSize
	small.MinFeeRefScriptCostPerByte = Rational{}
	if err := CheckParameters(small, "x"); err != nil {
		t.Fatalf("the smallest size and no reference-script price: %v", err)
	}
	for name, c := range map[string]struct {
		mod  func(*ProtocolParameters)
		says string
	}{
		"fixed fee":      {func(p *ProtocolParameters) { p.TxFeeFixed = 4_000_000_000 }, "minFeeB) from ogmios is 4000000000 lovelace, above the bound of 10000000"},
		"fee per byte":   {func(p *ProtocolParameters) { p.TxFeePerByte = MaxTxFeePerByte + 1 }, "minFeeA) from ogmios is 10001 lovelace"},
		"utxo byte":      {func(p *ProtocolParameters) { p.CoinsPerUTxOByte = MaxCoinsPerUTxOByte + 1 }, "coinsPerUTxOByte) from ogmios is 20001 lovelace, above the bound of 20000"},
		"mainnet x 5":    {func(p *ProtocolParameters) { p.CoinsPerUTxOByte = 5 * 4310 }, "needs a release of this program that raises it"},
		"small size":     {func(p *ProtocolParameters) { p.MaxTxSize = MinMaxTxSize - 1 }, "maxTxSize) from ogmios is 999 bytes, outside the bounds"},
		"large size":     {func(p *ProtocolParameters) { p.MaxTxSize = MaxMaxTxSize + 1 }, "is 1048577 bytes"},
		"script price":   {scriptPrice(3*MaxRefScriptCostPerByte+1, 3), "minFeeRefScriptCostPerByte) from ogmios is 30001/3"},
		"script no den":  {scriptPrice(1, 0), "is 1/0, not a number"},
		"script integer": {scriptPrice(MaxRefScriptCostPerByte+1, 1), "above the bound of 10000"},
	} {
		p := mainnetLike()
		c.mod(&p)
		err := CheckParameters(p, "ogmios")
		if !errors.Is(err, ErrImplausibleParameters) || !strings.Contains(err.Error(), c.says) || !strings.Contains(err.Error(), "nothing was built, signed or written") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
