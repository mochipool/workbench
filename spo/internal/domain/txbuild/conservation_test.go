package txbuild

import (
	"math/rand"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// assetTotals totals assets per id, without the ids whose total is zero.
func assetTotals(list ...[]chain.AssetAmount) map[string]uint64 {
	m := map[string]uint64{}
	for _, l := range list {
		for _, a := range l {
			m[string(a.Asset.Policy[:])+string(a.Asset.Name)] += a.Quantity
		}
	}
	for k, v := range m {
		if v == 0 {
			delete(m, k)
		}
	}
	return m
}

// Every layout mode conserves lovelace and every asset, mint and burn included,
// over random inputs (duplicate and zero-quantity asset entries among them): what
// the inputs hold and the withdrawal credits is what the outputs hold plus the
// fee, and no output carries a zero quantity. A refusal is fine, an unbalanced
// success is not. The seed is fixed, so a failure repeats.
//
// spec: SPO-Ptx-INV-004, SPO-Ptx-INV-007
func TestBalanceConservesValueInEveryLayout(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	pick := func() chain.AssetAmount {
		return asset(byte(r.Intn(3)), string([]byte{byte('a' + r.Intn(3))}), uint64(r.Intn(4)))
	}
	ok := 0
	for iter := 0; iter < 1000; iter++ {
		var ins []chain.Utxo
		for i := 0; i < 1+r.Intn(4); i++ {
			var as []chain.AssetAmount
			for j := 0; j < r.Intn(4); j++ {
				as = append(as, pick())
			}
			ins = append(ins, utxo(byte(i+1), uint64(r.Intn(8_000_000)), as...))
		}
		total, err := TotalOf(ins)
		if err != nil {
			t.Fatal(err)
		}
		var d Draft
		var mint []MintEntry
		var credit chain.Lovelace
		switch mode := r.Intn(8); mode {
		case 0:
			d, err = NewDraft(payer, dest, Lovelaces(chain.Lovelace(r.Intn(6_000_000))), ins, nil)
		case 1:
			d, err = NewDraft(payer, dest, All(), ins, nil)
		case 2:
			d, err = NewDraft(payer, dest, AllFunds(), ins, nil)
		case 3:
			d, err = NewDraft(payer, dest, Min(), ins, nil)
		case 4:
			var send []chain.AssetAmount
			for j := 0; j < 1+r.Intn(3); j++ {
				send = append(send, pick())
			}
			d, err = NewSendAssetsDraft(payer, dest, chain.Lovelace(r.Intn(3_000_000)), send, ins, nil)
		case 5:
			for j := 0; j < 1+r.Intn(3); j++ {
				a := pick()
				q := int64(a.Quantity) - 2
				if q == 0 {
					q = 1
				}
				mint = append(mint, MintEntry{Asset: a.Asset, Quantity: q})
			}
			d, err = NewMintDraft(payer, ins, mint, [][]byte{[]byte("{}")}, nil)
		case 6, 7:
			to := dest
			if mode == 7 {
				to = payer
			}
			credit = chain.Lovelace(1 + r.Intn(3_000_000))
			d, err = NewClaimDraft(payer, to, ins, Withdrawal{Reward: "stake_test", Amount: credit}, nil)
		}
		if err != nil {
			continue
		}
		b, err := d.Balance(1000, (&fakeLedger{}).ledger())
		if err != nil {
			continue
		}
		ok++
		var out chain.Lovelace
		var outAssets [][]chain.AssetAmount
		for _, o := range b.Spec.Outputs {
			out += o.Lovelace
			outAssets = append(outAssets, o.Assets)
			for _, a := range o.Assets {
				if a.Quantity == 0 {
					t.Fatalf("iter %d: a zero-quantity asset in an output", iter)
				}
			}
		}
		if out+b.Spec.Fee != total.Lovelace+credit {
			t.Fatalf("iter %d: lovelace in %d + %d, out %d + fee %d", iter, total.Lovelace, credit, out, b.Spec.Fee)
		}
		want := assetTotals(total.Assets)
		for _, m := range mint {
			k := string(m.Asset.Policy[:]) + string(m.Asset.Name)
			want[k] = uint64(int64(want[k]) + m.Quantity)
			if want[k] == 0 {
				delete(want, k)
			}
		}
		got := assetTotals(outAssets...)
		if len(got) != len(want) {
			t.Fatalf("iter %d: assets out %v, want %v", iter, got, want)
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("iter %d: asset %x out %d, want %d", iter, k, got[k], v)
			}
		}
	}
	if ok < 100 {
		t.Fatalf("only %d of 1000 drafts balanced", ok)
	}
}
