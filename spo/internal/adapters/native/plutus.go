package native

import (
	"fmt"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/common"

	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// The Plutus part of a Conway body, as cardano-cli 11.2.3.0 `transaction
// build-raw` writes it for a proposal validated by a script:
//
//	body key 13   collateral inputs, a tag-258 set sorted by id and index
//	body key 11   the script-data hash
//	witness 7     tag-258 set of the scripts, each a CBOR byte string
//	witness 5     the redeemers, a map {[tag, index]: [data, [memory, steps]]}
//
// The script-data hash is blake2b-256 over the redeemers as the witness set
// carries them, the datums (none here, so nothing) and the language views: for
// PlutusV3 a map {2: [cost model values]} with a definite-length array. A
// different byte of the redeemers, or a cost model of another network, gives
// another hash and the transaction is refused by the ledger.

// plutusParts are what BuildBody puts into the body and the witness set.
type plutusParts struct {
	collateral []byte // value of key 13
	dataHash   [32]byte
	witnessSet orderedMap
}

func encodePlutus(p *txbuild.PlutusAttachment) (plutusParts, error) {
	var out plutusParts
	if err := p.Validate(); err != nil {
		return out, err
	}
	var err error
	if out.collateral, err = encodeInputs(p.Collateral); err != nil {
		return out, fmt.Errorf("the collateral: %w", err)
	}
	red := orderedMap{}
	for _, r := range p.Redeemers {
		red = append(red, mapEntry{
			common.RedeemerKey{Tag: common.RedeemerTag(r.Tag), Index: r.Index},
			// The data keeps its bytes: they are what the script's file says.
			[]any{cbor.RawMessage(r.Data), []uint64{r.Units.Mem, r.Units.Steps}},
		})
	}
	redeemers, err := cbor.Encode(red)
	if err != nil {
		return out, err
	}
	lang := uint(p.Script.Language) - 1 // PlutusV3 is language 2
	views, err := common.EncodeLangViews(map[uint]struct{}{lang: {}}, map[uint][]int64{lang: p.CostModel})
	if err != nil {
		return out, err
	}
	out.dataHash = blake256(append(append([]byte(nil), redeemers...), views...))
	out.witnessSet = orderedMap{{7, cbor.Set{p.Script.Bytes}}, {5, cbor.RawMessage(redeemers)}}
	return out, nil
}

// ScriptDataHash is the script-data hash of a Plutus attachment: what body key
// 11 holds.
func ScriptDataHash(p *txbuild.PlutusAttachment) ([32]byte, error) {
	parts, err := encodePlutus(p)
	return parts.dataHash, err
}

var errPlutusAndMint = fmt.Errorf("a transaction with a Plutus script and a mint field is not built")
