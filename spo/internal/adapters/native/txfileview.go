package native

import (
	"encoding/hex"
	"encoding/json"

	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// ActionsOf implements reviewport.TxViewer. Each proposal goes through the reader of the
// action files, which refuses whatever is not exactly what the builder would write for
// the action it was read as.
//
// spec: SPO-Xparty-PRE-601
func (TxViewer) ActionsOf(body []byte) ([]governance.Action, error) {
	it, err := parseOne(body)
	if err != nil {
		return nil, err
	}
	if it.major != 5 {
		return nil, viewErr("the body is not a map")
	}
	var out []governance.Action
	for i, k := range it.keys {
		if k.major != 0 || k.u != 20 {
			continue
		}
		els, err := setOf(it.vals[i])
		if err != nil {
			return nil, err
		}
		for _, e := range els {
			env, err := json.Marshal(struct {
				Type    string `json:"type"`
				CborHex string `json:"cborHex"`
			}{actionEnvelopeType, hex.EncodeToString(e.raw)})
			if err != nil {
				return nil, err
			}
			af, err := Ledger{}.DecodeActionFile(env)
			if err != nil {
				return nil, viewErr("a governance action: %v", err)
			}
			out = append(out, af.Action)
		}
	}
	return out, nil
}

// PlutusOf implements reviewport.TxViewer: keys 3, 6 and 7 of the witness set (the scripts
// of Plutus 1 to 3) and key 5 (the redeemers). Keys 0 and 1 are the signatures and the
// native scripts, which Witnesses and ScriptsOf return; every other key is named.
//
// spec: SPO-Xparty-PRE-601
func (TxViewer) PlutusOf(tx []byte) (txbuild.PlutusWitness, error) {
	var out txbuild.PlutusWitness
	it, err := parseOne(tx)
	if err != nil {
		return out, err
	}
	if it.major != 4 || len(it.arr) != 4 || it.arr[1].major != 5 {
		return out, viewErr("not a transaction [body, witnesses, valid, auxiliary data]")
	}
	ws := it.arr[1]
	for i, k := range ws.keys {
		if k.major != 0 {
			return out, viewErr("a key of the witness set")
		}
		switch k.u {
		case 0, 1:
		case 3, 6, 7:
			els, err := setOf(ws.vals[i])
			if err != nil {
				return out, err
			}
			for _, e := range els {
				if e.major != 2 {
					return out, viewErr("a Plutus script is a byte string")
				}
				out.Scripts = append(out.Scripts, nativescript.Hash(map[uint64]uint8{3: 1, 6: 2, 7: 3}[k.u], e.b))
			}
		case 5:
			if err := redeemers(ws.vals[i], &out); err != nil {
				return out, err
			}
		case 2:
			out.Unknown = append(out.Unknown, "bootstrap signatures")
		case 4:
			out.Unknown = append(out.Unknown, "datums")
		default:
			return out, viewErr("the witness set has key %d", k.u)
		}
	}
	return out, nil
}

// redeemers reads the map form {[tag, index]: [data, [memory, steps]]}, which Conway
// writes; the older list form is refused.
func redeemers(it cborItem, out *txbuild.PlutusWitness) error {
	if it.major != 5 {
		return viewErr("the redeemers are not a map")
	}
	for i, k := range it.keys {
		v := it.vals[i]
		if k.major != 4 || len(k.arr) != 2 || k.arr[0].major != 0 || k.arr[0].u > 5 || k.arr[1].major != 0 || k.arr[1].u > 0xffff ||
			v.major != 4 || len(v.arr) != 2 || v.arr[1].major != 4 || len(v.arr[1].arr) != 2 || v.arr[1].arr[0].major != 0 || v.arr[1].arr[1].major != 0 {
			return viewErr("a redeemer is [purpose, index]: [data, [memory, steps]]")
		}
		out.Redeemers = append(out.Redeemers, txbuild.Redeemer{Tag: txbuild.RedeemerTag(k.arr[0].u), Index: uint32(k.arr[1].u),
			Units: txbuild.ExUnits{Mem: v.arr[1].arr[0].u, Steps: v.arr[1].arr[1].u}})
	}
	return nil
}
