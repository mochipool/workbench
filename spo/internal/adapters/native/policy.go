package native

import (
	"bytes"
	"sort"

	"github.com/blinklabs-io/gouroboros/cbor"

	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/ports/assetport"
)

// ErrScript: a native script file that cannot be read.
var ErrScript = nativescript.ErrScript

// scriptCBOR converts a native script file (the JSON of cardano-cli) to the CBOR
// the ledger hashes; package nativescript has both forms.
func scriptCBOR(raw []byte) ([]byte, error) {
	s, err := nativescript.FromJSON(raw)
	if err != nil {
		return nil, err
	}
	return s.Encode(), nil
}

// scriptHash is the policy id of a script CBOR.
func scriptHash(cbor []byte) [28]byte { return nativescript.Hash(0, cbor) }

// PolicyID implements assetport.PolicyIDCalculator.
//
// spec: SPO-10-EXT-004
func (Ledger) PolicyID(scriptJSON []byte) ([28]byte, error) {
	c, err := scriptCBOR(scriptJSON)
	if err != nil {
		return [28]byte{}, err
	}
	return scriptHash(c), nil
}

// mintScriptSet converts the script files of a mint to the witness set entry:
// the scripts as a tag-258 set in ascending order of their hash, which is how
// the ledger orders a script map. A script given twice is one script.
func mintScriptSet(files [][]byte) (cbor.Set, error) {
	type sc struct {
		h [28]byte
		c []byte
	}
	var list []sc
	seen := map[[28]byte]bool{}
	for _, f := range files {
		c, err := scriptCBOR(f)
		if err != nil {
			return nil, err
		}
		h := scriptHash(c)
		if seen[h] {
			continue
		}
		seen[h] = true
		list = append(list, sc{h, c})
	}
	sort.Slice(list, func(i, j int) bool { return bytes.Compare(list[i].h[:], list[j].h[:]) < 0 })
	raw := make([][]byte, len(list))
	for i, s := range list {
		raw[i] = s.c
	}
	return rawSet(raw), nil
}

var _ assetport.PolicyIDCalculator = Ledger{}
