package nativescript

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// FromFile reads a script file as cardano-cli writes and takes it: a native
// script in its JSON form, or a text envelope of a native or a Plutus script. It
// returns the language (0 native, 1 to 3 Plutus) and the bytes the script hash is
// made of. A Plutus script is not looked into.
func FromFile(raw []byte) (language uint8, script []byte, err error) {
	var env struct {
		Type string  `json:"type"`
		CBOR *string `json:"cborHex"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, nil, fmt.Errorf("%w: not JSON", ErrScript)
	}
	if env.CBOR == nil {
		s, err := FromJSON(raw)
		if err != nil {
			return 0, nil, err
		}
		return 0, s.Encode(), nil
	}
	b, err := hex.DecodeString(*env.CBOR)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: cborHex is not hex", ErrScript)
	}
	switch v, plutus := strings.CutPrefix(env.Type, "PlutusScriptV"); {
	case strings.HasPrefix(env.Type, "SimpleScript"):
		if _, err := Parse(b); err != nil {
			return 0, nil, err
		}
		return 0, b, nil
	case plutus && (v == "1" || v == "2" || v == "3"):
		// the envelope wraps the script in one CBOR byte string more than is hashed
		r := &reader{b: b}
		n, err := r.head(2)
		if err != nil {
			return 0, nil, fmt.Errorf("%w: cborHex is not a byte string", ErrScript)
		}
		if n == 0 || n != uint64(len(r.b)) {
			return 0, nil, fmt.Errorf("%w: cborHex is not one byte string", ErrScript)
		}
		return v[0] - '0', r.b, nil
	}
	return 0, nil, errors.Join(ErrScript, errors.New("not a script file: the envelope type is unknown"))
}
