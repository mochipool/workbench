package keyfile

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Envelope is a cardano-cli text envelope.
type Envelope struct {
	Type        string `json:"type"`
	Description string `json:"description"`
	CborHex     string `json:"cborHex"`
}

// ErrBadEnvelope means a file is not the text envelope it should be.
var ErrBadEnvelope = errors.New("malformed text envelope")

// ParseEnvelope reads a text envelope.
func ParseEnvelope(b []byte) (Envelope, error) {
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil || e.Type == "" || e.CborHex == "" {
		return Envelope{}, ErrBadEnvelope
	}
	return e, nil
}

// MarshalEnvelope renders an envelope the way cardano-cli writes one: three
// fields, four-space indent, trailing newline.
func MarshalEnvelope(e Envelope) []byte {
	b, _ := json.MarshalIndent(e, "", "    ")
	return append(b, '\n')
}

// Key32 returns the 32 raw bytes of a key envelope whose cborHex is a CBOR
// byte string of length 32 ("5820" + 64 hex digits).
func (e Envelope) Key32() ([]byte, error) {
	raw, err := hex.DecodeString(e.CborHex)
	if err != nil || len(raw) != 34 || raw[0] != 0x58 || raw[1] != 0x20 {
		return nil, fmt.Errorf("%w: %s is not a 32-byte key", ErrBadEnvelope, e.Type)
	}
	return raw[2:], nil
}
