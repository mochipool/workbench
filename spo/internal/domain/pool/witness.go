package pool

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// TxEnvelope renders a body as cardano-cli's text envelope. 11.2.3.0 names
// an unsigned body `Tx ConwayEra`, as it does a signed transaction.
func TxEnvelope(cbor []byte) []byte {
	return keyfile.MarshalEnvelope(keyfile.Envelope{Type: "Tx ConwayEra", Description: "Ledger Cddl Format", CborHex: hex.EncodeToString(cbor)})
}

// WitnessEnvelope renders a key witness as cardano-cli's text envelope:
// the CBOR pair [verification key, signature].
func WitnessEnvelope(w txbuild.Witness) []byte {
	raw := append([]byte{0x82, 0x58, 0x20}, w.VKey[:]...)
	raw = append(raw, 0x58, 0x40)
	raw = append(raw, w.Signature[:]...)
	return keyfile.MarshalEnvelope(keyfile.Envelope{Type: "TxWitness ConwayEra", Description: "Key Witness ShelleyEra", CborHex: hex.EncodeToString(raw)})
}

// ErrBadWitness: a witness envelope is not a key witness.
var ErrBadWitness = errors.New("the witness is not a cardano-cli key witness envelope")

// ParseWitnessEnvelope reads a key witness text envelope.
func ParseWitnessEnvelope(b []byte) (txbuild.Witness, error) {
	e, err := keyfile.ParseEnvelope(b)
	if err != nil {
		return txbuild.Witness{}, fmt.Errorf("%w: %v", ErrBadWitness, err)
	}
	raw, err := hex.DecodeString(e.CborHex)
	if err != nil || len(raw) != 3+32+2+64 || !bytes.Equal(raw[:3], []byte{0x82, 0x58, 0x20}) || !bytes.Equal(raw[35:37], []byte{0x58, 0x40}) {
		return txbuild.Witness{}, ErrBadWitness
	}
	if e.Type != "TxWitness ConwayEra" && e.Type != "TxWitness ShelleyEra" && e.Type != "TxWitness AlonzoEra" && e.Type != "TxWitness BabbageEra" {
		return txbuild.Witness{}, fmt.Errorf("%w: type %q", ErrBadWitness, e.Type)
	}
	var w txbuild.Witness
	copy(w.VKey[:], raw[3:35])
	copy(w.Signature[:], raw[37:])
	return w, nil
}

// ParseTxEnvelope reads a body envelope and returns its CBOR.
func ParseTxEnvelope(b []byte) ([]byte, error) {
	e, err := keyfile.ParseEnvelope(b)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(e.CborHex)
	if err != nil || len(raw) == 0 {
		return nil, fmt.Errorf("%w: the transaction cborHex is not hex", keyfile.ErrBadEnvelope)
	}
	return raw, nil
}
