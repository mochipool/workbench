package pool

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
)

// TypeKesVKey is the envelope type of a KES verification key.
const TypeKesVKey = "KesVerificationKey_ed25519_kes_2^6"

// MaxKesVKeyFile bounds a KES verification key file: a real one is under 200 bytes.
const MaxKesVKeyFile = 4096

// ErrNotKesVKey means a file is not a KES verification key.
var ErrNotKesVKey = errors.New("not a KES verification key file (" + TypeKesVKey + ")")

// ErrKesSigningKeyGiven means a signing key was given where the verification key
// belongs. The message never holds a part of the file.
var ErrKesSigningKeyGiven = errors.New("this file holds a SIGNING key: give the verification key (kes.vkey), and keep the signing key where it was made")

// ParseKesVKey reads a KES verification key that was made outside the workspace
// and returns its 32 bytes. Only the exact form cardano-cli and kes-agent-control
// write is taken: the members type, description and cborHex, each once.
//
// spec: SPO-Xcustody-PRE-036
func ParseKesVKey(file []byte) ([]byte, error) {
	if len(file) > MaxKesVKeyFile {
		return nil, fmt.Errorf("%w: it is larger than such a file can be", ErrNotKesVKey)
	}
	members, err := topLevelMembers(file)
	if err != nil {
		return nil, fmt.Errorf("%w: not a text envelope", ErrNotKesVKey)
	}
	var e keyfile.Envelope
	if err := json.Unmarshal(file, &e); err != nil {
		return nil, fmt.Errorf("%w: not a text envelope", ErrNotKesVKey)
	}
	if strings.Contains(e.Type, "SigningKey") {
		return nil, ErrKesSigningKeyGiven
	}
	if len(members) != 3 || !members["type"] || !members["description"] || !members["cborHex"] {
		return nil, fmt.Errorf("%w: the members are not exactly type, description and cborHex", ErrNotKesVKey)
	}
	if e.Type != TypeKesVKey {
		return nil, fmt.Errorf("%w: its type is another one", ErrNotKesVKey)
	}
	k, err := e.Key32()
	if err != nil {
		return nil, fmt.Errorf("%w: the key is not 32 bytes", ErrNotKesVKey)
	}
	return k, nil
}

// KesVKeyEnvelope renders a KES verification key as cardano-cli writes it.
func KesVKeyEnvelope(raw []byte) []byte {
	return keyfile.MarshalEnvelope(keyfile.Envelope{Type: TypeKesVKey, Description: "KES Verification Key", CborHex: "5820" + hexOf(raw)})
}
