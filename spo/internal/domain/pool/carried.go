package pool

import (
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
)

// Role is the kind of key that the file asks for, read from the name of the slot as
// the signer reads it: POOL.node is the cold key of the file's pool, NAME.staking a
// stake key, the other endings are those of RoleOfSlot, and any other name is the
// paying key.
func (t TransferFile) Role() custody.Role {
	r := RoleOfSlot(t.SigningName)
	if r == custody.RolePoolCold && t.SigningName != t.PoolFile+".node" {
		return custody.RolePayment
	}
	return r
}

// AskedKey is the hash of the key that the file names.
func (t TransferFile) AskedKey() (identity.Ref, error) {
	e, err := keyfile.ParseEnvelope(t.SigningVKey)
	if err != nil {
		return identity.Ref{}, fmt.Errorf("signing-vkey: %w", err)
	}
	k, err := e.Key32()
	if err != nil {
		return identity.Ref{}, fmt.Errorf("signing-vkey: %w", err)
	}
	return identity.KeyHashOf(k)
}

// CheckWitness verifies the witness in the file over the transaction in the file,
// whose id the caller computed, and by the key that the file names. All three are
// the word of whoever made the file: that they fit together says that the file is
// whole, not that it belongs to a collection. Matches and Collection.Fill decide
// that.
//
// spec: SPO-Xparty-SEC-581
func (t TransferFile) CheckWitness(id chain.TxID) error {
	want, err := t.AskedKey()
	if err != nil {
		return err
	}
	w, err := ParseWitnessEnvelope(t.SignedWitness)
	if err != nil {
		return err
	}
	return custody.VerifyTxWitness(id, w.VKey, w.Signature, want)
}
