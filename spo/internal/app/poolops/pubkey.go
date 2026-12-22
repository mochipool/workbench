package poolops

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/app/signings"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

const (
	coldVKeyType = "StakePoolVerificationKey_ed25519"
	// MaxPublicKeyFile bounds the file of a public cold key; a real one is under
	// 200 bytes.
	MaxPublicKeyFile = 4096
)

var (
	// ErrSigningKeyFile means the file holds a secret key.
	ErrSigningKeyFile = errors.New("this file holds a SIGNING key: nothing was read from it into the workspace. Only the public key is needed here; the signing key stays on the computer without a network")
	// ErrNotPublicColdKey means the file is not a pool's cold verification key.
	ErrNotPublicColdKey = errors.New("not the public cold key of a pool")
)

// PublicKey is the public cold key of a pool and the pool id, which is computed
// from it and which a person compares on both computers.
type PublicKey struct {
	Pool     string
	ID       chain.PoolID
	Envelope []byte
}

// PublicKeys carries the public half of a pool's cold key from the computer that
// holds the key to the one that builds the registration. No signing key is read or
// written.
//
// spec: SPO-Xparty-IF-201
type PublicKeys struct{ Store ports.NamedStore }

func publicCold(name string, raw []byte) (PublicKey, error) {
	e, err := keyfile.ParseEnvelope(raw)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: %v", ErrNotPublicColdKey, err)
	}
	if strings.Contains(e.Type, "SigningKey") {
		return PublicKey{}, ErrSigningKeyFile
	}
	if e.Type != coldVKeyType {
		return PublicKey{}, fmt.Errorf("%w: its type is %.60q", ErrNotPublicColdKey, e.Type)
	}
	if _, err := e.Key32(); err != nil {
		return PublicKey{}, fmt.Errorf("%w: %v", ErrNotPublicColdKey, err)
	}
	desc := "Stake Pool Operator Verification Key"
	if strings.Contains(e.Description, "Hardware") {
		desc = "Hardware " + desc
	}
	// Written anew: only the key, and whether a device holds it, goes on.
	env := keyfile.MarshalEnvelope(keyfile.Envelope{Type: e.Type, Description: desc, CborHex: strings.ToLower(e.CborHex)})
	id, err := poolIDOf(env)
	return PublicKey{Pool: name, ID: id, Envelope: env}, err
}

// Export returns the public cold key of a pool.
func (uc PublicKeys) Export(ctx context.Context, word string) (PublicKey, error) {
	name, err := poolName(word)
	if err != nil {
		return PublicKey{}, err
	}
	var raw []byte
	if err := uc.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		raw, err = get(r, ports.NamedRef{Name: name, Kind: ports.NodeVKey})
		return err
	}); err != nil {
		return PublicKey{}, err
	}
	return publicCold(name, raw)
}

// Import stores the public cold key in file for the pool. It never replaces anything.
func (uc PublicKeys) Import(ctx context.Context, word string, file []byte) (PublicKey, error) {
	name, err := poolName(word)
	if err != nil {
		return PublicKey{}, err
	}
	k, err := publicCold(name, file)
	if err != nil {
		return PublicKey{}, err
	}
	return k, uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := coldPlan(w, name); err != nil {
			return err
		}
		return w.Put(ports.NamedRef{Name: name, Kind: ports.NodeVKey}, k.Envelope)
	})
}

// ExportWitness writes the witness transfer file of an open slot, for the signer to
// take along. It is made from the stored collection, so it can be made again.
//
// spec: SPO-Xparty-IF-201
type ExportWitness struct {
	Store ports.NamedStore
	TxIDs txport.TxIDCalculator
	Clock ports.Clock
}

// SlotWord is the slot that an operator names: an owner's NAME is NAME.staking.
func SlotWord(word string) string {
	if strings.Contains(word, ".") {
		return word
	}
	return word + ".staking"
}

// Run returns the slot and the file.
func (uc ExportWitness) Run(ctx context.Context, poolWord, slotWord string) (signing.Slot, []byte, error) {
	name, err := poolName(poolWord)
	if err != nil {
		return signing.Slot{}, nil, err
	}
	var slot signing.Slot
	var out []byte
	err = uc.Store.View(ctx, func(r ports.NamedReader) error {
		d, err := readDescriptor(r, name)
		if err != nil {
			return err
		}
		coll, err := loadSession(signings.From(r, uc.TxIDs), name)
		if err != nil {
			return err
		}
		if coll, err = bindFromStore(r, name, coll); err != nil {
			return err
		}
		s, ok := coll.Slot(slotWord) // the payer's slot has its name as it is
		if !ok {
			if s, ok = coll.Slot(SlotWord(slotWord)); !ok {
				return fmt.Errorf("%w: %q", signing.ErrUnknownSlot, slotWord)
			}
		}
		if s.Filled() {
			return fmt.Errorf("%w: %s", signing.ErrSlotFilled, s.Name)
		}
		vk, err := get(r, vkeyOfSlot(name, s.Name))
		if err != nil {
			return err
		}
		tf, err := newTransferFile(coll, s.Name, name, d, uc.Clock.Now().Location(), vk)
		if err != nil {
			return err
		}
		slot, out = s, tf.Render()
		return nil
	})
	return slot, out, err
}
