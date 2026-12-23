package poolops

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/app/signings"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/signingport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// ErrNotSigned: the transfer file carries no witness.
var ErrNotSigned = errors.New("the witness transfer file has not been signed")

// ErrNoCollection: the pool has no open witness collection.
var ErrNoCollection = errors.New("the pool has no witness collection")

// ImportWitness takes a signed witness transfer file into the pool's
// collection (upstream 05d `add`; the sign side is not in scope). Unlike
// upstream, which compares text and trusts the witness (SPO-05d-INV-006), the
// witness is verified: the signature over the stored body hash and the key
// hash of the slot (Session.Import), the same path a remote response and a
// local signer take. The slot records that the witness arrived without an
// authenticated party (SPO-Xparty-IF-007).
type ImportWitness struct {
	Store ports.NamedStore
	Tip   chainport.TipReader
	TxIDs txport.TxIDCalculator
}

// ImportRequest carries the transfer file's content.
type ImportRequest struct {
	Pool string
	File []byte
	// Overwrite replaces a witness already in the slot (SPO-05d-PR-002).
	Overwrite bool
}

// ImportResult is the collection after the import.
type ImportResult struct {
	Slot            string
	State           signing.State
	Missing         []string
	Unauthenticated bool
	// Unchanged: the slot held this very witness already.
	Unchanged bool
}

// Run imports the witness. The read, the verification and the write are one
// store transaction, so two imports at once cannot lose an update
// (SPO-Xparty-INV-014).
//
// spec: SPO-05d-IF-004, SPO-05d-PRE-007, SPO-05d-PRE-008, SPO-05d-PRE-009, SPO-05d-PRE-010, SPO-05d-PRE-011,
// spec: SPO-05d-PR-002, SPO-05d-OUT-003, SPO-05d-INV-005, SPO-05d-INV-006, SPO-05d-SEC-003, SPO-05d-INV-004
func (uc ImportWitness) Run(ctx context.Context, req ImportRequest) (ImportResult, error) {
	name, err := poolName(req.Pool)
	if err != nil {
		return ImportResult{}, err
	}
	tf, err := pool.ParseTransferFile(req.File)
	if err != nil {
		return ImportResult{}, err
	}
	tip, err := uc.Tip.Tip(ctx)
	if err != nil {
		return ImportResult{}, fmt.Errorf("current slot: %w", err)
	}
	var out ImportResult
	err = uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		d, err := readDescriptor(w, name)
		if err != nil {
			return err
		}
		ref := signing.Ref{Kind: signing.KindPool, Name: name}
		sessions := signings.In(w, uc.TxIDs)
		coll, err := loadSession(sessions, name)
		if err != nil {
			return err
		}
		if !tf.Signed() {
			return ErrNotSigned
		}
		if tf.PoolMetaTicker != d.Text(pool.FieldMetaTicker) {
			return fmt.Errorf("%w: ticker %q, the descriptor has %q", pool.ErrCollectionMismatch, tf.PoolMetaTicker, d.Text(pool.FieldMetaTicker))
		}
		if err := tf.Matches(coll); err != nil {
			return err
		}
		if coll, err = bindFromStore(w, name, coll); err != nil {
			return err
		}
		wit, err := pool.ParseWitnessEnvelope(tf.SignedWitness)
		if err != nil {
			return err
		}
		next, changed, err := coll.Import(signing.Fill{Slot: tf.SigningName, Witness: wit, ExpectVersion: coll.Version, Overwrite: req.Overwrite}, tip.Slot)
		if err != nil {
			return err
		}
		if changed {
			if err := sessions.Save(ref, signingport.Record{Session: next}, coll.Version); err != nil {
				return err
			}
		}
		// The request file goes once the witness is stored (SPO-05d-INV-004).
		file := ports.NamedRef{Name: tf.Name(), Kind: ports.PoolWitnessFile}
		if ok, err := w.Exists(file); err != nil {
			return err
		} else if ok {
			if err := w.Delete(file); err != nil {
				return err
			}
		}
		out = ImportResult{Slot: tf.SigningName, State: next.State(tip.Slot), Missing: next.Missing(), Unauthenticated: true, Unchanged: !changed}
		return nil
	})
	return out, err
}

// vkeyOfSlot is where the verification key of a slot is stored.
func vkeyOfSlot(poolN, slot string) ports.NamedRef {
	if slot == poolN+".node" {
		return ports.NamedRef{Name: poolN, Kind: ports.NodeVKey}
	}
	if owner, ok := strings.CutSuffix(slot, ".staking"); ok && owner != "" {
		return ports.NamedRef{Name: owner, Kind: ports.StakingVKey}
	}
	return ports.NamedRef{Name: slot, Kind: ports.AddrVKey}
}

// roleOfSlot is the role of a slot that names none, by the names upstream gives them
// (SPO-05c-INV-005).
func roleOfSlot(poolN, slot string) custody.Role {
	switch vkeyOfSlot(poolN, slot).Kind {
	case ports.NodeVKey:
		return custody.RolePoolCold
	case ports.StakingVKey:
		return custody.RoleStake
	}
	return custody.RolePayment
}

// loadSession reads the signing session of a pool.
func loadSession(from signingport.Reader, poolN string) (signing.Session, error) {
	rec, err := from.Load(signing.Ref{Kind: signing.KindPool, Name: poolN})
	if errors.Is(err, signingport.ErrNone) {
		return signing.Session{}, ErrNoCollection
	}
	return rec.Session, err
}

// bindFromStore gives every slot of a session the key that is in the store, so one
// made by the upstream script (which names none) can verify. A key that is stored
// and differs from the store's is an error.
func bindFromStore(r ports.NamedReader, poolN string, c signing.Session) (signing.Session, error) {
	for _, s := range c.Slots {
		env, err := r.Get(vkeyOfSlot(poolN, s.Name))
		if err != nil {
			if s.KeyHash != (chain.KeyHash{}) {
				continue // bound already; the key file is not on this machine
			}
			return c, fmt.Errorf("the key of slot %q: %w", s.Name, err)
		}
		_, h, err := keyOf(env)
		if err != nil {
			return c, fmt.Errorf("the key of slot %q: %w", s.Name, err)
		}
		if c, err = c.Bind(s.Name, signing.Key{Role: roleOfSlot(poolN, s.Name), KeyHash: h}); err != nil {
			return c, err
		}
	}
	return c, nil
}
