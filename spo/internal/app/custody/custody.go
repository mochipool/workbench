// Package custody changes how a sealed workspace opens: its policy, its slots, its
// passphrase and its recovery key. The rules of what may be asked for are here
// (rotation.go) and the order in which credentials are presented; the store checks the
// policy and the credentials again, and seals.
package custody

import (
	"context"
	"errors"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
	"github.com/mochipool/workbench/spo/internal/ports/wrapport"
)

// Refusals of a store that cannot do what is asked.
var (
	ErrNoSlotChange    = errors.New("this workspace handle cannot change its slots")
	ErrNoBackendSlot   = errors.New("this workspace handle cannot add a backend slot")
	ErrNoRecoveryCheck = errors.New("this workspace handle cannot check the recovery key")
)

// Ask obtains a secret from the operator. The use case destroys what it returns.
type Ask func(ctx context.Context) (*ports.Secret, error)

func copyOf(b *ports.Secret) func(context.Context) (*ports.Secret, error) {
	return func(context.Context) (*ports.Secret, error) {
		return ports.FillSecret(b.Len(), func(dst []byte) error { return b.Use(func(x []byte) error { copy(dst, x); return nil }) })
	}
}

// DiscardRecovery drops a recovery presentation that no operation used, if st can.
func DiscardRecovery(st custodyport.SealedStore) {
	if d, ok := st.(custodyport.RecoveryDiscarder); ok {
		d.DiscardRecovery()
	}
}

// RecoveryProof is the check of the current recovery credential that other changes of a
// workspace ask for (a checkpoint key takes the place of another); ok is false when st
// cannot make it. What was presented stays with the store until an operation uses it or
// DiscardRecovery drops it.
func RecoveryProof(st custodyport.SealedStore) (prove func(context.Context, custodyport.FactorOpen) error, ok bool) {
	ra, ok := st.(custodyport.RecoveryAdmin)
	if !ok {
		return nil, false
	}
	return ra.PresentRecovery, true
}

// ChangePassphrase replaces the passphrase and keeps the recovery key.
type ChangePassphrase struct {
	Store custodyport.SealedStore
	// Old asks for the passphrase in use again and refuses another one, so that a
	// session left open cannot change it.
	Old func(ctx context.Context) error
	// Recovery asks for the current recovery key, New for the new passphrase.
	Recovery, New Ask
}

// Run asks for the old passphrase, then for the recovery key, which is checked before
// the new passphrase is asked for. An abort after the check leaves no presentation
// behind.
//
// spec: SPO-Xunlock-INV-805
func (uc ChangePassphrase) Run(ctx context.Context) error {
	ra, ok := uc.Store.(custodyport.RecoveryAdmin)
	if !ok {
		return ErrNoRecoveryCheck
	}
	if err := uc.Old(ctx); err != nil {
		return err
	}
	text, err := uc.Recovery(ctx)
	if err != nil {
		return err
	}
	defer text.Destroy()
	if err := ra.PresentRecovery(ctx, custodyport.FactorOpen{Recovery: copyOf(text)}); err != nil {
		return err
	}
	defer DiscardRecovery(uc.Store)
	np, err := uc.New(ctx)
	if err != nil {
		return err
	}
	defer np.Destroy()
	return ra.ChangePassphraseKeepRecovery(ctx, np, text)
}

// NewRecoveryKey replaces the recovery key and keeps the passphrase.
type NewRecoveryKey struct {
	Store    custodyport.SealedStore
	Recovery Ask // the current recovery key
}

// Run returns the new key, which the caller delivers and destroys. A key beside an
// error is one whose storing could not be confirmed. pass stays the caller's.
//
// spec: SPO-Xunlock-INV-805
func (uc NewRecoveryKey) Run(ctx context.Context, pass *ports.Secret) (*ports.Secret, error) {
	ra, ok := uc.Store.(custodyport.RecoveryAdmin)
	if !ok {
		return nil, ErrNoRecoveryCheck
	}
	text, err := uc.Recovery(ctx)
	if err != nil {
		return nil, err
	}
	defer text.Destroy()
	if err := ra.PresentRecovery(ctx, custodyport.FactorOpen{Recovery: copyOf(text)}); err != nil {
		return nil, err
	}
	defer DiscardRecovery(uc.Store)
	return uc.Store.RekeyKeepPassphrase(ctx, pass)
}

// Recover gives a workspace that was opened with its recovery key a new passphrase and
// a new recovery key.
type Recover struct {
	Store custodyport.SealedStore
	New   Ask
	// Cold presents the new cold factor: the cold-role records are sealed again under
	// it. It is asked for only when a record needs it.
	Cold custodyport.ColdOpen
}

// Run returns the new recovery key as NewRecoveryKey does.
func (uc Recover) Run(ctx context.Context) (*ports.Secret, error) {
	np, err := uc.New(ctx)
	if err != nil {
		return nil, err
	}
	defer np.Destroy()
	if rc, ok := uc.Store.(custodyport.ColdRecoverer); ok {
		return rc.ChangePassphraseRekeyCold(ctx, np, uc.Cold)
	}
	return uc.Store.ChangePassphraseRekey(ctx, np)
}

// Policy is the unlock policy of an open workspace; ok is false when st cannot say.
func Policy(ctx context.Context, st custodyport.SealedStore) (policy string, ok bool) {
	adm, is := st.(custodyport.SlotAdmin)
	if !is {
		return "", false
	}
	policy, err := adm.Policy(ctx)
	return policy, err == nil
}

// OutOfRecoverysReach counts the cold-role records that the recovery key does not
// reach. It is 0 under strict, which has no recovery key, and when st cannot say.
func OutOfRecoverysReach(ctx context.Context, st custodyport.SealedStore) int {
	cc, ok := st.(custodyport.ColdWrapCounter)
	if !ok {
		return 0
	}
	if _, is := st.(custodyport.SlotAdmin); is {
		if p, ok := Policy(ctx, st); !ok || p == "strict" {
			return 0
		}
	}
	_, without, err := cc.ColdWithoutWrap(ctx)
	if err != nil {
		return 0
	}
	return without
}

// Rotate replaces the workspace key and every data key and writes a new slot table.
type Rotate struct {
	Store custodyport.SealedStore
	New   Ask // the new passphrase; asked for under the standard policy only
}

// Run returns the new recovery key (nil under strict; the caller delivers and destroys
// it; beside an error it is one whose storing could not be confirmed) and the path of
// the copy that req.KeepCopy asked for.
func (uc Rotate) Run(ctx context.Context, req custodyport.RotateRequest) (recovery *ports.Secret, copyPath string, err error) {
	adm, ok := uc.Store.(custodyport.SlotAdmin)
	if !ok {
		return nil, "", ErrNoSlotChange
	}
	if req.Policy == "standard" {
		if req.Passphrase, err = uc.New(ctx); err != nil {
			return nil, "", err
		}
		defer req.Passphrase.Destroy()
	}
	return adm.Rotate(ctx, req)
}

// RemoveSlot removes a slot by a rotation that makes the others again.
type RemoveSlot struct{ Store custodyport.SealedStore }

// Run returns what Rotate does.
func (uc RemoveSlot) Run(ctx context.Context, req custodyport.RemoveSlotRequest) (recovery *ports.Secret, copyPath string, err error) {
	adm, ok := uc.Store.(custodyport.SlotAdmin)
	if !ok {
		return nil, "", ErrNoSlotChange
	}
	return adm.RemoveSlot(ctx, req)
}

// AddAuthenticator adds a slot that an authenticator opens.
type AddAuthenticator struct{ Store custodyport.SealedStore }

// Run returns the id of the slot.
func (uc AddAuthenticator) Run(ctx context.Context, in custodyport.FactorOpen) ([]byte, error) {
	adm, ok := uc.Store.(custodyport.SlotAdmin)
	if !ok {
		return nil, ErrNoSlotChange
	}
	return adm.AddFIDO2Slot(ctx, in)
}

// AddBackend adds a composite slot of a Vault or KMS key and one other factor.
type AddBackend struct {
	Store custodyport.SealedStore
	New   Ask // the passphrase of the slot; nil when FIDO2 is the other factor
	FIDO2 *custodyport.FactorOpen
}

// Run returns the id of the slot.
func (uc AddBackend) Run(ctx context.Context, client wrapport.KeyWrapBackend) (id []byte, err error) {
	adm, ok := uc.Store.(custodyport.BackendSlotAdmin)
	if !ok {
		return nil, ErrNoBackendSlot
	}
	req := custodyport.AddBackendRequest{Client: client, FIDO2: uc.FIDO2}
	if uc.New != nil {
		if req.Passphrase, err = uc.New(ctx); err != nil {
			return nil, err
		}
		defer req.Passphrase.Destroy()
	}
	return adm.AddBackendSlot(ctx, req)
}
