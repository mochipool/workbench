package native

import (
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// ProofSigners signs a wallet proof with whichever holds the key: the attached
// device when the store has a hardware signing file for it, else the vault. The
// hardware file wins, as it does for a transaction (SPO-Pfiles-INV-002).
//
// The key hash is all that a proof shows, so which of the two signed is known to
// this side only: IsHardware says it, for the claim that goes with an answer.
type ProofSigners struct {
	Vault VaultSignatures
	// Device signs on the attached device, or is nil when none is configured.
	Device ports.ProofSigner
}

// IsHardware reports that the key is on a device.
func (p ProofSigners) IsHardware(ctx context.Context, key proofkey.WalletKey) (bool, error) {
	if key.IsZero() {
		return false, proofkey.ErrRole
	}
	idx, err := p.Vault.index()
	if err != nil {
		return false, err
	}
	homes, err := idx.Homes(ctx, key.Ref().Identity)
	if err != nil {
		return false, err
	}
	for _, h := range homes {
		if h.Role == key.Role() && h.WrongHardwareFile {
			return false, fmt.Errorf("%w: %s", ports.ErrWrongHardwareFile, key.Ref())
		}
	}
	_, hw := ports.HardwareHome(homes, key.Role())
	return hw, nil
}

func (p ProofSigners) pick(ctx context.Context, key proofkey.WalletKey) (ports.ProofSigner, error) {
	hw, err := p.IsHardware(ctx, key)
	switch {
	case err != nil:
		return nil, err
	case !hw:
		return p.Vault, nil
	case p.Device == nil:
		return nil, errors.New("the key is on a hardware wallet and none is configured here: connect it, or print the statement and sign it with the wallet's own software")
	}
	return p.Device, nil
}

// Profile implements ports.Signer: the vault's. A device is asked for its own
// when it signs.
func (p ProofSigners) Profile() custody.Profile { return p.Vault.Profile() }

// SignProofBinding implements ports.ProofSigner.
func (p ProofSigners) SignProofBinding(ctx context.Context, key proofkey.WalletKey, b walletproof.Binding) (ports.SignedMessage, error) {
	s, err := p.pick(ctx, key)
	if err != nil {
		return ports.SignedMessage{}, err
	}
	return s.SignProofBinding(ctx, key, b)
}

// SignProofRevoke implements ports.ProofSigner.
func (p ProofSigners) SignProofRevoke(ctx context.Context, key proofkey.WalletKey, r walletproof.Revoke) (ports.SignedMessage, error) {
	s, err := p.pick(ctx, key)
	if err != nil {
		return ports.SignedMessage{}, err
	}
	return s.SignProofRevoke(ctx, key, r)
}

// SignProofChallenge implements ports.ProofSigner.
func (p ProofSigners) SignProofChallenge(ctx context.Context, key proofkey.WalletKey, c walletproof.ChallengeStatement) (ports.SignedMessage, error) {
	s, err := p.pick(ctx, key)
	if err != nil {
		return ports.SignedMessage{}, err
	}
	return s.SignProofChallenge(ctx, key, c)
}

var (
	_ ports.ProofSigner = VaultSignatures{}
	_ ports.ProofSigner = ProofSigners{}
)
