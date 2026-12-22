package native

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/proofport"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
)

var errDevice = errors.New("the device was asked")

type deviceStub struct{ proofport.ProofSigner }

func (deviceStub) SignProofBinding(context.Context, proofkey.WalletKey, walletproof.Binding) (signatureport.SignedMessage, error) {
	return signatureport.SignedMessage{}, errDevice
}
func (deviceStub) SignProofRevoke(context.Context, proofkey.WalletKey, walletproof.Revoke) (signatureport.SignedMessage, error) {
	return signatureport.SignedMessage{}, errDevice
}
func (deviceStub) SignProofChallenge(context.Context, proofkey.WalletKey, walletproof.ChallengeStatement) (signatureport.SignedMessage, error) {
	return signatureport.SignedMessage{}, errDevice
}

// A key with a hardware file is signed for on the device, never with a signing key
// that is also in the vault; a damaged or missing device is an error, not a reason
// to use the other.
//
// spec: SPO-Xwalletproof-PRE-021
func TestAProofGoesWhereTheKeyIs(t *testing.T) {
	ctx := context.Background()
	id, err := identity.KeyHashOf(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	w, err := proofkey.FromRef(custody.KeyRef{Role: custody.RolePayment, Identity: id})
	if err != nil {
		t.Fatal(err)
	}
	with := func(h keyport.KeyHome, d proofport.ProofSigner) ProofSigners {
		h.Role, h.Identity = custody.RolePayment, id
		return ProofSigners{Vault: VaultSignatures{VaultSigner{Vault: &stubVault{}, Keys: fixedIndex{h}}}, Device: d}
	}
	ask := func(p ProofSigners) (out []error) {
		_, a := p.SignProofBinding(ctx, w, walletproof.Binding{})
		_, b := p.SignProofRevoke(ctx, w, walletproof.Revoke{})
		_, c := p.SignProofChallenge(ctx, w, walletproof.ChallengeStatement{})
		return []error{a, b, c}
	}
	both := keyport.KeyHome{HasSecret: true, HasHardware: true}
	for _, err := range ask(with(both, deviceStub{})) {
		if !errors.Is(err, errDevice) {
			t.Errorf("both homes: %v", err)
		}
	}
	for _, err := range ask(with(both, nil)) {
		if err == nil || errors.Is(err, errDevice) {
			t.Errorf("no device: %v", err)
		}
	}
	for _, err := range ask(with(keyport.KeyHome{HasSecret: true}, deviceStub{})) {
		if err == nil || errors.Is(err, errDevice) {
			t.Errorf("a vault key: %v", err)
		}
	}
	for _, err := range ask(with(keyport.KeyHome{HasSecret: true, WrongHardwareFile: true}, deviceStub{})) {
		if !errors.Is(err, keyport.ErrWrongHardwareFile) {
			t.Errorf("a wrong hardware file: %v", err)
		}
	}
	if hw, err := with(both, nil).IsHardware(ctx, w); err != nil || !hw {
		t.Errorf("IsHardware: %v %v", hw, err)
	}
}
