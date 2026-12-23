package proofsign

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
)

// SignChallenge has the statement signed that answers a challenge. The role and
// the role history of the key are checked before the signer is asked, and when the
// wallet is a key it must be this key. What the signer returns is verified as the
// peer that asked will verify it, on this clock, and must be in the canonical
// encoding with the bare key hash in its header, as for a binding.
//
// spec: SPO-Xwalletproof-IF-101, SPO-Xwalletproof-SEC-014
func (s Service) SignChallenge(ctx context.Context, key proofkey.WalletKey, want walletproof.ChallengeStatement) (signatureport.SignedMessage, error) {
	if s.Signer == nil {
		return signatureport.SignedMessage{}, errors.New("proofsign: no signer")
	}
	if err := s.checkKey(ctx, key); err != nil {
		return signatureport.SignedMessage{}, err
	}
	payload, err := want.Render()
	if err != nil {
		return signatureport.SignedMessage{}, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	if !want.Wallet.Script && want.Wallet.Hash != key.KeyHash() {
		return signatureport.SignedMessage{}, fmt.Errorf("%w: the wallet to prove is another key", ErrPolicy)
	}
	now, err := s.now()
	if err != nil {
		return signatureport.SignedMessage{}, err
	}
	if err := want.Challenge.OpenAt(now); err != nil {
		return signatureport.SignedMessage{}, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	sm, err := s.Signer.SignProofChallenge(ctx, key, want)
	if err != nil {
		return signatureport.SignedMessage{}, fmt.Errorf("%w: %w", ErrSigner, err)
	}
	st, err := walletproof.ParseChallengeStatement(sm.Sign1)
	if err != nil {
		return signatureport.SignedMessage{}, selfVerifyf("%w", err)
	}
	vkey, err := walletproof.ParseCOSEKey(sm.Key)
	if err != nil {
		return signatureport.SignedMessage{}, selfVerifyf("%w", err)
	}
	v, err := walletproof.VerifyChallenge(st, vkey, want, now)
	if err != nil {
		return signatureport.SignedMessage{}, selfVerifyf("%w", err)
	}
	if err := sameStatement(st, sm, key, v.Key(), v.AddressPart(), payload); err != nil {
		return signatureport.SignedMessage{}, err
	}
	return signatureport.SignedMessage{Sign1: bytes.Clone(sm.Sign1), Key: bytes.Clone(sm.Key)}, nil
}
