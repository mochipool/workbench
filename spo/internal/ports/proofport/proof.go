package proofport

import (
	"context"
	"errors"

	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
)

// ErrProofUnsupported means a signer cannot sign a wallet proof statement: a
// device whose vendor has no message signing with a wallet key. It is distinct
// from a refusal of the key or of the payload. The way around it is to print the
// statement and sign it with the wallet's own software.
var ErrProofUnsupported = errors.New("this device cannot sign a wallet proof: print the statement (--print) and sign it with the wallet's own software")

// ProofSigner signs the wallet proof statements with a wallet key: the standing
// binding, its revoke (ADR 0014) and the answer to a fresh challenge (ADR 0016
// decision 5). These are typed methods and not a
// callback over bytes: the implementation renders the payload itself from the
// typed statement (Render of each), writes the CIP-8
// COSE_Sign1 with the 28-byte key hash K as the protected-header address and
// the payload embedded and not hashed, and signs. The generic SignMessage
// refuses a payload that starts with `spo-` or `spo/`, so these methods are
// the only way to make one (SPO-Xwalletproof-SEC-016).
//
// It is a narrow port of its own and is NOT part of MessageSigner: everything
// that holds a MessageSigner, or reaches one through a signer directory, must not
// thereby carry the power to sign a binding. The software vault adapter
// implements it, and for a device a type of its own (hwcli.ProofDevice), never
// the hardware session itself. Only the composition root that builds
// proofsign.Service hands one over; an archtest holds that only app/proofsign,
// these two adapters and the composition root name it (SPO-Xwalletproof-SEC-022).
//
// The key is a proofkey.WalletKey, which only a payment or a stake key
// reference can become. The caller checks the result with walletproof
// (ParseStatement, VerifyBinding or VerifyRevoke); the use case in
// app/proofsign does so and never returns what does not verify.
type ProofSigner interface {
	keyport.Signer
	SignProofBinding(ctx context.Context, key proofkey.WalletKey, b walletproof.Binding) (signatureport.SignedMessage, error)
	SignProofRevoke(ctx context.Context, key proofkey.WalletKey, r walletproof.Revoke) (signatureport.SignedMessage, error)
	SignProofChallenge(ctx context.Context, key proofkey.WalletKey, s walletproof.ChallengeStatement) (signatureport.SignedMessage, error)
}
