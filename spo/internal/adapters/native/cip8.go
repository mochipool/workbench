package native

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/bursa/bip32"

	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// VaultSignatures is the vault signer with the message and registration
// capabilities added: CIP-8 messages with a payment or stake key, CIP-36
// registrations with a stake key, CIP-88 pool-key registrations with a pool
// cold key. It embeds VaultSigner, so it still issues operational
// certificates and witnesses transactions, and its Profile is the union.
//
// bursa.SignData is not used: it always writes {"hashed": false} and cannot
// carry a hashed payload, so the COSE structures are written by domain/cose
// and only the signature is made here (the bytes are compared with
// cardano-signer in spo/test/parity).
type VaultSignatures struct {
	VaultSigner
}

// Profile implements keyport.Signer: the vault's profile and the message
// operations. A Calidus key signs a text (OpSignText); a voting key signs
// nothing in process.
func (v VaultSignatures) Profile() custody.Profile {
	return v.VaultSigner.Profile().
		Allow(custody.RolePayment, custody.OpSignMessage).
		Allow(custody.RoleStake, custody.OpSignMessage, custody.OpSignCip36).
		Allow(custody.RolePoolCold, custody.OpSignCip88).
		Allow(custody.RoleCalidus, custody.OpSignText)
}

// signWith signs msg with a loaded key (64-byte Ed25519 or 96-byte BIP32-Ed25519).
func signWith(lk *bursa.LoadedKey, msg []byte) ([]byte, error) {
	switch len(lk.SKey) {
	case 96:
		return bip32.XPrv(lk.SKey).Sign(msg), nil
	case ed25519.PrivateKeySize:
		return ed25519.Sign(ed25519.PrivateKey(lk.SKey), msg), nil
	}
	return nil, errors.New("unsupported signing key length")
}

// openKey loads the signing key of a vault key reference for the role.
func (v VaultSignatures) openKey(ctx context.Context, key custody.KeyRef) (*bursa.LoadedKey, error) {
	ref, err := v.secretRef(ctx, key)
	if err != nil {
		return nil, err
	}
	env, err := v.Vault.Open(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("open the %s signing key: %w", key.Role, err)
	}
	defer env.Destroy()
	lk, err := loadSigningKey(key.Role, env)
	if err != nil {
		return nil, err
	}
	if err := checkIdentity(key, lk.VKey); err != nil {
		wipe(lk.SKey)
		return nil, err
	}
	return lk, nil
}

// SignMessage implements signatureport.MessageSigner: a CIP-8 COSE_Sign1 and COSE_Key
// with a payment or stake key. The key must belong to the address
// (cardano-signer's hash check, without its --nohashcheck escape: a message
// for an address the key does not control is refused).
//
// A payload that starts with `spo-` or `spo/` is refused first, on the data and
// before any hashing: only SignProofBinding and SignProofRevoke make one
// (ADR 0014 decision 3; spec: SPO-Xwalletproof-SEC-016, SPO-Xidentity-SEC-007).
func (v VaultSignatures) SignMessage(ctx context.Context, req signatureport.MessageRequest) (signatureport.SignedMessage, error) {
	if cose.IsReserved(req.Payload) {
		return signatureport.SignedMessage{}, walletproof.ErrReservedPayload
	}
	if req.Key.Role != custody.RolePayment && req.Key.Role != custody.RoleStake {
		return signatureport.SignedMessage{}, fmt.Errorf("a message is signed with a payment or stake key, not a %s key", req.Key.Role)
	}
	if len(req.Address) == 0 {
		return signatureport.SignedMessage{}, errors.New("a CIP-8 message needs the address it is signed for")
	}
	lk, err := v.openKey(ctx, req.Key)
	if err != nil {
		return signatureport.SignedMessage{}, err
	}
	defer wipe(lk.SKey)
	if !cose.KeyBelongsToAddress(req.Address, lk.VKey) {
		return signatureport.SignedMessage{}, cose.ErrAddressMismatch
	}
	protected := cose.ProtectedHeader(req.Address)
	payload := cose.PayloadFor(req.Payload, req.Hashed)
	sig, err := signWith(lk, cose.SigStructure(protected, payload))
	if err != nil {
		return signatureport.SignedMessage{}, err
	}
	s1 := cose.Sign1{Protected: protected, Hashed: req.Hashed, Payload: payload, Signature: sig}
	return signatureport.SignedMessage{Sign1: s1.Encode(), Key: cose.EncodeKey(lk.VKey)}, nil
}

// SignProofBinding implements proofport.ProofSigner: the CIP-8 COSE_Sign1
// of the binding statement (ADR 0014 decision 3), signed with the wallet key.
// The payload is rendered here from the typed Binding, so the verifier's rules
// refuse a statement a client would build wrongly before the key is opened.
//
// spec: SPO-Xwalletproof-SEC-017
func (v VaultSignatures) SignProofBinding(ctx context.Context, key proofkey.WalletKey, b walletproof.Binding) (signatureport.SignedMessage, error) {
	payload, err := b.Render()
	if err != nil {
		return signatureport.SignedMessage{}, err
	}
	return v.signStatement(ctx, key, payload)
}

// SignProofRevoke implements proofport.ProofSigner for the wallet-signed
// revoke (ADR 0014 decision 7).
//
// spec: SPO-Xwalletproof-SEC-017
func (v VaultSignatures) SignProofRevoke(ctx context.Context, key proofkey.WalletKey, r walletproof.Revoke) (signatureport.SignedMessage, error) {
	payload, err := r.Render()
	if err != nil {
		return signatureport.SignedMessage{}, err
	}
	return v.signStatement(ctx, key, payload)
}

// SignProofChallenge implements proofport.ProofSigner for the answer to a fresh
// challenge (ADR 0016 decision 5).
//
// spec: SPO-Xwalletproof-SEC-017, SPO-Xwalletproof-OUT-101
func (v VaultSignatures) SignProofChallenge(ctx context.Context, key proofkey.WalletKey, s walletproof.ChallengeStatement) (signatureport.SignedMessage, error) {
	payload, err := s.Render()
	if err != nil {
		return signatureport.SignedMessage{}, err
	}
	return v.signStatement(ctx, key, payload)
}

// signStatement is the only code that signs a reserved payload. It checks the
// role history of the key itself (a caller that skipped the use case still
// cannot use a key that was once cold), opens the key, uses the 28-byte key hash
// K of the key it opened as the protected-header address, embeds the payload
// un-hashed and signs the CIP-8 Sig_structure.
func (v VaultSignatures) signStatement(ctx context.Context, key proofkey.WalletKey, payload []byte) (signatureport.SignedMessage, error) {
	if key.IsZero() {
		return signatureport.SignedMessage{}, proofkey.ErrRole
	}
	idx, err := v.index()
	if err != nil {
		return signatureport.SignedMessage{}, fmt.Errorf("%w: %w", proofkey.ErrHistoryUnreadable, err)
	}
	h, known, err := keyport.RoleHistoryOf(ctx, idx, key.Ref().Identity)
	if err := key.CheckHistory(h, known, err); err != nil {
		return signatureport.SignedMessage{}, err
	}
	lk, err := v.openKey(ctx, key.Ref())
	if err != nil {
		return signatureport.SignedMessage{}, err
	}
	defer wipe(lk.SKey)
	k := cose.Blake2b224(lk.VKey)
	protected := cose.ProtectedHeader(k[:])
	embedded := cose.PayloadFor(payload, false)
	sig, err := signWith(lk, cose.SigStructure(protected, embedded))
	if err != nil {
		return signatureport.SignedMessage{}, err
	}
	s1 := cose.Sign1{Protected: protected, Hashed: false, Payload: embedded, Signature: sig}
	return signatureport.SignedMessage{Sign1: s1.Encode(), Key: cose.EncodeKey(lk.VKey)}, nil
}

// VerifyMessage implements signatureport.MessageVerifier.
func (VaultSignatures) VerifyMessage(_ context.Context, sign1, key, external []byte, checkAddress bool) (cose.Verified, error) {
	return cose.VerifyCip8(sign1, key, external, checkAddress)
}

var (
	_ signatureport.MessageSigner   = VaultSignatures{}
	_ signatureport.MessageVerifier = VaultSignatures{}
	_ signatureport.Cip36Signer     = VaultSignatures{}
	_ signatureport.Cip88Signer     = VaultSignatures{}
	_ signatureport.OpCertIssuer    = VaultSignatures{}
	_ txport.TxWitnesser            = VaultSignatures{}
)
