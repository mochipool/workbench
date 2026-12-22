package hwcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/platform/strictjson"
	"github.com/mochipool/workbench/spo/internal/ports/proofport"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
)

// ProofDevice signs the wallet proof statements on the attached device (ADR 0016
// decision 5). It is a type of its own so that Session and Lazy, which the signer
// directory hands out, do not carry the power to sign one
// (SPO-Xwalletproof-SEC-022).
//
// The tool is called as SignCip88 calls it, `message sign` with the bytes
// embedded and not hashed. What comes back is parsed strictly and verified by
// app/proofsign, which refuses anything but the statement asked for.
//
// ASSUMPTIONS that only a device can confirm: that `message sign` with a payment
// or stake signing file writes {1: -8, "address": <28-byte key hash>} in the
// protected header and {"hashed": false} beside it; and that a device takes a
// text of about 300 bytes and shows it. A device may show only a hash of it.
type ProofDevice struct{ Lazy *Lazy }

// ErrNotWalletPath means the signing file is not of a wallet key: its derivation
// path is missing or is that of another kind of key.
var ErrNotWalletPath = errors.New("the hardware signing file is not of a wallet's payment or stake key: its derivation path is another one")

// Profile implements keyport.Signer.
func (d ProofDevice) Profile() custody.Profile { return d.Lazy.Profile() }

// SignProofBinding implements proofport.ProofSigner.
func (d ProofDevice) SignProofBinding(ctx context.Context, key proofkey.WalletKey, b walletproof.Binding) (signatureport.SignedMessage, error) {
	return d.sign(ctx, key, b.Render)
}

// SignProofRevoke implements proofport.ProofSigner.
func (d ProofDevice) SignProofRevoke(ctx context.Context, key proofkey.WalletKey, r walletproof.Revoke) (signatureport.SignedMessage, error) {
	return d.sign(ctx, key, r.Render)
}

// SignProofChallenge implements proofport.ProofSigner.
func (d ProofDevice) SignProofChallenge(ctx context.Context, key proofkey.WalletKey, s walletproof.ChallengeStatement) (signatureport.SignedMessage, error) {
	return d.sign(ctx, key, s.Render)
}

// sign renders the statement, checks that the signing file is of a wallet key by
// its derivation path, and only then asks the device. A key that exists only on a
// device may have no role history that shows it was never a cold key; the path
// does.
//
// spec: SPO-Xwalletproof-PRE-021, SPO-Xwalletproof-SEC-103
func (d ProofDevice) sign(ctx context.Context, key proofkey.WalletKey, render func() ([]byte, error)) (signatureport.SignedMessage, error) {
	payload, err := render()
	if err != nil {
		return signatureport.SignedMessage{}, err
	}
	if key.IsZero() {
		return signatureport.SignedMessage{}, proofkey.ErrRole
	}
	if d.Lazy.cfg.Files == nil {
		return signatureport.SignedMessage{}, fmt.Errorf("%w: no store of hardware signing files is configured", ErrNoSigningFiles)
	}
	file, err := d.Lazy.cfg.Files.HardwareSigningFile(ctx, key.Ref())
	if err != nil {
		return signatureport.SignedMessage{}, fmt.Errorf("read the hardware signing file of the %s: %w", key.Ref(), err)
	}
	if !custody.IsWalletPath(key.Role(), signingFilePath(file)) {
		return signatureport.SignedMessage{}, ErrNotWalletPath
	}
	s, err := d.Lazy.Session(ctx)
	if err != nil {
		return signatureport.SignedMessage{}, err
	}
	if err := s.has(key.Role(), custody.OpSignWalletProof); err != nil {
		return signatureport.SignedMessage{}, fmt.Errorf("%w (%w)", proofport.ErrProofUnsupported, err)
	}
	return s.signMessage(ctx, signatureport.MessageRequest{Key: key.Ref(), Payload: payload}, custody.OpSignWalletProof)
}

// signingFilePath is the derivation path of a signing file, "" when it has none.
// The tool is expected to write it as a list of its parts (item 2 of the device
// checklist); one text with slashes is read too. The key is `path` byte for byte
// and once: encoding/json alone would also take `Path`, or the last of two, which
// is not the path the tool signs with.
func signingFilePath(file []byte) string {
	var fields map[string]json.RawMessage
	if strictjson.Unmarshal(file, &fields) != nil {
		return ""
	}
	for k := range fields {
		if k != "path" && strings.EqualFold(k, "path") {
			return ""
		}
	}
	var text string
	if json.Unmarshal(fields["path"], &text) == nil {
		return text
	}
	var list []string
	if json.Unmarshal(fields["path"], &list) == nil {
		return strings.Join(list, "/")
	}
	return ""
}

var _ proofport.ProofSigner = ProofDevice{}
