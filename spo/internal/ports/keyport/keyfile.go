package keyport

import (
	"context"
	"errors"

	"github.com/mochipool/workbench/spo/internal/ports"
)

// VKeyEnvelopeDeriver derives the verification key text envelope of a signing
// key envelope, exactly as the generator of that key type writes it
// (`cardano-cli key verification-key`, SPO-0x-OUT-007, SPO-0x-OUT-009). An
// extended key gives the normal verification key (the `non-extended-key`
// conversion is part of it).
type VKeyEnvelopeDeriver interface {
	DeriveVKeyEnvelope(ctx context.Context, skeyEnvelope *ports.Secret) ([]byte, error)
}

// VrfVKeyDeriver derives the verification key envelope of a VRF signing key.
// It refuses a key whose two halves disagree.
type VrfVKeyDeriver interface {
	DeriveVrfVKey(ctx context.Context, skeyEnvelope *ports.Secret) ([]byte, error)
}

// Errors of the workspace ports.
var (
	// ErrWrongPassphrase means gpg refused the passphrase. It is the only
	// outcome that names the passphrase; the caller never retries by itself.
	ErrWrongPassphrase = errors.New("the passphrase does not open this key")
	// ErrMalformedCiphertext means the encrypted data is not an OpenPGP
	// symmetric message. Retrying with another passphrase cannot help.
	ErrMalformedCiphertext = errors.New("the encrypted key is not a valid gpg message")
	// ErrBadPlaintext means gpg decrypted the message but the result is not
	// the hex text of a cborHex.
	ErrBadPlaintext = errors.New("the decrypted key is not hex text")
	// ErrBadPassphraseText means a passphrase cannot be handed to gpg
	// through a pipe (empty, or it contains a line break).
	ErrBadPassphraseText = errors.New("the passphrase is empty or contains a line break")
	// ErrKeyTypeUnsupported means a verification key cannot be derived for
	// this kind of signing key; the consistency check is skipped.
	ErrKeyTypeUnsupported = errors.New("verification key derivation is not supported for this key type")
)

// KeyDecryptor opens upstream's encrypted key form (SPO-Ckey-EXT-002).
type KeyDecryptor interface {
	// Decrypt takes the ASCII hex text of the envelope's encrHex member
	// (the adapter decodes it) and returns the cborHex text, without its
	// trailing newline, in guarded memory. A wrong passphrase gives
	// ErrWrongPassphrase after one attempt: there is no retry.
	Decrypt(ctx context.Context, encrHex []byte, passphrase *ports.Secret) (*ports.Secret, error)
}

// KeyEncryptor makes upstream's encrypted key form (SPO-Ckey-EXT-001).
type KeyEncryptor interface {
	// Encrypt returns the lower-case hex text of the gpg symmetric message
	// over cborHex plus a newline, for the envelope's encrHex member.
	Encrypt(ctx context.Context, plaintextCborHex *ports.Secret, passphrase *ports.Secret) (encrHex []byte, err error)
}

// VerificationKeyDeriver derives the verification key of a signing key, so
// an import can check that the stored `.vkey` belongs to the `.skey`.
// The native adapter is expected to implement it (ed25519 seed to public
// key; extended keys carry the public key).
type VerificationKeyDeriver interface {
	// DeriveVerificationKey takes the signing key envelope and returns the
	// 32-byte raw verification key. A key type it cannot handle (KES, VRF,
	// BLS) gives ErrKeyTypeUnsupported.
	DeriveVerificationKey(ctx context.Context, skeyEnvelope *ports.Secret) ([]byte, error)
}

// ColdMnemonicVKeyDeriver derives, from the words kept in a cold mnemonic record
// (the file as the generator stored it), the verification key envelope of the
// committee cold key on the path the generator uses by default
// (1852H/1815H/0H/4/0, account 0 and index 0), with the same derivation the
// generator uses (governanceport.GovernanceDeriver.DeriveCommitteeCold). The store uses it
// on recovery to check that a recovered mnemonic belongs to the key identity of the
// signing key beside it. The record does not say which account and index the
// mnemonic was derived with, so a mnemonic made with another account or index
// derives another key: the check cannot tell that from a planted record.
type ColdMnemonicVKeyDeriver interface {
	DeriveColdMnemonicVKey(ctx context.Context, mnemonicFile *ports.Secret) (vkeyEnvelope []byte, err error)
}
