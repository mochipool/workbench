package seal

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
)

var defaultSealer = sealer{rand: rand.Reader}

// Slot kinds.
const (
	SlotPassphrase = "passphrase"
	SlotRecovery   = "recovery"
)

// KDFParams are the Argon2id parameters of a passphrase slot. They are stored
// with the slot and bound into its associated data.
type KDFParams struct {
	MemoryKiB uint32
	Passes    uint32
	Lanes     uint8
}

// DefaultKDF is what a new passphrase slot uses (ADR 0003): 256 MiB, 3 passes,
// 4 lanes.
func DefaultKDF() KDFParams { return KDFParams{MemoryKiB: 256 * 1024, Passes: 3, Lanes: 4} }

// MinKDF is the weakest parameter set the binary accepts when opening a slot,
// so a modified file cannot weaken the passphrase hash: 64 MiB, 3 passes, 1
// lane. (The ADR names no lane floor beyond "at least 1".)
func MinKDF() KDFParams { return KDFParams{MemoryKiB: 64 * 1024, Passes: 3, Lanes: 1} }

// kdfFloor is the enforced minimum. Only the _test.go files of this package and
// test/cheapkdf/floor, which no program can link (internal/archtest), assign it.
var kdfFloor = MinKDF()

// Upper bounds, so a modified file cannot make us allocate or compute without
// limit before any key is checked: 1 GiB, 10 passes. Opening a store refuses a
// slot above them without running Argon2id.
const (
	maxKDFMemoryKiB = 1024 * 1024
	maxKDFPasses    = 10
	maxKDFLanes     = 64
)

// MaxKDF is the heaviest parameter set the binary accepts.
func MaxKDF() KDFParams {
	return KDFParams{MemoryKiB: maxKDFMemoryKiB, Passes: maxKDFPasses, Lanes: maxKDFLanes}
}

// ErrWeakKDF is returned for Argon2id parameters outside the accepted range.
var ErrWeakKDF = errors.New("seal: key-derivation parameters outside the accepted range")

func (p KDFParams) validate() error {
	if p.MemoryKiB < kdfFloor.MemoryKiB || p.Passes < kdfFloor.Passes || p.Lanes < kdfFloor.Lanes || p.Lanes < 1 ||
		p.MemoryKiB > maxKDFMemoryKiB || p.Passes > maxKDFPasses || p.Lanes > maxKDFLanes ||
		p.MemoryKiB < 8*uint32(p.Lanes) {
		return fmt.Errorf("%w: %d KiB, %d passes, %d lanes", ErrWeakKDF, p.MemoryKiB, p.Passes, p.Lanes)
	}
	return nil
}

// Slot is one wrapped copy of the master key.
//
//	ID       16 random bytes
//	Kind     SlotPassphrase or SlotRecovery
//	KDF      Argon2id parameters (passphrase slots only)
//	Salt     16 random bytes (passphrase slots only)
//	Commit   32 bytes: HMAC-SHA256(slot key, labelSlotCommit)
//	Nonce    24 random bytes
//	Wrapped  XChaCha20-Poly1305(master key) = 48 bytes
//
// The slot key is Argon2id(passphrase, Salt, KDF) for a passphrase slot and
// HKDF-SHA256(recovery key, info = labelRecoverySlot) for a recovery slot.
// Passphrases are used as the bytes the operator typed: there is no Unicode
// normalisation, so a passphrase typed differently (precomposed against
// combining characters) is a different passphrase.
//
// Key commitment. Poly1305 does not commit to the key: a crafted ciphertext
// can authenticate under several keys. The slot therefore stores Commit and
// Unwrap compares it, in constant time, with the commitment of the candidate
// slot key before attempting the AEAD, so a slot opens under exactly one key.
//
// Associated data is the canonical CBOR of
//
//	[format version, workspace id, slot id, slot kind, kdf, commit]
//
// where kdf is ["argon2id", memory KiB, passes, lanes, salt] for a passphrase
// slot and ["hkdf-sha256", info label] for a recovery slot.
type Slot struct {
	ID      []byte
	Kind    string
	KDF     KDFParams
	Salt    []byte
	Commit  []byte
	Nonce   []byte
	Wrapped []byte
	// Binding is nil for a slot sealed before store format 3. Such a slot binds
	// neither the workspace policy nor a recovery public key hash (its
	// associated data is the one above); a format 2 workspace migrates with
	// these slots because rewrapping them needs their credentials.
	Binding *SlotBinding
}

// SlotBinding is what a slot of store format 3 binds in its associated data in
// addition to the legacy fields (ADR 0011, decision 6): the workspace policy
// and the hash of the recovery public key (empty under strict).
//
//	AD = CBOR ["spo/slot-ad/pr", StoreFormat, workspace id, slot id, kind, kdf,
//	           policy, recovery public key hash, commit]
type SlotBinding struct {
	Policy             string
	RecoveryPubKeyHash []byte // MACSize bytes, or empty
}

const labelSlotADBound = "spo/slot-ad/pr"

func (s Slot) ad(workspaceID []byte) ([]byte, error) {
	if len(workspaceID) != IDSize || len(s.ID) != IDSize {
		return nil, fmt.Errorf("%w: ids must be %d bytes", ErrFormat, IDSize)
	}
	var kdf []any
	switch s.Kind {
	case SlotPassphrase:
		if len(s.Salt) != SaltSize {
			return nil, ErrFormat
		}
		kdf = []any{AlgKDF, uint64(s.KDF.MemoryKiB), uint64(s.KDF.Passes), uint64(s.KDF.Lanes), s.Salt}
	case SlotRecovery:
		kdf = []any{AlgHKDF, labelRecoverySlot}
	default:
		return nil, fmt.Errorf("%w: slot kind %q", ErrFormat, s.Kind)
	}
	if len(s.Commit) != MACSize {
		return nil, fmt.Errorf("%w: slot commitment", ErrFormat)
	}
	if b := s.Binding; b != nil {
		if b.Policy == "" || (len(b.RecoveryPubKeyHash) != 0 && len(b.RecoveryPubKeyHash) != MACSize) {
			return nil, fmt.Errorf("%w: slot binding", ErrFormat)
		}
		return EncodeCanonical([]any{labelSlotADBound, StoreFormat, workspaceID, s.ID, s.Kind, kdf, b.Policy, b.RecoveryPubKeyHash, s.Commit})
	}
	return EncodeCanonical([]any{FormatVersion, workspaceID, s.ID, s.Kind, kdf, s.Commit})
}

// slotKey derives the slot's wrapping key from the credential.
func (s Slot) slotKey(cred *secret.Buffer) (*secret.Buffer, error) {
	switch s.Kind {
	case SlotPassphrase:
		if err := s.KDF.validate(); err != nil {
			return nil, err
		}
		if len(s.Salt) != SaltSize {
			return nil, ErrFormat
		}
		var k []byte
		err := cred.Use(func(pw []byte) error {
			// Argon2id works in heap blocks we cannot wipe (package comment).
			k = argon2.IDKey(pw, s.Salt, s.KDF.Passes, s.KDF.MemoryKiB, s.KDF.Lanes, KeySize)
			return nil
		})
		if err != nil {
			return nil, err
		}
		return secret.TryTake(k) // wipes k
	case SlotRecovery:
		if cred.Len() != KeySize {
			return nil, fmt.Errorf("%w: recovery key must be %d bytes", ErrFormat, KeySize)
		}
		return hkdfKey(cred, labelRecoverySlot)
	}
	return nil, fmt.Errorf("%w: slot kind %q", ErrFormat, s.Kind)
}

// Unwrap recovers the master key using the passphrase (passphrase slot) or the
// raw 32-byte recovery key (recovery slot). A wrong credential, a mismatched
// commitment and a modified slot all give ErrAuth; weak or excessive stored
// KDF parameters give ErrWeakKDF before any work is done.
func (s Slot) Unwrap(workspaceID []byte, cred *secret.Buffer) (*secret.Buffer, error) {
	if len(s.Nonce) != NonceSize || len(s.Wrapped) != KeySize+tagSize {
		return nil, ErrFormat
	}
	ad, err := s.ad(workspaceID)
	if err != nil {
		return nil, err
	}
	sk, err := s.slotKey(cred)
	if err != nil {
		return nil, err
	}
	defer sk.Destroy()
	var got []byte
	if err := sk.Use(func(k []byte) error { got = slotCommit(k); return nil }); err != nil {
		return nil, err
	}
	if !hmac.Equal(got, s.Commit) {
		return nil, ErrAuth
	}
	return openToBuffer(sk, s.Nonce, s.Wrapped, ad)
}

// slotCommit is HMAC-SHA256 under the slot key over labelSlotCommit. The HMAC
// state copies the key into heap memory (package comment).
func slotCommit(key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(labelSlotCommit))
	return m.Sum(nil)
}

// NewPassphraseSlot wraps master under a key derived from passphrase.
// Randomness is read in this order (pinned by the vectors): salt, nonce.
func NewPassphraseSlot(workspaceID, slotID []byte, master, passphrase *secret.Buffer, p KDFParams) (Slot, error) {
	return defaultSealer.newPassphraseSlot(workspaceID, slotID, master, passphrase, p, nil)
}

// NewBoundPassphraseSlot is NewPassphraseSlot for store format 3: the slot
// binds b.
func NewBoundPassphraseSlot(workspaceID, slotID []byte, master, passphrase *secret.Buffer, p KDFParams, b SlotBinding) (Slot, error) {
	return defaultSealer.newPassphraseSlot(workspaceID, slotID, master, passphrase, p, &b)
}

func (s sealer) newPassphraseSlot(workspaceID, slotID []byte, master, passphrase *secret.Buffer, p KDFParams, b *SlotBinding) (Slot, error) {
	if err := p.validate(); err != nil {
		return Slot{}, err
	}
	if passphrase.Len() == 0 {
		return Slot{}, fmt.Errorf("%w: empty passphrase", ErrFormat)
	}
	salt, err := readBytes(s.rand, SaltSize)
	if err != nil {
		return Slot{}, err
	}
	nonce, err := readBytes(s.rand, NonceSize)
	if err != nil {
		return Slot{}, err
	}
	slot := Slot{ID: slotID, Kind: SlotPassphrase, KDF: p, Salt: salt, Nonce: nonce, Binding: b}
	if err := s.wrap(&slot, workspaceID, master, passphrase); err != nil {
		return Slot{}, err
	}
	return slot, nil
}

// NewRecoverySlot generates a 32-byte recovery key and wraps master under it.
// The recovery key is returned raw; show it once with EncodeRecoveryKey.
// Randomness is read in this order: recovery key, nonce.
func NewRecoverySlot(workspaceID, slotID []byte, master *secret.Buffer) (Slot, *secret.Buffer, error) {
	return defaultSealer.newRecoverySlot(workspaceID, slotID, master, nil, nil)
}

// NewBoundRecoverySlot is NewRecoverySlot for store format 3. The caller draws
// the recovery key (it needs it to derive the recovery public key whose hash
// every slot binds) and passes it in rk; the binding is b.
func NewBoundRecoverySlot(workspaceID, slotID []byte, master, rk *secret.Buffer, b SlotBinding) (Slot, error) {
	slot, _, err := defaultSealer.newRecoverySlot(workspaceID, slotID, master, rk, &b)
	return slot, err
}

func (s sealer) newRecoverySlot(workspaceID, slotID []byte, master, given *secret.Buffer, b *SlotBinding) (Slot, *secret.Buffer, error) {
	rk := given
	var err error
	if rk == nil {
		if rk, err = readSecret(s.rand, KeySize); err != nil {
			return Slot{}, nil, err
		}
	}
	destroyRK := func() {
		if given == nil {
			rk.Destroy()
		}
	}
	nonce, err := readBytes(s.rand, NonceSize)
	if err != nil {
		destroyRK()
		return Slot{}, nil, err
	}
	slot := Slot{ID: slotID, Kind: SlotRecovery, Nonce: nonce, Binding: b}
	if err := s.wrap(&slot, workspaceID, master, rk); err != nil {
		destroyRK()
		return Slot{}, nil, err
	}
	if given != nil {
		return slot, nil, nil
	}
	return slot, rk, nil
}

// wrap fills slot.Commit and slot.Wrapped. slot.Nonce, Kind, ID (and KDF,
// Salt) are set.
func (s sealer) wrap(slot *Slot, workspaceID []byte, master, cred *secret.Buffer) error {
	sk, err := slot.slotKey(cred)
	if err != nil {
		return err
	}
	defer sk.Destroy()
	return sk.Use(func(k []byte) error {
		slot.Commit = slotCommit(k)
		ad, err := slot.ad(workspaceID)
		if err != nil {
			return err
		}
		return master.Use(func(m []byte) error {
			if len(m) != KeySize {
				return ErrFormat
			}
			w, err := aeadSeal(k, slot.Nonce, m, ad)
			slot.Wrapped = w
			return err
		})
	})
}

// NewID returns IDSize random bytes (workspace, slot and record ids).
func NewID() ([]byte, error) { return readBytes(rand.Reader, IDSize) }

// Validate reports whether p is inside the accepted range (ErrWeakKDF if not).
func (p KDFParams) Validate() error { return p.validate() }
