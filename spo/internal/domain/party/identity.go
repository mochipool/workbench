// Package party is the multi-party bounded context: who the other parties
// are, what they may ask of us, and the messages exchanged (spec
// spec/extensions/Xparty.md, ADR 0005).
//
// It holds types and rules only. It performs no I/O, holds no private key
// and has no serialisation: the canonical CBOR of identity documents,
// payloads and bodies lives in adapters/envelope, which builds the values
// defined here. Hashing and Ed25519 verification are the only cryptography.
package party

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/blake2b"

	"github.com/mochipool/workbench/spo/internal/domain/identity"
)

// Domain strings keep a signature or hash made for one purpose from being
// valid for another.
const (
	// FingerprintDomain prefixes the hash that makes a fingerprint
	// (SPO-Xparty-INV-002).
	FingerprintDomain = "spo/party/v1"
	// DocumentDomain prefixes the bytes signed in an identity document
	// (SPO-Xparty-INV-003). The spec does not name this string; it is ours.
	DocumentDomain = "spo/identity/v1"
	// DocumentVersion is the identity document version.
	DocumentVersion = 1
)

// Key types, raw 32-byte values.
type (
	Ed25519Public [32]byte
	X25519Public  [32]byte
	// NodeKey is a tailcat (WireGuard) node public key.
	NodeKey [32]byte
)

// Fingerprint identifies an identity (SPO-Xparty-INV-002). The type is of the shared
// kernel: a slot of a signing session names the party that is asked by it.
type Fingerprint = identity.Fingerprint

// FingerprintOf is the first 20 bytes of BLAKE2b-256 over FingerprintDomain,
// the Ed25519 public key and the X25519 public key, in that order.
func FingerprintOf(ed Ed25519Public, x X25519Public) Fingerprint {
	h, _ := blake2b.New256(nil) // only fails for a key longer than 64 bytes
	h.Write([]byte(FingerprintDomain))
	h.Write(ed[:])
	h.Write(x[:])
	var fp Fingerprint
	copy(fp[:], h.Sum(nil))
	return fp
}

// The text form of a fingerprint (identity.Fingerprint).
const (
	GroupLen      = identity.FingerprintGroupLen
	Groups        = identity.FingerprintGroups
	ConfirmGroups = identity.FingerprintConfirmGroups
)

// ErrFingerprint is returned for text that is not a fingerprint.
var ErrFingerprint = identity.ErrFingerprint

// ParseFingerprint reads the text form back. Separators and case are free.
func ParseFingerprint(s string) (Fingerprint, error) { return identity.ParseFingerprint(s) }

// ConfirmPrefix reports whether typed is the first ConfirmGroups groups of the
// fingerprint (SPO-Xparty-PR-001).
func ConfirmPrefix(fp Fingerprint, typed string) bool { return fp.ConfirmPrefix(typed) }

// MaxLabelBytes bounds a label.
const MaxLabelBytes = 64

// Identity is the public part of a party identity (SPO-Xparty-INV-001,
// INV-003). The label is chosen by its owner and is not trusted: it is for
// display and carries no control characters.
type Identity struct {
	Label   string
	Ed25519 Ed25519Public
	X25519  X25519Public
	Node    *NodeKey // tailcat node public key, nil when the party has none
	Created time.Time
}

// Fingerprint of the identity.
func (i Identity) Fingerprint() Fingerprint { return FingerprintOf(i.Ed25519, i.X25519) }

// ErrIdentity is returned for an identity that breaks a rule.
var ErrIdentity = errors.New("party: invalid identity")

// cleanText reports whether s is valid UTF-8 without control or format
// characters (terminal escape sequences, bidi overrides) and without the line
// and paragraph separators U+2028 and U+2029, which break a line like a
// newline does.
func cleanText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	return true
}

func zero32(b [32]byte) bool { return b == [32]byte{} }

// Validate checks the identity's fields.
func (i Identity) Validate() error {
	switch {
	case len(i.Label) > MaxLabelBytes || !cleanText(i.Label):
		return fmt.Errorf("%w: label", ErrIdentity)
	case zero32(i.Ed25519), zero32(i.X25519):
		return fmt.Errorf("%w: zero public key", ErrIdentity)
	case i.Node != nil && zero32(*i.Node):
		return fmt.Errorf("%w: zero node key", ErrIdentity)
	case i.Created.IsZero() || i.Created.Unix() < 0:
		return fmt.Errorf("%w: created", ErrIdentity)
	}
	return nil
}

// Document is an identity and its signature (SPO-Xparty-INV-003).
//
// Content is the canonical CBOR of the identity, exactly the bytes that were
// signed; adapters/envelope builds a Document from a file and is the only
// producer, so Identity always is the decoding of Content. Signature is
// Ed25519 over DocumentDomain followed by Content, under Identity.Ed25519.
type Document struct {
	Identity  Identity
	Content   []byte
	Signature [64]byte
}

// ErrDocumentSignature is SPO-Xparty-PRE-001.
var ErrDocumentSignature = errors.New("party: identity document signature does not verify")

// DocumentMessage is the byte string a document signature covers.
func DocumentMessage(content []byte) []byte {
	return append([]byte(DocumentDomain), content...)
}

// Verify checks the signature under the key the document itself contains
// (SPO-Xparty-PRE-001). It proves possession of the private key, not who
// holds it: that is what the fingerprint confirmation is for.
func (d Document) Verify() error {
	if len(d.Content) == 0 {
		return fmt.Errorf("%w: empty content", ErrDocumentSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(d.Identity.Ed25519[:]), DocumentMessage(d.Content), d.Signature[:]) {
		return ErrDocumentSignature
	}
	return nil
}

// VerifyCard checks the signature of a card's content under the identity of the
// document (SPO-Xpeerlink-INV-207). The document is verified by Verify; who it
// belongs to is what the typed fingerprint groups decide.
func (d Document) VerifyCard(body, sig []byte) error {
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(d.Identity.Ed25519[:]), LinkCardMessage(body), sig) {
		return ErrCardSignature
	}
	return nil
}
