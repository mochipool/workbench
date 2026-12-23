package identity

import (
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
)

// Fingerprint identifies the identity of a party (SPO-Xparty-INV-002). How it is made
// from the two public keys is party.FingerprintOf.
type Fingerprint [20]byte

var fpEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

const (
	// FingerprintGroupLen is the characters per displayed group.
	FingerprintGroupLen = 4
	// FingerprintGroups is the groups per displayed fingerprint.
	FingerprintGroups = 8
	// FingerprintConfirmGroups is the groups the operator types (SPO-Xparty-PR-001).
	FingerprintConfirmGroups = 4
)

// Compact is the 32 lower-case base32 characters of the fingerprint.
func (f Fingerprint) Compact() string { return strings.ToLower(fpEnc.EncodeToString(f[:])) }

// String shows the fingerprint as 8 groups of 4 lower-case base32
// characters separated by '-': 20 bytes are 160 bits, 32 characters
// (SPO-Xparty-INV-002).
func (f Fingerprint) String() string {
	c := f.Compact()
	parts := make([]string, 0, FingerprintGroups)
	for i := 0; i < len(c); i += FingerprintGroupLen {
		parts = append(parts, c[i:i+FingerprintGroupLen])
	}
	return strings.Join(parts, "-")
}

// ErrFingerprint is returned for text that is not a fingerprint.
var ErrFingerprint = errors.New("party: not a fingerprint")

// normaliseFingerprint drops the separators a person types and folds case.
func normaliseFingerprint(s string) string {
	return strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(s))
}

// ParseFingerprint reads the text form back. Separators and case are free.
func ParseFingerprint(s string) (Fingerprint, error) {
	var fp Fingerprint
	n := normaliseFingerprint(s)
	if len(n) != 32 {
		return fp, fmt.Errorf("%w: want 32 base32 characters", ErrFingerprint)
	}
	b, err := fpEnc.DecodeString(strings.ToUpper(n))
	if err != nil || len(b) != len(fp) {
		return fp, fmt.Errorf("%w: bad base32", ErrFingerprint)
	}
	copy(fp[:], b)
	if fp.Compact() != n { // reject non-canonical trailing bits
		return Fingerprint{}, fmt.Errorf("%w: bad base32", ErrFingerprint)
	}
	return fp, nil
}

// Tail is the last FingerprintGroups-FingerprintConfirmGroups groups: the only part of a fingerprint
// the enrollment display shows (SPO-Xparty-PR-001). The first FingerprintConfirmGroups
// groups are typed by the operator, read out by the other party, and never
// shown here.
func (f Fingerprint) Tail() string {
	c := f.Compact()[FingerprintConfirmGroups*FingerprintGroupLen:]
	parts := make([]string, 0, FingerprintGroups-FingerprintConfirmGroups)
	for i := 0; i < len(c); i += FingerprintGroupLen {
		parts = append(parts, c[i:i+FingerprintGroupLen])
	}
	return strings.Join(parts, "-")
}

// ConfirmPrefix reports whether typed is the first FingerprintConfirmGroups groups of
// the fingerprint (SPO-Xparty-PR-001). Anything but exactly those characters
// is a mismatch; the comparison takes the same time wherever they differ.
func (f Fingerprint) ConfirmPrefix(typed string) bool {
	want := f.Compact()[:FingerprintConfirmGroups*FingerprintGroupLen]
	got := normaliseFingerprint(typed)
	if len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}
