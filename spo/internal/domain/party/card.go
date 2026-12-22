package party

import (
	"crypto/ed25519"
	"errors"
)

// LinkCardDomain prefixes the bytes a link card file's maker signs, so that the
// signature is worth nothing anywhere else.
const LinkCardDomain = "spo/linkcard/v2"

// MaxCardStakeKeys bounds the public stake keys one card offers.
const MaxCardStakeKeys = 8

// ErrCardSignature: the content of a card is not signed by the identity in it.
var ErrCardSignature = errors.New("party: the card's signature does not verify: it was changed, or was not made by the identity it carries")

// LinkCardMessage is the byte string a card signature covers.
func LinkCardMessage(body []byte) []byte { return append([]byte(LinkCardDomain), body...) }

// VerifyCard checks the signature of a card's content under the identity of the
// document (SPO-Xpeerlink-INV-207). The document is verified by Verify; who it
// belongs to is what the typed fingerprint groups decide.
func (d Document) VerifyCard(body, sig []byte) error {
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(d.Identity.Ed25519[:]), LinkCardMessage(body), sig) {
		return ErrCardSignature
	}
	return nil
}
