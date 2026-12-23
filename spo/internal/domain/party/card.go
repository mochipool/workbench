package party

import "errors"

// LinkCardDomain prefixes the bytes a link card file's maker signs, so that the
// signature is worth nothing anywhere else.
const LinkCardDomain = "spo/linkcard/v2"

// MaxCardStakeKeys bounds the public stake keys one card offers.
const MaxCardStakeKeys = 8

// ErrCardSignature: the content of a card is not signed by the identity in it.
var ErrCardSignature = errors.New("party: the card's signature does not verify: it was changed, or was not made by the identity it carries")

// LinkCardMessage is the byte string a card signature covers.
func LinkCardMessage(body []byte) []byte { return append([]byte(LinkCardDomain), body...) }
