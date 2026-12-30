package party

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

// LinkCardDomain prefixes the bytes a link card file's maker signs, so that the
// signature is worth nothing anywhere else.
const LinkCardDomain = "spo/linkcard/v2"

// MaxCardStakeKeys bounds the public stake keys one card offers.
const MaxCardStakeKeys = 8

// MaxCardTitle bounds the line under the name on a card, in characters.
const MaxCardTitle = 48

// CheckCardTitle: a title is one line of plain text.
func CheckCardTitle(s string) error {
	if utf8.RuneCountInString(s) > MaxCardTitle || !cleanText(s) {
		return fmt.Errorf("the title of a card is one line of at most %d characters", MaxCardTitle)
	}
	return nil
}

// ErrCardSignature: the content of a card is not signed by the identity in it.
var ErrCardSignature = errors.New("party: the card's signature does not verify: it was changed, or was not made by the identity it carries")

// LinkCardMessage is the byte string a card signature covers.
func LinkCardMessage(body []byte) []byte { return append([]byte(LinkCardDomain), body...) }
