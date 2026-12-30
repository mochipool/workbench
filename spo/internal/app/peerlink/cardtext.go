package peerlink

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// A card as text, for a QR code and for the inside of a picture. The JSON of a card
// file holds base64, which a QR code would carry at a third more than it must: the
// parts are put one after the other instead, and the whole is written in the 45
// characters of a QR code's compact mode (base 45, RFC 9285). It is another form of
// the same card, so it proves nothing by itself: FromText gives a card file, which
// ReadCard checks like any other.
//
// spec: SPO-Xpeerlink-OUT-210

// CardPrefix begins the text of a card. It names the form.
const CardPrefix = "SPO-CARD:1:"

// maxCardText bounds the text: the most that a QR code holds in this mode.
const maxCardText = 4296

// ErrNotCardText: text that is no card.
var ErrNotCardText = errors.New("this is not a card of spo")

const base45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

func to45(b []byte) string {
	var s strings.Builder
	for ; len(b) > 1; b = b[2:] {
		n := int(b[0])<<8 | int(b[1])
		s.WriteByte(base45[n%45])
		s.WriteByte(base45[n/45%45])
		s.WriteByte(base45[n/2025])
	}
	if len(b) == 1 {
		s.WriteByte(base45[int(b[0])%45])
		s.WriteByte(base45[int(b[0])/45])
	}
	return s.String()
}

func from45(s string) ([]byte, error) {
	if len(s)%3 == 1 {
		return nil, ErrNotCardText
	}
	var out []byte
	for len(s) > 0 {
		k := min(3, len(s))
		n, m := 0, 1
		for i := range k {
			d := strings.IndexByte(base45, s[i])
			if d < 0 {
				return nil, ErrNotCardText
			}
			n, m = n+d*m, m*45
		}
		switch {
		case k == 3 && n <= 0xffff:
			out = append(out, byte(n>>8), byte(n))
		case k == 2 && n <= 0xff:
			out = append(out, byte(n))
		default:
			return nil, ErrNotCardText
		}
		s = s[k:]
	}
	return out, nil
}

func pack(file []byte) ([]byte, error) {
	f, ok := splitFile(file)
	if !ok || f.Version != 2 {
		return nil, ErrNotCard
	}
	var out []byte
	for _, p := range [][]byte{f.Identity, f.Body, f.Sig, f.Card} {
		out = binary.AppendUvarint(out, uint64(len(p)))
		out = append(out, p...)
	}
	return out, nil
}

func unpack(b []byte) ([]byte, error) {
	f := cardFile{Version: 2}
	for _, p := range []*[]byte{&f.Identity, &f.Body, &f.Sig, &f.Card} {
		n, k := binary.Uvarint(b)
		if k <= 0 || n > uint64(len(b)-k) {
			return nil, ErrNotCardText
		}
		if n > 0 {
			*p = b[k : k+int(n)]
		}
		b = b[k+int(n):]
	}
	if len(b) != 0 || len(f.Identity) == 0 || len(f.Body) == 0 || len(f.Sig) == 0 {
		return nil, ErrNotCardText
	}
	return json.Marshal(f)
}

// CardText is a card file as the text of a QR code.
func CardText(file []byte) (string, error) {
	b, err := pack(file)
	if err != nil {
		return "", err
	}
	t := CardPrefix + to45(b)
	if len(t) > maxCardText {
		return "", fmt.Errorf("the card holds too much for a QR code: leave out stake keys, or write it to a file whose name does not end in .svg")
	}
	return t, nil
}

// CardInside is the same card for the inside of a picture file, where the spaces of the
// other form would not be safe.
func CardInside(file []byte) (string, error) {
	b, err := pack(file)
	if err != nil {
		return "", err
	}
	return CardPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// FromText is the card file of a text that a QR code held.
func FromText(s string) ([]byte, error) {
	t, ok := strings.CutPrefix(s, CardPrefix)
	if !ok || len(s) > maxCardText {
		return nil, ErrNotCardText
	}
	b, err := from45(t)
	if err != nil {
		return nil, err
	}
	return unpack(b)
}

// FromInside is the card file of the text inside a picture file.
func FromInside(s string) ([]byte, error) {
	t, ok := strings.CutPrefix(strings.TrimSpace(s), CardPrefix)
	if !ok || len(s) > MaxCardFile {
		return nil, ErrNotCardText
	}
	b, err := base64.RawURLEncoding.DecodeString(t)
	if err != nil {
		return nil, ErrNotCardText
	}
	return unpack(b)
}
