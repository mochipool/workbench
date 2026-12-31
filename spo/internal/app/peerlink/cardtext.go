package peerlink

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// A card as text, for a QR code and for the inside of a picture. The JSON of a card
// file holds base64, which a QR code would carry at a third more than it must: the
// parts are put one after the other instead, and the whole is written in the 45
// characters of a QR code's compact mode (base 45, RFC 9285). It is another form of
// the same card, so it proves nothing by itself: FromText gives a card file, which
// ReadCard checks like any other.
//
// spec: SPO-Xpeerlink-OUT-212

const (
	// CardPrefix begins the text of a card. It names the form.
	CardPrefix = "SPO-CARD:1:"
	// tightPrefix begins the text of a card in the tight form.
	tightPrefix = "SPO-CARD:2:"
)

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

// The tight form leaves out what the reader can work out again, so that the QR code has
// fewer and larger squares: the JSON round the content, the hash of the envelope, the
// base64 of the address and of the envelope's head, and the node key in the address,
// which the identity document holds as well. The reader builds the very bytes that were
// signed; a card for which that fails is written in the first form.
//
// It is: the kind, the identity document after its length, the signature, the date, the
// time until its end, the title after its length, the address (its length, and the place, source and length of what is
// copied from the document), and the envelope to the end.

// what a tight card holds beside the rest
const (
	tightAddress = 1 << iota
	tightSealed
	tightAccess
	tightTitle
	tightKinds
)

const (
	addressHead = "tc" // of a tailcat address; base64 follows
	// the head of an envelope to one recipient, as age writes it: three values of 32 bytes
	ageShare, ageKey, ageMAC = "age-encryption.org/v1\n-> X25519 ", "\n", "\n--- "
	signatureSize            = 64
)

// shared finds the longest piece of a that is in b too.
func shared(a, b []byte) (at, from, n int) {
	for i := range a {
		for i+n < len(a) {
			k := bytes.Index(b, a[i:i+n+1])
			if k < 0 {
				break
			}
			at, from, n = i, k, n+1
		}
	}
	return at, from, n
}

func packTight(file []byte) ([]byte, bool) {
	f, ok := splitFile(file)
	var c cardBody
	if !ok || f.Version != 2 || len(f.Sig) != signatureSize || json.Unmarshal(f.Body, &c) != nil || c.Created < 0 || c.ValidUntil < 0 {
		return nil, false
	}
	kind := byte(0)
	var address []byte
	if c.Address != "" {
		kind |= tightAddress
		var err error
		if address, err = base64.RawURLEncoding.DecodeString(strings.TrimPrefix(c.Address, addressHead)); err != nil {
			return nil, false
		}
	}
	if len(f.Card) != 0 {
		kind |= tightSealed
	}
	if c.AccessUntil != 0 {
		kind |= tightAccess
	}
	out := binary.AppendUvarint([]byte{kind}, uint64(len(f.Identity)))
	out = append(append(out, f.Identity...), f.Sig...)
	out = binary.AppendUvarint(out, uint64(c.Created))
	out = binary.AppendUvarint(out, uint64(max(c.ValidUntil-c.Created, 0)))
	if c.Title != "" {
		out[0] |= tightTitle
		out = append(binary.AppendUvarint(out, uint64(len(c.Title))), c.Title...)
	}
	if kind&tightAddress != 0 {
		at, from, n := shared(address, f.Identity)
		for _, v := range []int{len(address), at, from, n} {
			out = binary.AppendUvarint(out, uint64(v))
		}
		out = append(append(out, address[:at]...), address[at+n:]...)
	}
	if kind&tightSealed != 0 {
		rest := f.Card
		for _, head := range []string{ageShare, ageKey, ageMAC} {
			size := base64.RawStdEncoding.EncodedLen(32)
			if rest, ok = bytes.CutPrefix(rest, []byte(head)); !ok || len(rest) < size {
				return nil, false
			}
			v, err := base64.RawStdEncoding.DecodeString(string(rest[:size]))
			if err != nil {
				return nil, false
			}
			out, rest = append(out, v...), rest[size:]
		}
		if rest, ok = bytes.CutPrefix(rest, []byte("\n")); !ok {
			return nil, false
		}
		out = append(out, rest...)
	}
	back, err := unpackTight(out)
	return out, err == nil && bytes.Equal(back, file)
}

func unpackTight(b []byte) ([]byte, error) {
	bad := false
	take := func(n uint64) []byte {
		if bad = bad || n > uint64(len(b)); bad {
			return nil
		}
		p := b[:n:n]
		b = b[n:]
		return p
	}
	number := func(most uint64) uint64 {
		n, k := binary.Uvarint(b)
		if bad = bad || k <= 0 || n > most; bad {
			return 0
		}
		b = b[k:]
		return n
	}
	const latest = 1 << 40 // seconds
	f := cardFile{Version: 2}
	var c cardBody
	kind := byte(tightKinds)
	if k := take(1); !bad {
		kind = k[0]
	}
	if kind >= tightKinds {
		return nil, ErrNotCardText
	}
	f.Identity = take(number(maxCardText))
	f.Sig = take(signatureSize)
	c.Created = int64(number(latest))
	if life := int64(number(latest)); life != 0 {
		c.ValidUntil = c.Created + life
	}
	if kind&tightAccess != 0 {
		c.AccessUntil = c.ValidUntil
	}
	if kind&tightTitle != 0 {
		c.Title = string(take(number(4 * party.MaxCardTitle)))
	}
	if kind&tightAddress != 0 {
		size := number(maxCardText)
		at, from, n := number(size), number(uint64(len(f.Identity))), number(size)
		if bad || at+n > size || from+n > uint64(len(f.Identity)) {
			return nil, ErrNotCardText
		}
		address := append([]byte{}, take(at)...)
		address = append(address, f.Identity[from:from+n]...)
		address = append(address, take(size-at-n)...)
		c.Address = addressHead + base64.RawURLEncoding.EncodeToString(address)
	}
	if kind&tightSealed != 0 {
		for _, head := range []string{ageShare, ageKey, ageMAC} {
			f.Card = append(f.Card, head...)
			f.Card = base64.RawStdEncoding.AppendEncode(f.Card, take(32))
		}
		f.Card = append(append(f.Card, '\n'), take(uint64(len(b)))...)
		sum := sha256.Sum256(f.Card)
		c.Sealed = hex.EncodeToString(sum[:])
	}
	if bad || len(b) != 0 || len(f.Identity) == 0 {
		return nil, ErrNotCardText
	}
	var err error
	if f.Body, err = json.Marshal(c); err != nil {
		return nil, err
	}
	return json.Marshal(f)
}

// CardText is a card file as the text of a QR code.
func CardText(file []byte) (string, error) {
	prefix := tightPrefix
	b, ok := packTight(file)
	if !ok {
		var err error
		if b, err = pack(file); err != nil {
			return "", err
		}
		prefix = CardPrefix
	}
	t := prefix + to45(b)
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
	open := unpack
	t, ok := strings.CutPrefix(s, CardPrefix)
	if !ok {
		open = unpackTight
		t, ok = strings.CutPrefix(s, tightPrefix)
	}
	if !ok || len(s) > maxCardText {
		return nil, ErrNotCardText
	}
	b, err := from45(t)
	if err != nil {
		return nil, err
	}
	return open(b)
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
