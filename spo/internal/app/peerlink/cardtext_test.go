package peerlink

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// spec: SPO-Xpeerlink-OUT-212
func TestACardAsText(t *testing.T) {
	for _, sealed := range [][]byte{nil, bytes.Repeat([]byte{9}, 301)} {
		file, _ := json.Marshal(cardFile{Version: 2, Identity: bytes.Repeat([]byte{0xff}, 199), Card: sealed, Body: []byte(`{"created":1}`), Sig: bytes.Repeat([]byte{1}, 64)})
		text, err := CardText(file)
		if err != nil {
			t.Fatal(err)
		}
		if i := strings.IndexFunc(text, func(r rune) bool { return !strings.ContainsRune(base45, r) }); i >= 0 {
			t.Errorf("%q is not of the compact mode", text[i])
		}
		inside, err := CardInside(file)
		if err != nil {
			t.Fatal(err)
		}
		a, err := FromText(text)
		b, err2 := FromInside(inside)
		if err != nil || err2 != nil || !bytes.Equal(a, file) || !bytes.Equal(b, file) {
			t.Errorf("not the same card: %v %v", err, err2)
		}
	}
	// the worked example of RFC 9285
	if s := to45([]byte("Hello!!")); s != "%69 VD92EX0" {
		t.Errorf("base 45 gives %q", s)
	}
}

// The tight form gives back the very bytes that were signed, and is much shorter.
//
// spec: SPO-Xpeerlink-OUT-212
func TestTheTightFormOfACard(t *testing.T) {
	some := func(n int, seed byte) []byte {
		var out []byte
		for sum := sha256.Sum256([]byte{seed}); len(out) < n; sum = sha256.Sum256(sum[:]) {
			out = append(out, sum[:]...)
		}
		return out[:n]
	}
	identity := some(184, 1)
	address := "tc" + base64.RawURLEncoding.EncodeToString(slices.Concat([]byte{0xa4, 0x61, 0x70}, identity[80:114], some(80, 2)))
	b64 := func(seed byte) string { return base64.RawStdEncoding.EncodeToString(some(32, seed)) }
	envelope := []byte("age-encryption.org/v1\n-> X25519 " + b64(3) + "\n" + b64(4) + "\n--- " + b64(5) + "\n" + string(some(400, 6)))
	sum := sha256.Sum256(envelope)
	hash := hex.EncodeToString(sum[:])
	for name, c := range map[string]struct {
		body   cardBody
		sealed []byte
		most   int // bytes; 0 is the first form
	}{
		"open":               {cardBody{Created: 1798640866, Address: address, ValidUntil: 1830176866}, nil, 350},
		"open, 7 days":       {cardBody{Created: 1798640866, Address: address}, nil, 350},
		"a title":            {cardBody{Created: 1798640866, Address: address, Title: "Quartz pool · $zoë"}, nil, 370},
		"no address":         {cardBody{Created: 1798640866}, nil, 265},
		"sealed":             {cardBody{Created: 1798640866, Sealed: hash}, envelope, 780},
		"access":             {cardBody{Created: 1798640866, Sealed: hash, ValidUntil: 1798650000, AccessUntil: 1798650000}, envelope, 780},
		"a stake key":        {cardBody{Created: 1798640866, Address: address, Stake: []StakeOffer{{Name: "a", Key: []byte("k")}}}, nil, 0},
		"another address":    {cardBody{Created: 1798640866, Address: "elsewhere"}, nil, 0},
		"dates that differ":  {cardBody{Created: 1798640866, Sealed: hash, ValidUntil: 1798650000, AccessUntil: 1798650001}, envelope, 0},
		"a strange envelope": {cardBody{Created: 1798640866, Sealed: hash}, envelope[1:], 0},
	} {
		body, _ := json.Marshal(c.body)
		file, _ := json.Marshal(cardFile{Version: 2, Identity: identity, Card: c.sealed, Body: body, Sig: some(64, 7)})
		text, err := CardText(file)
		if err != nil {
			t.Fatal(name, err)
		}
		if tight := strings.HasPrefix(text, tightPrefix); tight != (c.most > 0) {
			t.Errorf("%s: tight is %v", name, tight)
		} else if n := (len(text) - len(tightPrefix)) * 2 / 3; tight && n > c.most {
			t.Errorf("%s: %d bytes", name, n)
		}
		if back, err := FromText(text); err != nil || !bytes.Equal(back, file) {
			t.Errorf("%s: not the same card: %v", name, err)
		}
		if b, ok := packTight(file); ok { // a part of a card is no card, and stops nothing
			for i := range 270 {
				_, _ = unpackTight(b[:min(i, len(b))])
			}
		}
	}
}

func FuzzFromText(f *testing.F) {
	f.Add("SPO-CARD:1:%69 VD92EX0")
	f.Add("SPO-CARD:1:")
	f.Add(tightPrefix + to45(slices.Concat([]byte{tightAddress, 2, 7, 7}, make([]byte, 64), []byte{1, 2, 3, 1, 0, 2, 9})))
	f.Fuzz(func(t *testing.T, s string) {
		if b, err := FromText(s); err == nil {
			if _, ok := splitFile(b); !ok {
				t.Errorf("%q gives what is no card file", s)
			}
		}
		_, _ = FromInside(s)
	})
}
