package peerlink

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// spec: SPO-Xpeerlink-OUT-210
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

func FuzzFromText(f *testing.F) {
	f.Add("SPO-CARD:1:%69 VD92EX0")
	f.Add("SPO-CARD:1:")
	f.Fuzz(func(t *testing.T, s string) {
		if b, err := FromText(s); err == nil {
			if _, ok := splitFile(b); !ok {
				t.Errorf("%q gives what is no card file", s)
			}
		}
		_, _ = FromInside(s)
	})
}
