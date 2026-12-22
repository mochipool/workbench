package bech32

import (
	"errors"
	"strings"
	"testing"

	"filippo.io/age"
)

// words packs 5-bit words into bytes, dropping the zero padding bits.
func words(w ...byte) []byte {
	var out []byte
	var acc uint32
	var bits uint
	for _, v := range w {
		acc = acc<<5 | uint32(v)
		if bits += 5; bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	return out
}

func fromCharset(s string) []byte {
	var w []byte
	for _, c := range s {
		w = append(w, byte(strings.IndexRune(charset, c)))
	}
	return words(w...)
}

// The valid bech32 strings of BIP-173. Each is rebuilt from its own data part.
// "?1ezyfcl" and the others with no data part check the checksum alone.
func TestBIP173Vectors(t *testing.T) {
	for _, v := range []string{
		"A12UEL5L",
		"a12uel5l",
		"an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
		"abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
		"11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
		"split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
		"?1ezyfcl",
	} {
		want := strings.ToLower(v)
		i := strings.LastIndexByte(want, '1')
		got, err := Encode(want[:i], fromCharset(want[i+1:len(want)-6]))
		if err != nil || got != want {
			t.Errorf("Encode: got %q, %v; want %q", got, err, want)
		}
	}
}

func TestInvalidHRP(t *testing.T) {
	for _, hrp := range []string{"", "A", "a b", "\x7f", "é"} {
		if _, err := Encode(hrp, nil); !errors.Is(err, ErrHRP) {
			t.Errorf("Encode(%q): %v", hrp, err)
		}
	}
}

// age is the consumer: it must parse what Encode writes and read the same key.
func TestAgeParsesTheEncoding(t *testing.T) {
	scalar := make([]byte, 32)
	for i := range scalar {
		scalar[i] = byte(i*7 + 1)
	}
	s, err := Encode("age-secret-key-", scalar)
	if err != nil {
		t.Fatal(err)
	}
	id, err := age.ParseX25519Identity(strings.ToUpper(s))
	if err != nil {
		t.Fatal(err)
	}
	if id.String() != strings.ToUpper(s) {
		t.Fatal("age re-encodes the identity differently")
	}
}
