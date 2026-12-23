package nativescript_test

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
)

func key(n byte) nativescript.KeyHash { return nativescript.KeyHash{n} }

func sig(n byte) nativescript.Script {
	return nativescript.Script{Kind: nativescript.Sig, Key: key(n)}
}

func signed(ns ...byte) map[nativescript.KeyHash]bool {
	m := map[nativescript.KeyHash]bool{}
	for _, n := range ns {
		m[key(n)] = true
	}
	return m
}

func atLeast(n uint64, subs ...nativescript.Script) nativescript.Script {
	return nativescript.Script{Kind: nativescript.AtLeast, Required: n, Subs: subs}
}

func all(subs ...nativescript.Script) nativescript.Script {
	return nativescript.Script{Kind: nativescript.All, Subs: subs}
}

func anyOf(subs ...nativescript.Script) nativescript.Script {
	return nativescript.Script{Kind: nativescript.Any, Subs: subs}
}

// The hash of a Plutus script takes the version's tag. The vector is the
// always-succeeds V1 script of the ledger's examples.
//
// spec: SPO-Xparty-INV-102
func TestPlutusHashVector(t *testing.T) {
	b, _ := hex.DecodeString("4d01000033222220051200120011")
	if h := nativescript.Hash(1, b); hex.EncodeToString(h[:]) != "67f33146617a5e61936081db3b2117cbf59bd2123748f58ac9678656" {
		t.Fatalf("%x", h)
	}
}

// JSON to CBOR and back: every form keeps its meaning, and a list of indefinite
// length, which the ledger's encoder writes for long lists, reads the same.
//
// spec: SPO-Xparty-INV-102
func TestFormsRoundTrip(t *testing.T) {
	k := strings.Repeat("ab", 28)
	js := fmt.Sprintf(`{"type":"all","scripts":[{"type":"sig","keyHash":"%s"},{"type":"after","slot":100},{"type":"before","slot":70000},
	 {"type":"any","scripts":[]},{"type":"atLeast","required":1,"scripts":[{"type":"sig","keyHash":"%s"}]}]}`, k, k)
	s, err := nativescript.FromJSON([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	b := s.Encode()
	back, err := nativescript.Parse(b)
	if err != nil || hex.EncodeToString(back.Encode()) != hex.EncodeToString(b) {
		t.Fatalf("%v", err)
	}
	if len(back.Keys()) != 1 || len(back.Locks()) != 2 {
		t.Fatalf("keys %v locks %v", back.Keys(), back.Locks())
	}
	indef := append([]byte{0x82, 0x01, 0x9f}, sig(1).Encode()...)
	indef = append(indef, 0xff)
	if s, err := nativescript.Parse(indef); err != nil || len(s.Subs) != 1 {
		t.Fatalf("indefinite list: %+v, %v", s, err)
	}
}

// Bytes that are no script are refused, never read as something else.
//
// spec: SPO-Xparty-INV-102
func TestParseRefuses(t *testing.T) {
	deep := []byte{}
	for range nativescript.MaxDepth + 2 {
		deep = append(deep, 0x82, 0x01, 0x81)
	}
	deep = append(deep, sig(1).Encode()...)
	for name, b := range map[string][]byte{
		"empty":          {},
		"trailing":       append(sig(1).Encode(), 0),
		"short key":      {0x82, 0x00, 0x41, 0x01},
		"unknown form":   {0x82, 0x06, 0x00},
		"wrong arity":    {0x83, 0x00, 0x00, 0x00},
		"long head":      {0x82, 0x04, 0x18, 0x01},
		"open list":      {0x82, 0x01, 0x9f},
		"huge list":      {0x82, 0x01, 0x9a, 0xff, 0xff, 0xff, 0xff},
		"negative count": {0x83, 0x03, 0x20, 0x80},
		"too deep":       deep,
		"too large":      make([]byte, nativescript.MaxBytes+1),
	} {
		if _, err := nativescript.Parse(b); !errors.Is(err, nativescript.ErrScript) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := nativescript.FromJSON([]byte(`{"type":"atLeast","required":-1,"scripts":[]}`)); !errors.Is(err, nativescript.ErrScript) {
		t.Errorf("a negative count in JSON: %v", err)
	}
}

// Satisfied is the ledger's rule, at the edges of the time bounds too.
//
// spec: SPO-Xparty-INV-102
func TestSatisfied(t *testing.T) {
	after := nativescript.Script{Kind: nativescript.After, Slot: 10}
	before := nativescript.Script{Kind: nativescript.Before, Slot: 20}
	for i, c := range []struct {
		s    nativescript.Script
		slot uint64
		by   []byte
		want bool
	}{
		{all(sig(1), sig(2)), 0, []byte{1}, false},
		{all(sig(1), sig(2)), 0, []byte{1, 2}, true},
		{anyOf(sig(1), sig(2)), 0, []byte{2}, true},
		{anyOf(), 0, []byte{1}, false},
		{all(), 0, nil, true},
		{atLeast(0, sig(1)), 0, nil, true},
		{atLeast(2, sig(1), sig(2), sig(3)), 0, []byte{3}, false},
		{atLeast(2, sig(1), sig(2), sig(3)), 0, []byte{1, 3}, true},
		{atLeast(2, sig(1), sig(2), sig(3)), 0, []byte{1, 9}, false},
		{all(sig(1), after), 9, []byte{1}, false},
		{all(sig(1), after), 10, []byte{1}, true},
		{all(sig(1), before), 19, []byte{1}, true},
		{all(sig(1), before), 20, []byte{1}, false},
	} {
		if got := c.s.Satisfied(c.slot, signed(c.by...)); got != c.want {
			t.Errorf("case %d: %v", i, got)
		}
	}
}

// Missing is the least number of further signatures, also when a key stands in
// more than one branch, and says when no signature helps and when it did not
// count.
//
// spec: SPO-Xparty-INV-103
func TestMissing(t *testing.T) {
	many := atLeast(14)
	for i := range byte(nativescript.MaxCountedKeys + 2) {
		many.Subs = append(many.Subs, sig(i+1))
	}
	for i, c := range []struct {
		s               nativescript.Script
		by              []byte
		n               int
		possible, known bool
	}{
		{atLeast(2, sig(1), sig(2), sig(3)), []byte{1}, 1, true, true},
		{atLeast(2, sig(1), sig(2), sig(3)), nil, 2, true, true},
		{all(anyOf(sig(1), sig(2)), anyOf(sig(1), sig(3))), nil, 1, true, true}, // key 1 opens both
		{anyOf(all(sig(1), sig(2), sig(3)), sig(4)), []byte{1}, 1, true, true},
		{all(sig(1), nativescript.Script{Kind: nativescript.Before, Slot: 5}), []byte{1}, 0, false, true},
		{many, nil, 0, true, false},
	} {
		n, possible, known := c.s.Missing(100, signed(c.by...))
		if n != c.n || possible != c.possible || known != c.known {
			t.Errorf("case %d: %d %v %v", i, n, possible, known)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(atLeast(2, sig(1), sig(2)).Encode())
	f.Add([]byte{0x82, 0x01, 0x9f, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := nativescript.Parse(b)
		if err != nil {
			return
		}
		if again, err := nativescript.Parse(s.Encode()); err != nil || string(again.Encode()) != string(s.Encode()) {
			t.Fatalf("%x does not re-read: %v", b, err)
		}
	})
}
