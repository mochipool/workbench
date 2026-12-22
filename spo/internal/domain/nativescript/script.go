// Package nativescript is the native script of the Cardano ledger as a wallet
// proof needs it (ADR 0016 decision 5): the JSON form cardano-cli reads and the
// CBOR form the ledger hashes, the script hash, and whether a set of keys
// satisfies the script at a slot. It is pure.
package nativescript

import (
	"errors"
	"fmt"
	"math/bits"

	"golang.org/x/crypto/blake2b"
)

// Bounds of a script that is read. A transaction is at most 16 KiB, so no larger
// script was ever used on chain.
const (
	MaxBytes = 16384
	MaxDepth = 32
)

// ErrScript is every refusal of a script that cannot be read.
var ErrScript = errors.New("invalid native script")

// KeyHash is the Blake2b-224 hash of a verification key.
type KeyHash [28]byte

// Kind is a script form; the values are the ledger's CBOR tags.
type Kind uint8

// The forms.
const (
	Sig     Kind = 0 // the key signs
	All     Kind = 1
	Any     Kind = 2
	AtLeast Kind = 3
	After   Kind = 4 // `after`: not before the slot
	Before  Kind = 5 // `before`: before the slot, not at it
)

// Script is one node.
type Script struct {
	Kind     Kind
	Key      KeyHash  // Sig
	Slot     uint64   // After, Before
	Required uint64   // AtLeast
	Subs     []Script // All, Any, AtLeast
}

// Encode is the CBOR of the script, with definite lengths and shortest heads.
func (s Script) Encode() []byte { return s.append(nil) }

func (s Script) append(b []byte) []byte {
	switch s.Kind {
	case Sig:
		b = append(head(append(b, 0x82, 0x00), 2, 28), s.Key[:]...)
	case After, Before:
		b = head(append(b, 0x82, byte(s.Kind)), 0, s.Slot)
	default:
		if s.Kind == AtLeast {
			b = head(append(b, 0x83, byte(s.Kind)), 0, s.Required)
		} else {
			b = append(b, 0x82, byte(s.Kind))
		}
		b = head(b, 4, uint64(len(s.Subs)))
		for _, sub := range s.Subs {
			b = sub.append(b)
		}
	}
	return b
}

func head(b []byte, major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return append(b, m|byte(n))
	case n < 1<<8:
		return append(b, m|24, byte(n))
	case n < 1<<16:
		return append(b, m|25, byte(n>>8), byte(n))
	case n < 1<<32:
		return append(b, m|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	b = append(b, m|27)
	for i := 56; i >= 0; i -= 8 {
		b = append(b, byte(n>>i))
	}
	return b
}

// Hash is the script hash of script bytes in a ledger language: Blake2b-224 over
// the language's tag byte (0 native, 1 to 3 Plutus V1 to V3) and the bytes AS
// GIVEN. The ledger hashes the original bytes, so a re-encoding must never be
// hashed in their place.
func Hash(language uint8, script []byte) [28]byte {
	h, _ := blake2b.New(28, nil)
	h.Write([]byte{language})
	h.Write(script)
	var out [28]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Parse reads the CBOR of a script. A list may have a definite or an indefinite
// length (the ledger's own encoder writes the second for a long list); every
// other head must be the shortest, with no tag and no byte after the script.
func Parse(b []byte) (Script, error) {
	if len(b) > MaxBytes {
		return Script{}, fmt.Errorf("%w: %d bytes, at most %d", ErrScript, len(b), MaxBytes)
	}
	r := reader{b}
	s, err := r.script(0)
	if err != nil {
		return Script{}, err
	}
	if len(r.b) != 0 {
		return Script{}, fmt.Errorf("%w: bytes after the script", ErrScript)
	}
	return s, nil
}

type reader struct{ b []byte }

func (r *reader) head(major byte) (uint64, error) {
	if len(r.b) == 0 || r.b[0]>>5 != major || r.b[0]&31 > 27 {
		return 0, fmt.Errorf("%w: unexpected item", ErrScript)
	}
	ai := r.b[0] & 31
	if ai < 24 {
		r.b = r.b[1:]
		return uint64(ai), nil
	}
	w := 1 << (ai - 24)
	if len(r.b) < 1+w {
		return 0, fmt.Errorf("%w: it ends early", ErrScript)
	}
	var n uint64
	for _, c := range r.b[1 : 1+w] {
		n = n<<8 | uint64(c)
	}
	if n < [4]uint64{24, 1 << 8, 1 << 16, 1 << 32}[ai-24] {
		return 0, fmt.Errorf("%w: a number is not in its shortest form", ErrScript)
	}
	r.b = r.b[1+w:]
	return n, nil
}

func (r *reader) script(depth int) (Script, error) {
	var s Script
	if depth > MaxDepth {
		return s, fmt.Errorf("%w: nested too deeply", ErrScript)
	}
	n, err := r.head(4)
	if err != nil {
		return s, err
	}
	k, err := r.head(0)
	if err != nil {
		return s, err
	}
	want := uint64(2)
	if k == uint64(AtLeast) {
		want = 3
	}
	if k > uint64(Before) || n != want {
		return s, fmt.Errorf("%w: unknown form", ErrScript)
	}
	s.Kind = Kind(k)
	switch s.Kind {
	case Sig:
		n, err := r.head(2)
		if err != nil {
			return s, err
		}
		if n != 28 || len(r.b) < 28 {
			return s, fmt.Errorf("%w: a key hash is 28 bytes", ErrScript)
		}
		copy(s.Key[:], r.b)
		r.b = r.b[28:]
		return s, nil
	case After, Before:
		s.Slot, err = r.head(0)
		return s, err
	case AtLeast:
		// The ledger's type is a signed integer. A negative number is a script that
		// asks for nothing; it is not one a wallet makes and it is refused here.
		if s.Required, err = r.head(0); err != nil {
			return s, err
		}
	}
	if len(r.b) > 0 && r.b[0] == 0x9f {
		r.b = r.b[1:]
		for {
			if len(r.b) == 0 {
				return s, fmt.Errorf("%w: it ends early", ErrScript)
			}
			if r.b[0] == 0xff {
				r.b = r.b[1:]
				return s, nil
			}
			sub, err := r.script(depth + 1)
			if err != nil {
				return s, err
			}
			s.Subs = append(s.Subs, sub)
		}
	}
	if n, err = r.head(4); err != nil {
		return s, err
	}
	if n > uint64(len(r.b)) {
		return s, fmt.Errorf("%w: it ends early", ErrScript)
	}
	for range n {
		sub, err := r.script(depth + 1)
		if err != nil {
			return s, err
		}
		s.Subs = append(s.Subs, sub)
	}
	return s, nil
}

// Satisfied is the ledger's rule for a transaction made at slot (valid from that
// slot until the next) and signed by the keys: an empty `any` is false, an empty
// `all` is true.
func (s Script) Satisfied(slot uint64, signed map[KeyHash]bool) bool {
	switch s.Kind {
	case Sig:
		return signed[s.Key]
	case After:
		return slot >= s.Slot
	case Before:
		return slot < s.Slot
	}
	need := s.Required
	switch s.Kind {
	case All:
		need = uint64(len(s.Subs))
	case Any:
		need = 1
	}
	var have uint64
	for _, sub := range s.Subs {
		if sub.Satisfied(slot, signed) {
			have++
		}
	}
	return have >= need
}

// Keys are the distinct keys the script names, in the order they appear.
func (s Script) Keys() []KeyHash {
	var out []KeyHash
	seen := map[KeyHash]bool{}
	s.walk(func(n Script) {
		if n.Kind == Sig && !seen[n.Key] {
			seen[n.Key] = true
			out = append(out, n.Key)
		}
	})
	return out
}

// Size is how many parts the script has, every signature, time bound and list
// counted: what one evaluation costs.
func (s Script) Size() (n int) {
	s.walk(func(Script) { n++ })
	return n
}

// Lock is a time bound somewhere in a script.
type Lock struct {
	Kind Kind // After or Before
	Slot uint64
}

// Locks are the distinct time bounds, in the order they appear.
func (s Script) Locks() []Lock {
	var out []Lock
	seen := map[Lock]bool{}
	s.walk(func(n Script) {
		l := Lock{n.Kind, n.Slot}
		if (n.Kind == After || n.Kind == Before) && !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	})
	return out
}

func (s Script) walk(f func(Script)) {
	f(s)
	for _, sub := range s.Subs {
		sub.walk(f)
	}
}

// MaxCountedKeys is how many keys that have not signed Missing tries sets of.
const MaxCountedKeys = 12

// Missing is the smallest number of further keys that would satisfy the script
// at slot. possible is false when no signatures can (a time bound is closed).
// known is false when more than MaxCountedKeys keys have not signed: the number
// is then not worked out, since a key may stand in several branches and only
// trying the sets gives the true number.
func (s Script) Missing(slot uint64, signed map[KeyHash]bool) (n int, possible, known bool) {
	all := map[KeyHash]bool{}
	var open []KeyHash
	for _, k := range s.Keys() {
		all[k] = true
		if !signed[k] {
			open = append(open, k)
		}
	}
	if !s.Satisfied(slot, all) {
		return 0, false, true
	}
	if s.Satisfied(slot, signed) {
		return 0, true, true
	}
	if len(open) > MaxCountedKeys {
		return 0, true, false
	}
	best := len(open)
	for set := uint(1); set < 1<<len(open); set++ {
		c := bits.OnesCount(set)
		if c >= best {
			continue
		}
		try := map[KeyHash]bool{}
		for k, v := range signed {
			try[k] = v
		}
		for i, k := range open {
			if set&(1<<i) != 0 {
				try[k] = true
			}
		}
		if s.Satisfied(slot, try) {
			best = c
		}
	}
	return best, true, true
}
