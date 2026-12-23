package party

import (
	"bytes"
	"strings"
	"testing"
)

// spec: SPO-Xmail-IF-001
func TestNoteValidate(t *testing.T) {
	for _, s := range []string{"x", "two\nlines\tand a tab", strings.Repeat("a", MaxNoteBytes), "\u202e reordered: shown escaped"} {
		if err := (Note{s}).Validate(); err != nil {
			t.Errorf("%.20q: %v", s, err)
		}
	}
	for _, s := range []string{"", " \n\t ", strings.Repeat("a", MaxNoteBytes+1), "\x1b[2J", "a\rb", "\xff", "a\u0085b"} {
		if err := (Note{s}).Validate(); err == nil {
			t.Errorf("%.20q was taken", s)
		}
	}
}

// The content of a padded envelope has one of four lengths, and only the form that
// Content makes is taken.
//
// spec: SPO-Xmail-SEC-021
func TestHoldPaddedHasFourLengths(t *testing.T) {
	seen := map[int]int{}
	for _, n := range []int{1, 500, 8<<10 - 4, 8<<10 - 3, 20 << 10, 32<<10 - 4, 32<<10 - 3, 128<<10 - 4, 128<<10 - 3, MaxPaddedEnvelopeBytes} {
		env := bytes.Repeat([]byte{7}, n)
		c, err := HoldPadded{Envelope: env}.Content()
		if err != nil {
			t.Fatal(n, err)
		}
		seen[len(c)]++
		back, err := UnpadHeld(c)
		if err != nil || !bytes.Equal(back.Envelope, env) {
			t.Fatalf("%d: %v", n, err)
		}
	}
	if len(seen) != 4 || seen[8<<10] != 3 || seen[MaxHeldEnvelopeBytes-1<<10] != 2 {
		t.Errorf("%v", seen)
	}
	for _, n := range []int{0, MaxPaddedEnvelopeBytes + 1} {
		if _, err := (HoldPadded{Envelope: make([]byte, n)}).Content(); err == nil {
			t.Errorf("%d bytes were padded", n)
		}
	}
	good, _ := HoldPadded{Envelope: []byte{1, 2, 3}}.Content()
	edit := func(f func([]byte) []byte) []byte { return f(bytes.Clone(good)) }
	for name, b := range map[string][]byte{
		"nothing":            nil,
		"a short header":     good[:3],
		"no envelope":        edit(func(b []byte) []byte { b[3] = 0; return b }),
		"longer than itself": edit(func(b []byte) []byte { b[0] = 0xff; return b }),
		"no filling":         good[:7],
		"one byte short":     good[:len(good)-1],
		"another class":      append(bytes.Clone(good), make([]byte, 24<<10)...),
		"a mark in it":       edit(func(b []byte) []byte { b[len(b)-1] = 1; return b }),
	} {
		if _, err := UnpadHeld(b); err == nil {
			t.Errorf("taken: %s", name)
		}
	}
}
