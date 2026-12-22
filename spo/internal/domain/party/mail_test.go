package party

import (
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
