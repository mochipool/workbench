package tokenmeta

import (
	"testing"
	"unicode"

	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
)

// spec: SPO-Xtokens-SEC-500
func TestVisibleIsTheRuleOfTextsafe(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue // not runes of a string
		}
		if want := textsafe.Plain(string(r)) && r != unicode.ReplacementChar; visible(r) != want {
			t.Fatalf("U+%04X: visible %v, textsafe %v", r, visible(r), want)
		}
	}
}
