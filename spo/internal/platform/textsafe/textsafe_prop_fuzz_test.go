package textsafe

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// Whatever a peer, a provider or a file chose: what Text and Quote return is one
// line of visible runes, so it can carry no escape sequence, no bidirectional
// override and no row of its own; Quote is one word as well.
func FuzzNothingActiveSurvives(f *testing.F) {
	f.Add("A\x1b[2JB\u009b31mC‮D\nFORGED: lineㅤE")
	f.Add("a\xffb\x00 c\"d\\")
	f.Add("é日本󠄀͏")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 1<<14 {
			return
		}
		for name, got := range map[string]string{"Text": Text(s), "Quote": Quote(s)} {
			if !utf8.ValidString(got) {
				t.Fatalf("%s of %q is not UTF-8", name, s)
			}
			for _, r := range got {
				if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || invisible(r) {
					t.Fatalf("%s of %q holds U+%04X", name, s, r)
				}
			}
		}
		q := Quote(s)
		if strings.ContainsRune(q, ' ') || strings.ContainsRune(strings.ReplaceAll(strings.ReplaceAll(q[1:len(q)-1], `\\`, ""), `\"`, ""), '"') {
			t.Fatalf("Quote of %q is not one word: %s", s, q)
		}
	})
}
