package cli

import (
	"strings"
	"testing"
	"unicode"
)

// A note or any other text of a peer on the command line: every row of a note
// starts with the bar, the preview is one line, and nothing printed holds a rune
// a terminal acts on.
//
// spec: SPO-Xmail-SEC-005
func FuzzPeerText(f *testing.F) {
	f.Add(nastyText, uint8(40))
	f.Add("hello\n    | not a bar\nBEFORE YOU SIGN\r"+strings.Repeat("字", 90), uint8(8))
	f.Add("a\t\tb\u2028c\u2029d\xff", uint8(72))
	f.Fuzz(func(t *testing.T, s string, width uint8) {
		if len(s) > 1<<13 {
			return
		}
		clean := func(what, got string, lines bool) {
			for _, r := range got {
				if !(lines && r == '\n') && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029) {
					t.Fatalf("%s holds U+%04X, from %q", what, r, s)
				}
			}
		}
		var b strings.Builder
		printNote(&b, s, 8+int(width)%65)
		clean("a note", b.String(), true)
		for _, row := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
			if !strings.HasPrefix(row, "    | ") {
				t.Fatalf("a row without the bar: %q of %q", row, s)
			}
		}
		clean("the preview", preview(s), false)
		clean("shown", shown(s), false)
		clean("safeText", safeText(s), false)
		clean("an error", SafeMessage(errString(s)), true)
		for _, row := range layout("!! ", "   ", shown(s), minCols) {
			clean("a laid out row", row, false)
			if !strings.HasPrefix(row, "!! ") && !strings.HasPrefix(row, "   ") {
				t.Fatalf("a row that starts like another line: %q of %q", row, s)
			}
		}
	})
}

type errString string

func (e errString) Error() string { return string(e) }
