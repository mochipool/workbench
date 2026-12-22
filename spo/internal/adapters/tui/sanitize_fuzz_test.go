package tui

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
)

// Whatever a command printed or a peer chose: what the screen draws holds no
// control byte and no bidirectional or invisible format rune, a wrapped row fits,
// and a row that continues a line is set in, so it cannot pass for one of ours.
//
// spec: SPO-Xmail-SEC-013
func FuzzCleanAndWrap(f *testing.F) {
	f.Add("A\x1b[2JB\u009b31mC‮D\nFORGED: lineㅤE", uint8(40))
	f.Add("a\r\x00\x1b]0;t\x07\x90q\u009c"+strings.Repeat("字", 50), uint8(4))
	f.Add(strings.Repeat("x", 30)+"   Approve? [y/N]", uint8(30))
	f.Fuzz(func(t *testing.T, s string, width uint8) {
		if len(s) > 1<<13 {
			return
		}
		w := 10 + int(width)%200
		c, line := Clean(s), CleanLine(s)
		for _, got := range []string{c, line} {
			if !utf8.ValidString(got) {
				t.Fatalf("not UTF-8 from %q", s)
			}
			for _, r := range got {
				if r != '\n' && (unicode.IsControl(r) || r == 0x2028 || r == 0x2029 || (r != 0xad && unicode.Is(unicode.Cf, r))) {
					t.Fatalf("U+%04X survives in %q from %q", r, got, s)
				}
			}
		}
		if strings.Contains(line, "\n") {
			t.Fatalf("CleanLine keeps a newline of %q", s)
		}
		for _, row := range wrap(c, w) {
			if ansi.StringWidth(row) > w+1 {
				t.Fatalf("a row of %d columns for %d: %q", ansi.StringWidth(row), w, row)
			}
		}
		for i, row := range wrapUnder(line, w) {
			if i > 0 && !strings.HasPrefix(row, "      ") {
				t.Fatalf("a continuation row that is not set in: %q of %q", row, s)
			}
		}
		_ = wrapWords(line, w)
	})
}
