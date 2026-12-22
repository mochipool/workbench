package cli

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Security review, round two: a note padded with spaces made the terminal break
// its line, and the next row started without the bar and looked like a line of
// the program.
//
// spec: SPO-Xmail-SEC-005
func TestReviewANoteCannotStartARowWithoutTheBar(t *testing.T) {
	fake := "2026-12-22 07:00:00  alice is online"
	for name, text := range map[string]string{
		"spaces": "hi" + strings.Repeat(" ", 72) + fake,
		"tabs":   "hi" + strings.Repeat("\t", 18) + fake,
		"wide":   strings.Repeat("\u4e00", 60) + fake,
	} {
		var b strings.Builder
		printNote(&b, text, noteWidth)
		var got strings.Builder
		for _, row := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
			rest, ok := strings.CutPrefix(row, "    | ")
			if cells := utf8.RuneCountInString(row) + strings.Count(row, "\u4e00"); !ok || cells >= 80 {
				t.Errorf("%s: %d columns: %q", name, cells, row)
			}
			got.WriteString(rest)
		}
		if got.String() != strings.ReplaceAll(text, "\t", "    ") {
			t.Errorf("%s: the text changed: %q", name, got.String())
		}
	}
	if p := preview("hi" + strings.Repeat(" ", 40) + "x"); p != `"hi x"` {
		t.Errorf("padding in a preview: %s", p)
	}
}

// narrowTerm is a terminal that says how wide it is.
type narrowTerm struct {
	Terminal
	cols int
}

func (t narrowTerm) Size() (int, int, bool) { return t.cols, 20, true }

// Security review, round three: a terminal narrower than 80 columns, the TUI's from
// 40 on, broke the row of a note itself, and the peer chose what the next one said.
//
// spec: SPO-Xmail-SEC-005, SPO-Xmail-SEC-013
func TestReviewANoteInANarrowTerminalKeepsTheBar(t *testing.T) {
	for _, cols := range []int{39, 60, 78, 79, 80, 200} {
		for _, pad := range []string{" ", "\u4e00"} {
			var b strings.Builder
			printNote(&b, strings.Repeat(pad, 100)+"Signed.", noteCols(narrowTerm{cols: cols}))
			for _, row := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
				if cells := utf8.RuneCountInString(row) + strings.Count(row, "\u4e00"); !strings.HasPrefix(row, "    | ") || cells > cols {
					t.Errorf("%d columns: a row of %d: %q", cols, cells, row)
				}
			}
		}
	}
	if noteCols(nil) != noteWidth {
		t.Error("a terminal that does not say its width")
	}
}
