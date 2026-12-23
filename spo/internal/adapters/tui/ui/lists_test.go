package ui

import (
	"strings"
	"testing"
)

// The columns of a list: each cell is cut with the ellipsis to its column and
// never wraps, the headings stand over their cells, and nothing is wider than
// the width given, a wide rune included.
//
// spec: SPO-Xmail-IF-708
func TestColumns(t *testing.T) {
	cols := []Col{{"From", 6}, {"When", 10}, {"Title", 0}}
	for name, th := range all {
		for _, w := range []int{4, 12, 30, 80} {
			row := Cells(th, cols, []string{"bobbybobby", "2026-12-22 08:00", "日本語のテキスト and more"}, w)
			head := Header(th, cols, w)
			widest(t, name, []string{row, head}, w)
			if strings.Contains(row, "\n") {
				t.Errorf("%s: a cell wrapped: %q", name, row)
			}
		}
		row := plain(Cells(th, cols, []string{"bobbybobby", "now", "title"}, 40))
		if want := Truncate(th, "bobbybobby", 6); !strings.HasPrefix(row, want) || !strings.HasSuffix(want, th.Glyphs.Ellipsis) {
			t.Errorf("%s: the cut has no ellipsis: %q", name, row)
		}
		head := plain(Header(th, cols, 40))
		if i, j := Width(head[:strings.Index(head, "Title")]), Width(("  " + row)[:strings.Index("  "+row, "title")]); i != j {
			t.Errorf("%s: the heading is at %d, its cell at %d:\n%q\n%q", name, i, j, head, "  "+row)
		}
	}
	// a missing cell is empty, an extra one is dropped
	if got := plain(Cells(mono, cols, []string{"a"}, 40)); got != "a" {
		t.Errorf("%q", got)
	}
	if got := plain(Cells(mono, cols[:1], []string{"a", "b"}, 40)); got != "a" {
		t.Errorf("%q", got)
	}
}

// A list and its preview side by side keep their columns; a scroll bar is drawn
// only when rows are out of view, and the place of the cursor is said in words.
//
// spec: SPO-Xmail-IF-708
func TestSplitAndScroll(t *testing.T) {
	for name, th := range all {
		rows := Split(th, []string{"left one", "left two that is much too long for it"}, []string{"right"}, 12, 30)
		widest(t, name, rows, 30)
		if len(rows) != 2 || !strings.HasPrefix(plain(rows[0]), "left one      right") {
			t.Errorf("%s: %q", name, rows)
		}
		in := Scrolled(th, []string{"a", "b"}, 2, 0, 10)
		if plain(in[0]) != "a" {
			t.Errorf("%s: a bar with every row in view: %q", name, in)
		}
		out := Scrolled(th, []string{"a", "b", "c"}, 12, 0, 10)
		widest(t, name, out, 10)
		if !strings.HasSuffix(plain(out[0]), th.Glyphs.ScrollThumb) || !strings.HasSuffix(plain(out[2]), th.Glyphs.ScrollTrack) {
			t.Errorf("%s: no bar: %q", name, out)
		}
	}
	if Of(2, 12) != "3 of 12" || Of(0, 0) != "none" {
		t.Error(Of(2, 12), Of(0, 0))
	}
}
