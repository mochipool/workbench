// Package ui is the drawing primitives of the terminal UI: pure functions from
// data and a theme to strings. A frame (header, tab bar, body, status bar and the
// line of keys), tabs with counts, badges, banners, list rows, a two-column block,
// panels and dialogs over dimmed content, a scroll bar, an empty state, and the
// truncation and wrapping they use, all measured in terminal columns (a wide rune
// counts two).
//
// It holds no state of the program and handles no key. Every string given to it
// is drawn as it is: text that a command, a peer, the chain or a file supplied
// must be cleaned (tui.Clean, tui.CleanLine) before it is passed, so that a style
// of this package is only ever applied to cleaned text.
//
// Every function that is given a width returns rows of at most that many
// columns.
package ui

import (
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
)

// Width is the number of columns s takes on a terminal; escape sequences take
// none.
func Width(s string) int { return ansi.StringWidth(s) }

// Truncate cuts s to w columns, ending it with the theme's ellipsis when it is
// cut. Styles in s are kept.
func Truncate(t theme.Theme, s string, w int) string {
	if w < 1 {
		return ""
	}
	if Width(s) <= w {
		return s
	}
	tail := t.Glyphs.Ellipsis
	if Width(tail) >= w {
		tail = ""
	}
	return ansi.Truncate(s, w, tail)
}

// TruncateLeft cuts s from its start to w columns, beginning it with the
// ellipsis when it is cut: for a path, whose end says where it is.
func TruncateLeft(t theme.Theme, s string, w int) string {
	have := Width(s)
	if w < 1 {
		return ""
	}
	if have <= w {
		return s
	}
	tail := t.Glyphs.Ellipsis
	if Width(tail) >= w {
		tail = ""
	}
	// a wide rune is not split: cut one more column until it fits
	for cut := have - w + Width(tail); cut <= have; cut++ {
		if out := ansi.TruncateLeft(s, cut, tail); Width(out) <= w {
			return out
		}
	}
	return ""
}

// Pad fills s with spaces to w columns; a wider s is left as it is.
func Pad(s string, w int) string {
	if n := w - Width(s); n > 0 {
		return s + strings.Repeat(" ", n)
	}
	return s
}

// Fit is s cut and filled to exactly w columns.
func Fit(t theme.Theme, s string, w int) string { return Pad(Truncate(t, s, w), w) }

// Wrap breaks plain text at spaces into rows of at most w columns. A word longer
// than a row is cut, never in the middle of a wide rune. Runs of spaces become
// one; an empty text is no row.
func Wrap(s string, w int) []string {
	w = max(w, 1)
	var out []string
	cur := ""
	for _, word := range strings.Fields(s) {
		for Width(word) > w {
			if cur != "" {
				out, cur = append(out, cur), ""
			}
			head := ansi.Truncate(word, w, "")
			if head == "" { // a rune wider than the row: it goes alone
				_, size := firstRune(word)
				head = word[:size]
			}
			out, word = append(out, head), word[len(head):]
		}
		switch {
		case word == "":
		case cur == "":
			cur = word
		case Width(cur)+1+Width(word) <= w:
			cur += " " + word
		default:
			out, cur = append(out, cur), word
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func firstRune(s string) (rune, int) {
	for i, r := range s {
		if i > 0 {
			return r, i
		}
	}
	return 0, len(s)
}

// Highlight draws plain s in base, with the runes at the given indices (rune
// positions, ascending) in the theme's match style.
func Highlight(t theme.Theme, s string, at []int, base lipgloss.Style) string {
	return Mark(s, at, base, t.Match)
}

// Mark draws plain s in base, with the runes at the given indices in match.
func Mark(s string, at []int, base, match lipgloss.Style) string {
	if len(at) == 0 {
		return base.Render(s)
	}
	var b strings.Builder
	var run []rune
	matched := false
	flush := func() {
		if len(run) == 0 {
			return
		}
		if matched {
			b.WriteString(match.Render(string(run)))
		} else {
			b.WriteString(base.Render(string(run)))
		}
		run = run[:0]
	}
	next := 0
	for i, r := range []rune(s) {
		m := next < len(at) && at[next] == i
		if m {
			next++
		}
		if m != matched {
			flush()
			matched = m
		}
		run = append(run, r)
	}
	flush()
	return b.String()
}
