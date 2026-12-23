package ui

import (
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
)

// The widgets of the screens that ask: forms, the questions of a command, the
// progress of a review, the steps of a guided flow and short lists of choices.
// Like the rest of this package they are pure functions of the theme, text that
// the caller cleaned, and a width; every row they return is at most that wide.

// Cursor is the visible cursor at the end of an input: a block where the theme
// has colour and Unicode glyphs, an underscore otherwise, so that a terminal
// without attributes still shows where typing goes.
func Cursor(t theme.Theme) string {
	if t.Bracketed || t.Glyphs.ASCII {
		return "_"
	}
	return t.Accent.Render("▌")
}

// Divider is a rule of w columns with a label near its start, in the muted
// tone: "── Optional (3) ──────". It sets a part of a panel or a screen apart.
func Divider(t theme.Theme, label string, w int) string {
	if w < 1 {
		return ""
	}
	r := t.Glyphs.Rule
	lead := r + r + " "
	if label == "" {
		return Rule(t, w)
	}
	label = Truncate(t, label, max(w-Width(lead)-1, 1))
	fill := max(w-Width(lead)-Width(label)-1, 0)
	return Truncate(t, t.Border.Render(lead)+t.Muted.Render(label)+" "+t.Border.Render(strings.Repeat(r, fill)), w)
}

// Progress is a thin bar of w columns for done of total, followed by words
// that say the same in numbers ("34 of 120"). The filled part and the rest are
// different glyphs ("━" and "─", "#" and "-" in ASCII), so the bar reads
// without colour; complete, it is in the OK tone.
func Progress(t theme.Theme, done, total int, words string, w int) string {
	if w < 1 {
		return ""
	}
	full, empty := "━", "─"
	if t.Glyphs.ASCII {
		full, empty = "#", "-"
	}
	if words != "" {
		words = " " + words
	}
	bar := max(w-Width(words), 4)
	if Width(words) > w-4 {
		words = ""
		bar = w
	}
	n := bar
	if total > 0 && done < total {
		n = min(max(done, 0)*bar/total, bar-1)
	}
	on := t.Accent
	if total <= 0 || done >= total {
		on = t.OK
	}
	return Truncate(t, on.Render(strings.Repeat(full, n))+t.Border.Render(strings.Repeat(empty, bar-n))+t.Muted.Render(words), w)
}

// BannerIndent is the columns a banner of the tone sets its text in by: its
// mark and a space. A caller that breaks a text itself (BannerRows) breaks it
// to the width less this.
func BannerIndent(t theme.Theme, tone theme.Tone) int { return Width(t.Glyphs.Mark(tone)) + 1 }

// BannerRows is Banner for a text the caller broke into rows already (an error
// whose lines keep their own rows): the tone's mark on the first row, the
// others set in under it. Rows are cut to w; break them to w-BannerIndent.
func BannerRows(t theme.Theme, tone theme.Tone, rows []string, w int) []string {
	mark := t.Glyphs.Mark(tone)
	in := BannerIndent(t, tone)
	style := t.Tone(tone)
	var out []string
	for i, l := range rows {
		lead := strings.Repeat(" ", in)
		if i == 0 {
			lead = style.Render(mark) + " "
		}
		out = append(out, Truncate(t, lead+style.Render(l), w))
	}
	return out
}

// Sheet is a question drawn under what it is about and never over it: a rule
// with the title and, at its right end, a badge; the rows of the question; and
// the answer row, with the keys that answer it at its right. It is two rows
// more than the question. Body rows are drawn as given (cut to w): the caller
// breaks the question so that none is lost.
func Sheet(t theme.Theme, title, badge string, body []string, answer string, hints []Hint, w int) []string {
	r := t.Glyphs.Rule
	lead := t.Border.Render(r+r) + " " + t.Title.Render(Truncate(t, title, max(w-6-Width(badge), 1))) + " "
	tail := ""
	if badge != "" {
		tail = " " + badge + " " + t.Border.Render(r+r)
	}
	fill := max(w-Width(lead)-Width(tail), 0)
	top := Truncate(t, lead+t.Border.Render(strings.Repeat(r, fill))+tail, w)
	out := []string{top}
	for _, l := range body {
		out = append(out, Truncate(t, l, w))
	}
	keys := ""
	if len(hints) > 0 {
		var parts []string
		for _, h := range hints {
			parts = append(parts, t.Key.Render(h.Key)+" "+t.Faint.Render(h.Desc))
		}
		keys = strings.Join(parts, t.Faint.Render(t.Glyphs.Sep))
	}
	row := Truncate(t, answer, w)
	if keys != "" && Width(row)+2+Width(keys) <= w {
		row = Pad(row, w-Width(keys)) + keys
	}
	return append(out, row)
}

// Button is a button of a form: "[ Run ]", with the mark ">" when it has the
// focus (in every theme, as the fields of a form), and when it cannot be used,
// faint and followed by the reason in words, so that a disabled button is never
// told by its colour alone. hint follows an enabled button.
func Button(t theme.Theme, label string, focused bool, why, hint string, w int) string {
	face := "[ " + label + " ]"
	mark := "  "
	if focused {
		mark = "> "
	}
	var s string
	switch {
	case focused && why == "":
		s = t.Selected.Render(mark + face)
	case focused:
		s = t.Selected.Render(mark+face) + "  " + t.Warn.Render("cannot run yet: "+why)
	case why != "":
		s = mark + t.Faint.Render(face) + "  " + t.Muted.Render("cannot run yet: "+why)
	default:
		s = mark + t.Accent.Render(face)
	}
	if why == "" && hint != "" {
		s += "  " + t.Faint.Render(hint)
	}
	return Truncate(t, s, w)
}

// Steps is where a guided flow is: "Step 2 of 4: choose what to import", with a
// mark per step after it ("●●○○", "##--" in ASCII). The words say it; the marks
// are extra.
func Steps(t theme.Theme, at, total int, title string, w int) string {
	on, off := "●", "○"
	if t.Glyphs.ASCII {
		on, off = "#", "-"
	}
	words := fmt.Sprintf("Step %d of %d: %s", at, total, title)
	marks := t.Accent.Render(strings.Repeat(on, min(max(at, 0), total))) + t.Border.Render(strings.Repeat(off, max(total-at, 0)))
	s := t.Title.Render(words)
	if Width(words)+2+total <= w {
		s += "  " + marks
	}
	return Truncate(t, s, w)
}

// Choices is a short list of candidates under the field they complete, in w
// columns: the letters that matched (at, by rune) marked as a search marks them,
// the current one in brackets, at most show of them around it and a count of
// the rest. The first row starts with lead, the others are set in under it.
func Choices(t theme.Theme, lead string, items []string, at [][]int, current, show, w int) []string {
	if len(items) == 0 {
		return nil
	}
	show = max(show, 1)
	start := 0
	if current >= show {
		start = current - show + 1
	}
	end := min(start+show, len(items))
	in := strings.Repeat(" ", Width(lead))
	var out []string
	for i := start; i < end; i++ {
		var marks []int
		if i < len(at) {
			marks = at[i]
		}
		s := Highlight(t, items[i], marks, t.Text)
		if i == current {
			s = t.Title.Render("[") + s + t.Title.Render("]")
		}
		pre := in
		if i == start {
			pre = lead
		}
		out = append(out, Truncate(t, t.Muted.Render(pre)+s, w))
	}
	if rest := len(items) - end + start; rest > 0 {
		out = append(out, Truncate(t, in+t.Faint.Render(fmt.Sprintf("+%d more", rest)), w))
	}
	return out
}
