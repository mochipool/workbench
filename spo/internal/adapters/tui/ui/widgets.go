package ui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
)

// Pill is a short word on a badge of the tone: " ON " on a colour, or "[ON]"
// where the theme has no colour. The word is always drawn.
func Pill(t theme.Theme, text string, tone theme.Tone) string {
	if t.Bracketed {
		return t.Badge(tone).Render("[" + text + "]")
	}
	return t.Badge(tone).Render(" " + text + " ")
}

// NetworkTone is the tone of a network's badge: the warning tone for mainnet,
// where transactions move real funds, and a calm one for every other network.
func NetworkTone(network string) theme.Tone {
	if strings.EqualFold(strings.TrimSpace(network), "mainnet") {
		return theme.Warn
	}
	return theme.Info
}

// NetworkBadge is the badge of the header that names the network. Mainnet is in
// capitals on the warning tone, so that it cannot be taken for a test network
// on any theme; the name is always there and the colour is extra.
func NetworkBadge(t theme.Theme, network string) string {
	if network == "" {
		return ""
	}
	tone := NetworkTone(network)
	if tone == theme.Warn {
		network = strings.ToUpper(network)
	}
	return Pill(t, network, tone)
}

// Count is a number beside a tab, with the tone of what it counts.
type Count struct {
	Text string
	Tone theme.Tone
}

// Tab is one place of the tab bar.
type Tab struct {
	Key    string // the key that leads there
	Label  string
	Counts []Count
	// Mark is drawn after the label: a spinner frame, a word.
	Mark   string
	Active bool
}

// Tabs draws the tab bar in w columns. When the labels do not fit, those of the
// places not shown are dropped first, then all of them; the keys and the counts
// stay.
func Tabs(t theme.Theme, tabs []Tab, w int) string {
	draw := func(labels int) string { // 2: all, 1: the active one, 0: none
		var parts []string
		for _, tb := range tabs {
			name := tb.Key
			if labels == 2 || labels == 1 && tb.Active {
				name += " " + tb.Label
			}
			if tb.Mark != "" {
				name += " " + tb.Mark
			}
			s := t.TabIdle.Render(name)
			switch {
			case tb.Active && t.Bracketed:
				// without colour, and without attributes, the brackets say it
				s = t.TabActive.Render("[" + name + "]")
			case tb.Active:
				s = t.TabActive.Render(" " + name + " ")
			}
			for _, c := range tb.Counts {
				s += " " + Pill(t, c.Text, c.Tone)
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, "  ")
	}
	for _, labels := range []int{2, 1, 0} {
		if s := draw(labels); Width(s) <= w {
			return s
		}
	}
	return Truncate(t, draw(0), w)
}

// Banner is a notice of the tone: its mark, then the text wrapped to w columns,
// further rows set in under the text.
func Banner(t theme.Theme, tone theme.Tone, text string, w int) []string {
	mark := t.Glyphs.Mark(tone)
	in := Width(mark) + 1
	style := t.Tone(tone)
	var out []string
	for i, l := range Wrap(text, max(w-in, 1)) {
		lead := strings.Repeat(" ", in)
		if i == 0 {
			lead = style.Render(mark) + " "
		}
		out = append(out, lead+style.Render(l))
	}
	return out
}

// ListRow is a row of a list in w columns. The row the cursor is on carries the
// cursor mark as well as the selection style, so a terminal without attributes
// still shows it; the others are set in by as much.
func ListRow(t theme.Theme, text string, selected bool, w int) string {
	if !selected {
		return Truncate(t, "  "+text, w)
	}
	if t.Bracketed {
		// mono: exactly the mark and reverse video
		return t.Selected.Render(Truncate(t, t.Glyphs.Cursor+" "+text, w))
	}
	inner := max(w-1, 1)
	return t.Bar.Render(t.Glyphs.Cursor) + t.Selected.Render(Fit(t, " "+ansi.Strip(text), inner))
}

// KV is a row of a two-column block.
type KV struct{ Key, Value string }

// KeyValue draws rows as two columns in w columns: the keys muted, as wide as the
// widest (at most a third of w), the values wrapped beside them.
func KeyValue(t theme.Theme, rows []KV, w int) []string {
	kw := 0
	for _, r := range rows {
		kw = max(kw, Width(r.Key))
	}
	kw = min(kw, max(w/3, 1))
	var out []string
	for _, r := range rows {
		vals := Wrap(r.Value, max(w-kw-2, 1))
		if len(vals) == 0 {
			vals = []string{""}
		}
		for i, v := range vals {
			k := ""
			if i == 0 {
				k = Truncate(t, r.Key, kw)
			}
			out = append(out, t.Muted.Render(Pad(k, kw))+"  "+t.Text.Render(v))
		}
	}
	return out
}

// Panel is body in a border of w columns, with the title in the top border.
// Rows of the body are cut to fit.
func Panel(t theme.Theme, title string, body []string, w int) []string {
	b := t.Glyphs.Border
	w = max(w, 6)
	inner := w - 4
	edge := func(s string) string { return t.Border.Render(s) }
	top := b.TopLeft + b.Top
	room := w - 3 // between the corners, after the first line
	label := ""
	if title != "" {
		label = " " + Truncate(t, title, max(room-2, 1)) + " "
	}
	fill := max(room-Width(label), 0)
	out := []string{edge(top) + t.Title.Render(label) + edge(strings.Repeat(b.Top, fill)+b.TopRight)}
	for _, l := range body {
		out = append(out, edge(b.Left)+" "+Fit(t, l, inner)+" "+edge(b.Right))
	}
	out = append(out, edge(b.BottomLeft+strings.Repeat(b.Bottom, w-2)+b.BottomRight))
	return out
}

// Overlay lays box over the middle of under, a screen of w by h, and draws under
// dimmed, its own styles dropped, so that the box is what is read. It returns h
// rows. The box is cut to the screen.
func Overlay(t theme.Theme, under, box []string, w, h int) []string {
	bg := make([]string, h)
	for i := range bg {
		l := ""
		if i < len(under) {
			l = ansi.Strip(under[i])
		}
		bg[i] = t.Dim.Render(Fit(t, l, w))
	}
	bw := 0
	for _, l := range box {
		bw = max(bw, Width(l))
	}
	bw = min(bw, w)
	if len(box) > h {
		box = box[:h]
	}
	x, y := max((w-bw)/2, 0), max((h-len(box))/2, 0)
	fg := make([]string, len(box))
	for i, l := range box {
		fg[i] = Truncate(t, l, bw)
	}
	c := lipgloss.NewCompositor(
		lipgloss.NewLayer(strings.Join(bg, "\n")),
		lipgloss.NewLayer(strings.Join(fg, "\n")).X(x).Y(y).Z(1),
	)
	out := strings.Split(c.Render(), "\n")
	for len(out) < h {
		out = append(out, "")
	}
	return out[:h]
}

// Dialog is a panel of the given title and body, as wide as its content and at
// most w columns, to lay over a screen with Overlay.
func Dialog(t theme.Theme, title string, body []string, w int) []string {
	need := Width(title) + 6
	for _, l := range body {
		need = max(need, Width(l)+4)
	}
	return Panel(t, title, body, min(need, w))
}

// Scrollbar is a column of rows glyphs for a view of rows lines from top of
// total: the thumb where the view is. With everything in view it is blank.
func Scrollbar(t theme.Theme, rows, total, top int) []string {
	out := make([]string, max(rows, 0))
	if total <= rows || rows < 1 {
		for i := range out {
			out[i] = " "
		}
		return out
	}
	size := max(rows*rows/total, 1)
	start := min(top*rows/total, rows-size)
	if top+rows >= total {
		start = rows - size
	}
	for i := range out {
		if i >= start && i < start+size {
			out[i] = t.Accent.Render(t.Glyphs.ScrollThumb)
		} else {
			out[i] = t.Border.Render(t.Glyphs.ScrollTrack)
		}
	}
	return out
}

// Position says which rows of how many are in view: "rows 21-40 of 107".
func Position(top, shown, total int) string {
	if total == 0 {
		return "nothing"
	}
	return fmt.Sprintf("rows %d-%d of %d", top+1, top+shown, total)
}

// Empty is what a list with nothing in it shows: what it would hold, and how to
// get something there, set in and wrapped to w columns.
func Empty(t theme.Theme, title, hint string, w int) []string {
	out := []string{""}
	for _, l := range Wrap(title, max(w-2, 1)) {
		out = append(out, "  "+t.Muted.Render(l))
	}
	if hint != "" {
		for _, l := range Wrap(hint, max(w-2, 1)) {
			out = append(out, "  "+t.Faint.Render(l))
		}
	}
	return out
}

// Hint is a key and what it does, for the line of keys.
type Hint struct{ Key, Desc string }

// KeyHelp draws hints in w columns, whole ones only: what does not fit is left
// out, with the ellipsis when there is room for it. A note comes first.
func KeyHelp(t theme.Theme, note string, hints []Hint, w int) string {
	if t.Bracketed {
		return plainKeyHelp(t, note, hints, w)
	}
	sep := t.Faint.Render(t.Glyphs.Sep)
	var b strings.Builder
	used := 0
	if note != "" {
		n := Truncate(t, note, w)
		b.WriteString(t.Notice.Render(n))
		used = Width(n)
	}
	for _, h := range hints {
		item := t.Key.Render(h.Key) + " " + t.Faint.Render(h.Desc)
		iw := Width(h.Key) + 1 + Width(h.Desc)
		if h.Key == "" {
			item, iw = t.Faint.Render(h.Desc), Width(h.Desc)
		}
		gap := 0
		if used > 0 {
			gap = Width(t.Glyphs.Sep)
		}
		if used+gap+iw > w {
			if used > 0 && used+1+Width(t.Glyphs.Ellipsis) <= w {
				b.WriteString(t.Faint.Render(" " + t.Glyphs.Ellipsis))
			}
			break
		}
		if used > 0 {
			b.WriteString(sep)
		}
		b.WriteString(item)
		used += gap + iw
	}
	return Truncate(t, b.String(), w)
}

// Breadcrumb draws the levels of a place, the last one as the title, in w
// columns; when they do not fit the first ones go.
func Breadcrumb(t theme.Theme, parts []string, w int) string {
	if len(parts) == 0 {
		return ""
	}
	for start := 0; start < len(parts); start++ {
		var segs []string
		if start > 0 {
			segs = append(segs, t.Muted.Render(t.Glyphs.Ellipsis))
		}
		for i := start; i < len(parts); i++ {
			if i == len(parts)-1 {
				segs = append(segs, t.Title.Render(parts[i]))
			} else {
				segs = append(segs, t.Muted.Render(parts[i]))
			}
		}
		if s := strings.Join(segs, t.Faint.Render(t.Glyphs.Crumb)); Width(s) <= w || start == len(parts)-1 {
			return Truncate(t, s, w)
		}
	}
	return ""
}

// plainKeyHelp is KeyHelp for a terminal without colour: one faint run, as a
// terminal that shows no attributes reads it, the note first in bold.
func plainKeyHelp(t theme.Theme, note string, hints []Hint, w int) string {
	var items []string
	used := 0
	if note != "" {
		note = Truncate(t, note, w)
		used = Width(note)
	}
	for _, h := range hints {
		item := h.Key + " " + h.Desc
		if h.Key == "" {
			item = h.Desc
		}
		gap := 0
		if used > 0 {
			gap = Width(t.Glyphs.Sep)
		}
		if used+gap+Width(item) > w {
			if used > 0 && used+1+Width(t.Glyphs.Ellipsis) <= w {
				items = append(items, t.Glyphs.Ellipsis)
			}
			break
		}
		items = append(items, item)
		used += gap + Width(item)
	}
	rest := ""
	for i, it := range items {
		switch {
		case it == t.Glyphs.Ellipsis && i == len(items)-1:
			rest += " " + it
		case i > 0 || note != "":
			rest += t.Glyphs.Sep + it
		default:
			rest += it
		}
	}
	out := ""
	if note != "" {
		out = t.Notice.Render(note)
	}
	if rest != "" {
		out += t.Faint.Render(rest)
	}
	return out
}
