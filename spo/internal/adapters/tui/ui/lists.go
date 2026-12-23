package ui

import (
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
)

// The pieces of a list screen: columns with a heading row, a split of a list and
// its preview, a scroll bar beside the rows and the place of the cursor in words.

// Col is a column of a list: its heading and its width in terminal columns. The
// last column takes what is left when its width is 0.
type Col struct {
	Title string
	Width int
}

// gap is the space between two columns.
const gap = "  "

// Cells lays the cells of one row out in the columns, in w columns: each cell cut
// with the ellipsis to its column and filled with spaces, never wrapped. A cell is
// drawn as it is given, so it is cleaned (and styled) by the caller. Cells beyond
// the columns are dropped; a missing cell is empty.
func Cells(t theme.Theme, cols []Col, cells []string, w int) string {
	var b strings.Builder
	used := 0
	for i, c := range cols {
		if i > 0 {
			if used+len(gap) >= w {
				break
			}
			b.WriteString(gap)
			used += len(gap)
		}
		cell := ""
		if i < len(cells) {
			cell = cells[i]
		}
		cw := w - used
		if c.Width > 0 {
			cw = min(c.Width, cw)
		}
		if cw <= 0 {
			break
		}
		if i == len(cols)-1 { // the last one is not filled
			b.WriteString(Truncate(t, cell, cw))
			break
		}
		b.WriteString(Fit(t, cell, cw))
		used += cw
	}
	return Truncate(t, strings.TrimRight(b.String(), " "), w)
}

// Header is the row of the headings of the columns in the muted token, set in as
// far as ListRow sets in a row, so that each heading stands over its column.
func Header(t theme.Theme, cols []Col, w int) string {
	cells := make([]string, len(cols))
	for i, c := range cols {
		cells[i] = c.Title
	}
	return t.Muted.Render(Truncate(t, "  "+Cells(t, cols, cells, max(w-2, 1)), w))
}

// Split lays two blocks side by side in w columns: left in lw columns, then two
// spaces, then right in the rest. It returns as many rows as the taller block.
func Split(t theme.Theme, left, right []string, lw, w int) []string {
	rw := max(w-lw-len(gap), 0)
	n := max(len(left), len(right))
	out := make([]string, n)
	for i := range n {
		l, r := "", ""
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		out[i] = Fit(t, l, lw) + gap + Truncate(t, r, rw)
	}
	return out
}

// Scrolled puts a scroll bar in the last of w columns beside rows, the rows in
// view from top of total, each row cut to the columns before it. With every row
// in view the rows are given back cut to w and nothing is drawn beside them.
func Scrolled(t theme.Theme, rows []string, total, top, w int) []string {
	out := make([]string, len(rows))
	if total <= len(rows) {
		for i, r := range rows {
			out[i] = Truncate(t, r, w)
		}
		return out
	}
	bar := Scrollbar(t, len(rows), total, top)
	for i, r := range rows {
		out[i] = Fit(t, r, max(w-1, 0)) + bar[i]
	}
	return out
}

// Of says where the cursor is in a list, in words: "3 of 12", "none" for an
// empty one.
func Of(cur, total int) string {
	if total == 0 {
		return "none"
	}
	return fmt.Sprintf("%d of %d", cur+1, total)
}
