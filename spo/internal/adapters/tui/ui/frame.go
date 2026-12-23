package ui

import (
	"strings"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
)

// The smallest terminal a frame is laid out for. Below it a screen shows only a
// notice (see Notice).
const (
	MinWidth  = 40
	MinHeight = 10
	// RoomyHeight is the height from which a frame sets its body apart from the
	// tab bar and the status bar with a rule each.
	RoomyHeight = 30
	// WideWidth is the width from which a screen may show a detail pane beside
	// its list.
	WideWidth = 100
)

// BodyRows is how many rows the body of a frame of the given height has: all
// but the header, the tab bar, the status bar and the line of keys, and the two
// rules of a roomy frame. Whatever is laid out for the body (a command's output,
// the rows a review has shown) is measured with this.
func BodyRows(height int) int {
	if height >= RoomyHeight {
		return height - 6
	}
	return max(height-4, 3)
}

// ContentWidth is the columns a frame of the given width draws in: the last
// column stays empty, so that no terminal wraps a full row.
func ContentWidth(width int) int { return max(width-1, 4) }

// Frame is one screen: the header, the tab bar of the places, the body, the
// status bar and the line of keys. Each of the single rows is drawn as given,
// cut to the width; the body is cut or filled to BodyRows.
type Frame struct {
	Header string
	Tabs   string
	Body   []string
	Status string
	Keys   string
}

// Render draws the frame for a terminal of width by height. It returns height
// rows (BodyRows(height) of them the body), none wider than ContentWidth(width).
func (f Frame) Render(t theme.Theme, width, height int) string {
	w := ContentWidth(width)
	rows := make([]string, 0, height)
	rows = append(rows, Truncate(t, f.Header, w), Truncate(t, f.Tabs, w))
	roomy := height >= RoomyHeight
	if roomy {
		rows = append(rows, Rule(t, w))
	}
	n := BodyRows(height)
	for i := range n {
		line := ""
		if i < len(f.Body) {
			line = Truncate(t, f.Body[i], w)
		}
		rows = append(rows, line)
	}
	if roomy {
		rows = append(rows, Rule(t, w))
	}
	rows = append(rows, Truncate(t, f.Status, w), Truncate(t, f.Keys, w))
	return strings.Join(rows, "\n")
}

// Rule is a horizontal line of w columns in the border style.
func Rule(t theme.Theme, w int) string {
	return t.Border.Render(strings.Repeat(t.Glyphs.Rule, max(w, 0)))
}

// Notice is the screen of a terminal smaller than the frame needs: the text,
// wrapped, with the warning mark, and nothing else.
func Notice(t theme.Theme, text string, width int) string {
	return strings.Join(Banner(t, theme.Warn, text, max(width-1, 4)), "\n")
}
