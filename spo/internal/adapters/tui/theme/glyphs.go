package theme

import "charm.land/lipgloss/v2"

// Glyphs are the marks the UI draws besides words. Each has a Unicode and an
// ASCII form; the ASCII set is for a terminal whose locale is not UTF-8 (or
// [tui] glyphs = "ascii"). A glyph never stands alone for a state: a word is
// always beside it.
type Glyphs struct {
	ASCII bool
	// Cursor marks the row the cursor is on, as well as its style.
	Cursor string
	// Group follows a menu entry that opens a group of commands.
	Group string
	// Crumb separates the levels of a breadcrumb; Sep the facts of a line.
	Crumb, Sep string
	// Ellipsis ends a text that was cut.
	Ellipsis string
	// The marks of the tones, in front of a banner.
	OK, Warn, Danger, Info string
	// Busy stands for the spinner when motion is off; Spinner is its frames
	// (nil when motion is off).
	Busy    string
	Spinner []string
	// Rule draws a horizontal line; ScrollThumb and ScrollTrack a scroll bar.
	Rule, ScrollThumb, ScrollTrack string
	// Lock is drawn on the locked screen.
	Lock string
	// Border is the line set of a panel.
	Border lipgloss.Border
}

// UnicodeGlyphs is the set for a UTF-8 terminal. Every glyph is one column wide.
func UnicodeGlyphs() Glyphs {
	return Glyphs{
		Cursor: "┃", Group: "›", Crumb: " › ", Sep: " · ", Ellipsis: "…",
		OK: "✓", Warn: "▲", Danger: "✗", Info: "i",
		Busy: "…", Spinner: []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"},
		Rule: "─", ScrollThumb: "┃", ScrollTrack: "│", Lock: "■",
		Border: lipgloss.RoundedBorder(),
	}
}

// ASCIIGlyphs is the set for any terminal: printable ASCII only.
func ASCIIGlyphs() Glyphs {
	return Glyphs{
		ASCII:  true,
		Cursor: ">", Group: ">", Crumb: " > ", Sep: " | ", Ellipsis: "...",
		OK: "+", Warn: "!", Danger: "!!", Info: "i",
		Busy: "*", Spinner: []string{"|", "/", "-", "\\"},
		Rule: "-", ScrollThumb: "#", ScrollTrack: "|", Lock: "#",
		Border: lipgloss.ASCIIBorder(),
	}
}

// Mark is the glyph of a tone.
func (g Glyphs) Mark(tone Tone) string {
	switch tone {
	case OK:
		return g.OK
	case Warn:
		return g.Warn
	case Danger:
		return g.Danger
	}
	return g.Info
}
