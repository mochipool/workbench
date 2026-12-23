// Package theme is the look of the terminal UI: semantic tokens (text, muted,
// faint, accent, ok, warn, danger, info, the text a peer or the chain supplied,
// the selection, borders and badges) with three palettes, dark, light and mono,
// and a set of glyphs in a Unicode and an ASCII variant.
//
// A screen asks for a token, never for a colour: th.Warn.Render("..."), not a
// hex value. The palettes are chosen so that every text token reads at WCAG AA
// (4.5:1) on the backgrounds they assume (theme_test.go measures it), and so
// that nothing is said by colour alone: every state the UI shows is also a word
// or a glyph. Mono is a first-class theme, not a fallback: it uses no colour,
// only bold, faint and reverse video, and draws the same marks, so a terminal
// with no colour and no attributes still shows the cursor (`>`) and every state.
//
// The package holds no state of the program and asks the terminal nothing. The
// terminal's background is asked by the TUI once, when it starts (see Resolve
// and Choice.Ask); a package init never asks anything (ADR 0009, alternative 7).
//
// Text a command, a peer, the chain or a file supplied is cleaned by the caller
// before a style of this package is applied to it: a style is applied to cleaned
// text only.
package theme

import (
	"image/color"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
)

// Tone is the meaning a piece of the screen carries. It picks the colour of a
// badge or of a line; it is never the only way a meaning is shown.
type Tone int

// The tones.
const (
	Neutral Tone = iota
	Accent
	OK
	Warn
	Danger
	Info
)

// Names of the themes, as [tui] theme takes them.
const (
	Auto  = "auto"
	Dark  = "dark"
	Light = "light"
	Mono  = "mono"
)

// Pair is the colours of a badge: its text and its background.
type Pair struct{ Fg, Bg color.Color }

// Palette is the 24-bit colours of a theme, one per token, and the terminal
// backgrounds they were chosen for. A terminal with fewer colours gets them
// downsampled by the renderer (256 colours), or the ANSI colours of ANSI (16).
type Palette struct {
	Name string
	Dark bool
	// Backgrounds are the terminal backgrounds the colours must read on: the
	// contrast test measures every text token against each of them.
	Backgrounds []color.Color

	Text, Muted, Faint      color.Color
	Accent, OK, Warn        color.Color
	Danger, Info, Peer      color.Color
	SelectionFg, Selection  color.Color // the row the cursor is on
	Border                  color.Color // decoration only: nothing is said by a border
	Badges                  map[Tone]Pair
	ansiAccent, ansiWarn    color.Color // the 16-colour stand-ins
	ansiOK, ansiDanger      color.Color
	ansiInfo, ansiPeer      color.Color
	ansiBadgeFg, ansiBorder color.Color
}

func hex(s string) color.Color { return lipgloss.Color(s) }

// DarkPalette is for a dark terminal background.
func DarkPalette() Palette {
	return Palette{
		Name: Dark, Dark: true,
		Backgrounds: []color.Color{hex("#000000"), hex("#1e1e1e"), hex("#282c34")},
		Text:        hex("#e6e6e6"), Muted: hex("#b8bfcc"), Faint: hex("#9099a8"),
		Accent: hex("#7aa2f7"), OK: hex("#9ece6a"), Warn: hex("#e0af68"),
		Danger: hex("#f7768e"), Info: hex("#7dcfff"), Peer: hex("#c3a6ff"),
		SelectionFg: hex("#ffffff"), Selection: hex("#24344f"), Border: hex("#565f89"),
		Badges: map[Tone]Pair{
			Neutral: {hex("#d8dee9"), hex("#3b4252")},
			Accent:  {hex("#1a1b26"), hex("#7aa2f7")},
			OK:      {hex("#1a1b26"), hex("#9ece6a")},
			Warn:    {hex("#1a1b26"), hex("#e0af68")},
			Danger:  {hex("#1a1b26"), hex("#f7768e")},
			Info:    {hex("#dfe6ee"), hex("#34495e")},
		},
		ansiAccent: lipgloss.BrightBlue, ansiWarn: lipgloss.BrightYellow, ansiOK: lipgloss.BrightGreen,
		ansiDanger: lipgloss.BrightRed, ansiInfo: lipgloss.BrightCyan, ansiPeer: lipgloss.BrightMagenta,
		ansiBadgeFg: lipgloss.Black, ansiBorder: lipgloss.BrightBlack,
	}
}

// LightPalette is for a light terminal background.
func LightPalette() Palette {
	return Palette{
		Name: Light, Dark: false,
		Backgrounds: []color.Color{hex("#ffffff"), hex("#f6f8fa")},
		Text:        hex("#1f2328"), Muted: hex("#424a53"), Faint: hex("#59636e"),
		Accent: hex("#0550ae"), OK: hex("#1a7f37"), Warn: hex("#8a5c00"),
		Danger: hex("#cf222e"), Info: hex("#0969da"), Peer: hex("#8250df"),
		SelectionFg: hex("#1f2328"), Selection: hex("#ddf4ff"), Border: hex("#afb8c1"),
		Badges: map[Tone]Pair{
			Neutral: {hex("#424a53"), hex("#eaeef2")},
			Accent:  {hex("#ffffff"), hex("#0550ae")},
			OK:      {hex("#116329"), hex("#dafbe1")},
			Warn:    {hex("#1f2328"), hex("#f5c451")},
			Danger:  {hex("#ffffff"), hex("#cf222e")},
			Info:    {hex("#0550ae"), hex("#ddf4ff")},
		},
		ansiAccent: lipgloss.Blue, ansiWarn: lipgloss.Magenta, ansiOK: lipgloss.Green,
		ansiDanger: lipgloss.Red, ansiInfo: lipgloss.Blue, ansiPeer: lipgloss.Magenta,
		ansiBadgeFg: lipgloss.White, ansiBorder: lipgloss.BrightBlack,
	}
}

// Theme is a palette made into styles for one colour profile, with its glyphs.
// The zero value is not usable; see New.
type Theme struct {
	// Name is the theme drawn: dark, light or mono (a colour theme on a terminal
	// without colours is drawn as mono).
	Name string
	// Dark: the theme is for a dark background (mono says true).
	Dark   bool
	Glyphs Glyphs
	// Motion: a spinner turns; off, a static mark stands for it.
	Motion bool
	// Bracketed: badges are drawn in brackets, because they have no background.
	Bracketed bool

	Text, Muted, Faint lipgloss.Style
	// Title is a heading; Brand the program's name in the header.
	Title, Brand     lipgloss.Style
	Accent, OK, Warn lipgloss.Style
	Danger, Info     lipgloss.Style
	// Peer is text a peer or the chain supplied, behind its own marker.
	Peer lipgloss.Style
	// Prompt is a command's question; Notice what the program says about a key
	// (a refusal, a hint).
	Prompt, Notice lipgloss.Style
	// Selected is the row the cursor is on; Bar the mark in front of it.
	Selected, Bar lipgloss.Style
	// Match is a matched character in a search result.
	Match lipgloss.Style
	// Key is a key in the help; Border the lines of a panel; Dim what lies under
	// a dialog.
	Key, Border, Dim lipgloss.Style
	// TabActive and TabIdle are the places of the tab bar.
	TabActive, TabIdle lipgloss.Style

	badges map[Tone]lipgloss.Style
	tones  map[Tone]lipgloss.Style
}

// Badge is the style of a badge of the tone.
func (t Theme) Badge(tone Tone) lipgloss.Style { return t.badges[tone] }

// Tone is the text style of the tone.
func (t Theme) Tone(tone Tone) lipgloss.Style { return t.tones[tone] }

// New makes the theme called name (dark, light or mono; anything else is dark)
// for the colour profile p, with ASCII or Unicode glyphs and with or without
// motion. A profile without colours (Ascii, NoTTY) gives mono whatever name says.
func New(name string, p colorprofile.Profile, ascii, motion bool) Theme {
	g := UnicodeGlyphs()
	if ascii {
		g = ASCIIGlyphs()
	}
	if !motion {
		g.Spinner = nil
	}
	if name == Mono || p == colorprofile.Ascii || p == colorprofile.NoTTY {
		return mono(g, motion)
	}
	pal := DarkPalette()
	if name == Light {
		pal = LightPalette()
	}
	return colour(pal, p, g, motion)
}

// mono is the theme without colour: bold, faint and reverse video, as the TUI
// has always drawn.
func mono(g Glyphs, motion bool) Theme {
	// the marks a terminal without attributes reads: the cursor is `>`, a group `>`
	g.Cursor, g.Group = ">", ">"
	plain := lipgloss.NewStyle()
	bold := plain.Bold(true)
	t := Theme{
		Name: Mono, Dark: true, Glyphs: g, Motion: motion, Bracketed: true,
		Text: plain, Muted: plain, Faint: plain.Faint(true),
		Title: bold, Brand: bold,
		Accent: bold, OK: plain, Warn: bold, Danger: bold, Info: plain, Peer: plain,
		Prompt: bold, Notice: bold,
		Selected: plain.Reverse(true), Bar: plain,
		Match: bold.Underline(true), Key: bold, Border: plain.Faint(true), Dim: plain.Faint(true),
		TabActive: plain.Reverse(true), TabIdle: plain,
	}
	t.badges = map[Tone]lipgloss.Style{
		Neutral: plain, Accent: bold, OK: bold, Info: plain,
		Warn: bold.Reverse(true), Danger: bold.Reverse(true),
	}
	t.tones = map[Tone]lipgloss.Style{Neutral: plain, Accent: bold, OK: plain, Warn: bold, Danger: bold, Info: plain}
	return t
}

func colour(pal Palette, p colorprofile.Profile, g Glyphs, motion bool) Theme {
	fg := func(c color.Color) lipgloss.Style { return lipgloss.NewStyle().Foreground(c) }
	text, muted := fg(pal.Text), fg(pal.Muted)
	faint := fg(pal.Faint)
	accent, ok, warn, danger, info, peer := fg(pal.Accent), fg(pal.OK), fg(pal.Warn), fg(pal.Danger), fg(pal.Info), fg(pal.Peer)
	border := fg(pal.Border)
	selected := lipgloss.NewStyle().Foreground(pal.SelectionFg).Background(pal.Selection).Bold(true)
	badge := func(tone Tone) lipgloss.Style {
		b := pal.Badges[tone]
		return lipgloss.NewStyle().Foreground(b.Fg).Background(b.Bg).Bold(tone != Neutral && tone != Info)
	}
	tabActive := lipgloss.NewStyle().Foreground(pal.Badges[Accent].Fg).Background(pal.Badges[Accent].Bg).Bold(true)
	if p == colorprofile.ANSI {
		// Sixteen colours are the terminal's own, and their contrast is not
		// known: the text keeps the terminal's colour, a faint line its
		// attribute, the selection reverse video, and colour is kept for the
		// tones, where a word says the same.
		text, muted, faint = lipgloss.NewStyle(), lipgloss.NewStyle(), lipgloss.NewStyle().Faint(true)
		accent, ok, warn = fg(pal.ansiAccent), fg(pal.ansiOK), fg(pal.ansiWarn).Bold(true)
		danger, info, peer = fg(pal.ansiDanger).Bold(true), fg(pal.ansiInfo), fg(pal.ansiPeer)
		border = fg(pal.ansiBorder)
		selected = lipgloss.NewStyle().Reverse(true).Bold(true)
		tabActive = lipgloss.NewStyle().Reverse(true).Bold(true)
		ansiBg := map[Tone]color.Color{Accent: pal.ansiAccent, OK: pal.ansiOK, Warn: pal.ansiWarn, Danger: pal.ansiDanger}
		badge = func(tone Tone) lipgloss.Style {
			bg, has := ansiBg[tone]
			if !has {
				return lipgloss.NewStyle().Reverse(true)
			}
			return lipgloss.NewStyle().Foreground(pal.ansiBadgeFg).Background(bg).Bold(true)
		}
	}
	t := Theme{
		Name: pal.Name, Dark: pal.Dark, Glyphs: g, Motion: motion,
		Text: text, Muted: muted, Faint: faint,
		Title: text.Bold(true), Brand: accent.Bold(true),
		Accent: accent, OK: ok, Warn: warn, Danger: danger, Info: info, Peer: peer,
		Prompt: text.Bold(true), Notice: warn.Bold(true),
		Selected: selected, Bar: accent.Bold(true),
		Match: accent.Bold(true).Underline(true), Key: accent.Bold(true), Border: border, Dim: faint,
		TabActive: tabActive, TabIdle: muted,
	}
	t.badges = map[Tone]lipgloss.Style{}
	for _, tone := range []Tone{Neutral, Accent, OK, Warn, Danger, Info} {
		t.badges[tone] = badge(tone)
	}
	t.tones = map[Tone]lipgloss.Style{Neutral: text, Accent: accent, OK: ok, Warn: warn.Bold(true), Danger: danger.Bold(true), Info: info}
	return t
}
