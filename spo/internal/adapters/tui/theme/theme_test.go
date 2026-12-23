package theme

import (
	"image/color"
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"
)

func env(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

// The look is decided in this order: NO_COLOR, then [tui] theme, then the
// terminal's answer (auto, dark without one). Glyphs follow the locale, motion
// the setting.
//
// spec: SPO-Xmail-IF-700
func TestResolve(t *testing.T) {
	for _, c := range []struct {
		name   string
		s      Settings
		env    func(string) string
		theme  string
		ask    bool
		ascii  bool
		motion bool
	}{
		{"defaults, UTF-8", Settings{}, env("LANG", "en_GB.UTF-8"), Dark, true, false, true},
		{"auto said", Settings{Theme: "auto"}, env("LANG", "C.UTF-8"), Dark, true, false, true},
		{"no locale is ASCII", Settings{}, env(), Dark, true, true, true},
		{"C locale is ASCII", Settings{}, env("LANG", "C"), Dark, true, true, true},
		{"LC_ALL wins over LANG", Settings{}, env("LC_ALL", "C", "LANG", "en_US.UTF-8"), Dark, true, true, true},
		{"LC_CTYPE before LANG", Settings{}, env("LC_CTYPE", "de_DE.utf8", "LANG", "C"), Dark, true, false, true},
		{"light", Settings{Theme: "light"}, env("LANG", "C.UTF-8"), Light, false, false, true},
		{"dark", Settings{Theme: "dark"}, env("LANG", "C.UTF-8"), Dark, false, false, true},
		{"mono", Settings{Theme: "mono"}, env("LANG", "C.UTF-8"), Mono, false, false, true},
		{"NO_COLOR beats the setting", Settings{Theme: "light"}, env("NO_COLOR", "1", "LANG", "C.UTF-8"), Mono, false, false, true},
		{"NO_COLOR beats auto: nothing is asked", Settings{}, env("NO_COLOR", "yes"), Mono, false, true, true},
		{"an empty NO_COLOR is not set", Settings{Theme: "light"}, env("NO_COLOR", ""), Light, false, true, true},
		{"glyphs forced unicode", Settings{Glyphs: "unicode"}, env("LANG", "C"), Dark, true, false, true},
		{"glyphs forced ascii", Settings{Glyphs: "ascii"}, env("LANG", "C.UTF-8"), Dark, true, true, true},
		{"motion off", Settings{Motion: "off"}, env("LANG", "C.UTF-8"), Dark, true, false, false},
		{"motion on", Settings{Motion: "on"}, env("LANG", "C.UTF-8"), Dark, true, false, true},
	} {
		got := Resolve(c.s, c.env)
		if got.Theme != c.theme || got.Ask != c.ask || got.ASCII != c.ascii || got.Motion != c.motion {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	if ForBackground(true) != Dark || ForBackground(false) != Light {
		t.Error("ForBackground")
	}
}

// Every text token reads at WCAG AA (4.5:1) on each background its palette
// assumes, and so does the text of every badge on the badge and the selected row
// on the selection.
//
// spec: SPO-Xmail-SEC-701
func TestContrastOfEveryTextToken(t *testing.T) {
	const aa = 4.5
	for _, p := range []Palette{DarkPalette(), LightPalette()} {
		tokens := map[string]color.Color{"text": p.Text, "muted": p.Muted, "faint": p.Faint, "accent": p.Accent,
			"ok": p.OK, "warn": p.Warn, "danger": p.Danger, "info": p.Info, "peer": p.Peer}
		for _, bg := range p.Backgrounds {
			for name, c := range tokens {
				if r := Contrast(c, bg); r < aa {
					t.Errorf("%s: %s on %v is %.2f:1", p.Name, name, bg, r)
				}
			}
		}
		for tone, b := range p.Badges {
			if r := Contrast(b.Fg, b.Bg); r < aa {
				t.Errorf("%s: badge %d is %.2f:1", p.Name, tone, r)
			}
		}
		if r := Contrast(p.SelectionFg, p.Selection); r < aa {
			t.Errorf("%s: the selected row is %.2f:1", p.Name, r)
		}
		for name, c := range map[string]color.Color{"text": p.Text, "accent": p.Accent} {
			if r := Contrast(c, p.Selection); r < aa {
				t.Errorf("%s: %s on the selection is %.2f:1", p.Name, name, r)
			}
		}
		// the warning badge (mainnet) must not look like the calm one (a test network)
		if p.Badges[Warn].Bg == p.Badges[Info].Bg || p.Badges[Warn].Bg == p.Badges[Neutral].Bg {
			t.Errorf("%s: the warning badge has the background of a calm one", p.Name)
		}
	}
	// the measure itself
	if r := Contrast(color.Black, color.White); r < 20.99 || r > 21.01 {
		t.Errorf("black on white is %.2f", r)
	}
	if r := Contrast(color.White, color.White); r != 1 {
		t.Errorf("white on white is %.2f", r)
	}
}

// Mono draws no colour at all, and a colour theme on a terminal without colours
// is mono; the 16-colour theme uses the terminal's own colours and reverse video
// for the selection.
//
// spec: SPO-Xmail-IF-700, SPO-Xmail-SEC-701
func TestNewForEachProfile(t *testing.T) {
	for _, name := range []string{Dark, Light, Mono} {
		for _, p := range []colorprofile.Profile{colorprofile.NoTTY, colorprofile.Ascii} {
			th := New(name, p, false, true)
			if th.Name != Mono || !th.Bracketed {
				t.Errorf("%s on %v is %s", name, p, th.Name)
			}
		}
	}
	m := New(Mono, colorprofile.TrueColor, true, true)
	for _, s := range []string{m.Text.Render("x"), m.Warn.Render("x"), m.Selected.Render("x"), m.Peer.Render("x"), m.Badge(Warn).Render("x")} {
		if strings.Contains(s, "38;") || strings.Contains(s, "48;") {
			t.Errorf("mono draws a colour: %q", s)
		}
	}
	if got := m.Selected.Render("x"); got != "\x1b[7mx\x1b[m" {
		t.Errorf("mono selection is not reverse video: %q", got)
	}
	d := New(Dark, colorprofile.TrueColor, false, true)
	if s := d.Badge(Warn).Render("MAINNET"); !strings.Contains(s, "48;2;") {
		t.Errorf("the dark warning badge has no background: %q", s)
	}
	a := New(Dark, colorprofile.ANSI, false, true)
	if s := a.Selected.Render("x"); !strings.Contains(s, "7") || strings.Contains(s, "48;2") {
		t.Errorf("16 colours: the selection is %q", s)
	}
	if s := a.Warn.Render("x"); strings.Contains(s, "38;2") {
		t.Errorf("16 colours use a 24-bit colour: %q", s)
	}
	// motion off: no spinner frames
	if New(Dark, colorprofile.TrueColor, false, false).Glyphs.Spinner != nil {
		t.Error("motion off keeps the spinner")
	}
}

// The ASCII glyphs are printable ASCII; every Unicode glyph is one column.
//
// spec: SPO-Xmail-IF-700
func TestGlyphs(t *testing.T) {
	for _, g := range []Glyphs{ASCIIGlyphs(), UnicodeGlyphs()} {
		all := []string{g.Cursor, g.Group, g.Crumb, g.Sep, g.Ellipsis, g.OK, g.Warn, g.Danger, g.Info, g.Busy, g.Rule, g.ScrollThumb, g.ScrollTrack, g.Lock}
		all = append(all, g.Spinner...)
		all = append(all, g.Border.Top, g.Border.Left, g.Border.TopLeft, g.Border.BottomRight)
		for _, s := range all {
			if s == "" {
				t.Errorf("an empty glyph in %+v", g)
			}
			if g.ASCII {
				for _, r := range s {
					if r < 0x20 || r > 0x7e {
						t.Errorf("%q is not printable ASCII", s)
					}
				}
			}
		}
		for _, s := range []string{g.Cursor, g.Group, g.OK, g.Warn, g.Info, g.Busy, g.Rule, g.ScrollThumb, g.ScrollTrack} {
			if ansi.StringWidth(s) != 1 {
				t.Errorf("%q is %d columns", s, ansi.StringWidth(s))
			}
		}
		if g.Mark(Warn) != g.Warn || g.Mark(Danger) != g.Danger || g.Mark(OK) != g.OK || g.Mark(Info) != g.Info {
			t.Error("Mark")
		}
	}
}
