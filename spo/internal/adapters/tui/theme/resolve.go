package theme

import "strings"

// Settings are the [tui] keys of config.toml that choose the look; "" is the
// default of each.
type Settings struct {
	Theme  string // auto (default), dark, light, mono
	Glyphs string // auto (default), unicode, ascii
	Motion string // on (default), off
}

// Choice is what the settings and the environment decide before the TUI draws.
type Choice struct {
	// Theme is dark, light or mono: what is drawn first.
	Theme string
	// Ask: the theme is auto, so the TUI asks the terminal for its background
	// once, when it starts, and draws light if the answer is a light colour. No
	// answer leaves Theme (dark).
	Ask    bool
	ASCII  bool
	Motion bool
	// Why says what chose the theme, for the reference and the tests.
	Why string
}

// Resolve decides the look. The order: NO_COLOR set (to anything but "") is
// mono; then [tui] theme; auto (and no setting) is dark until the terminal's
// answer says light. Glyphs auto are ASCII unless the locale (LC_ALL, else
// LC_CTYPE, else LANG) names UTF-8. Motion is on unless it is "off".
//
// It reads the environment through getenv and asks the terminal nothing.
func Resolve(s Settings, getenv func(string) string) Choice {
	c := Choice{Theme: Dark, Motion: s.Motion != "off"}
	switch {
	case getenv("NO_COLOR") != "":
		c.Theme, c.Why = Mono, "NO_COLOR"
	case s.Theme == Dark || s.Theme == Light || s.Theme == Mono:
		c.Theme, c.Why = s.Theme, "[tui] theme"
	default:
		c.Ask, c.Why = true, "auto"
	}
	switch s.Glyphs {
	case "unicode":
	case "ascii":
		c.ASCII = true
	default:
		c.ASCII = !UTF8Locale(getenv)
	}
	return c
}

// UTF8Locale reports whether the locale the environment names is UTF-8: the
// first of LC_ALL, LC_CTYPE and LANG that is set decides.
func UTF8Locale(getenv func(string) string) bool {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := getenv(k); v != "" {
			v = strings.ToLower(v)
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	return false
}

// ForBackground is the theme for an answer of the terminal: light for a light
// background, else dark.
func ForBackground(dark bool) string {
	if dark {
		return Dark
	}
	return Light
}
