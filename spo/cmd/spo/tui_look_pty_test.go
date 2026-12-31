//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// terminalQueries are the sequences that ask a terminal something and wait for
// its answer: the background and foreground colours, the device attributes, a
// mode report, the cursor position, the version and the keyboard protocol.
var terminalQueries = []string{"\x1b]11;?", "\x1b]10;?", "\x1b[c", "\x1b[0c", "\x1b[>c", "$p", "\x1b[6n", "\x1b[>0q", "\x1b[?u"}

func queriesIn(b []byte) []string {
	var out []string
	for _, q := range terminalQueries {
		if strings.Contains(string(b), q) {
			out = append(out, strings.ReplaceAll(q, "\x1b", `\e`))
		}
	}
	return out
}

// Only the TUI asks the terminal its background, and only for the theme auto:
// spo version and a command of the CLI ask the terminal nothing, the TUI with a
// theme named in config.toml (or NO_COLOR) does not ask either, and the TUI with the
// default asks once.
//
// spec: SPO-Xmail-SEC-700
func TestPTYOnlyTheTUIAsksTheTerminal(t *testing.T) {
	empty := t.TempDir()
	for _, args := range [][]string{{"version"}, {"-C", empty, "lost"}} {
		p := startSpo(t, rows, cols, args...)
		p.exited()
		if q := queriesIn(p.bytes()); len(q) > 0 {
			t.Errorf("spo %s asked the terminal %v", strings.Join(args, " "), q)
		}
	}

	// the positive control: the check sees the question when there is one
	p := startTUI(t, empty, rows, cols)
	p.wait("Welcome")
	p.send("q")
	p.exited()
	if n := strings.Count(string(p.bytes()), "\x1b]11;?"); n != 1 {
		t.Errorf("the TUI with the theme auto asked the background %d times", n)
	}

	named := t.TempDir()
	if err := os.WriteFile(filepath.Join(named, "config.toml"), []byte("network = \"preview\"\nmode = \"offline\"\n\n[tui]\ntheme = \"dark\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p = startTUI(t, named, rows, cols)
	p.wait("up/down")
	p.send("q")
	p.exited()
	if strings.Contains(string(p.bytes()), "\x1b]11;?") {
		t.Error("the TUI asked the background of a terminal whose theme config.toml names")
	}

	t.Setenv("NO_COLOR", "1")
	p = startTUI(t, empty, rows, cols)
	p.wait("Welcome")
	p.send("q")
	p.exited()
	if strings.Contains(string(p.bytes()), "\x1b]11;?") {
		t.Error("the TUI asked the background with NO_COLOR set")
	}
}
