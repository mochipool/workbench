//go:build linux

package main

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"tailscale.com/tstest/integration"
)

// `spo` with no arguments on a real terminal: it opens the TUI, a session is started
// from it over the real link, the peer comes online and writes, the message is read,
// a command runs beside the session, and quitting ends the session in order.
//
// spec: SPO-Xmail-IF-030, SPO-Xmail-IF-032, SPO-Xmail-INV-012
func TestPTYSessionInsideTheTUI(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole session on a pseudo-terminal")
	}
	derpRegion = integration.RunDERPAndSTUN(t, func(string, ...any) {}, "127.0.0.1").Regions[1]
	if derpRegion == nil {
		t.Fatal("no DERP region")
	}
	t.Cleanup(func() { derpRegion = nil })
	w := newPartyWorld(t, true)
	for _, d := range []string{w.r.dir, w.bob} {
		os.WriteFile(filepath.Join(d, "config.toml"), []byte("network = \"preview\"\nmode = \"online\"\n"), 0o600)
	}
	tmp := t.TempDir()
	cCard, bCard := filepath.Join(tmp, "c.card"), filepath.Join(tmp, "b.card")
	mustParty(t, w.r.dir, nil, nil, "party", "card", "export", cCard, "--for", "bob")
	mustParty(t, w.bob, nil, nil, "party", "card", "export", bCard, "--for", "coord")
	mustParty(t, w.r.dir, nil, nil, "party", "card", "import", bCard)
	mustParty(t, w.bob, nil, nil, "party", "card", "import", cCard)
	mustParty(t, w.bob, nil, nil, "message", "coord", "relay two is ready")

	p := startSpo(t, rows, cols, "-C", w.r.dir)
	p.wait("session off")
	p.send("/") // the session with an option: its form, from the search
	p.typeText("session")
	p.send(keyEnter)
	p.wait("--shelley-genesis")
	for range 4 {
		p.send(keyDown)
	}
	p.typeText(w.r.genesis)
	p.send(keyCtrlR)
	p.wait("SESSION WAITS FOR AN ANSWER")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("session ON")
	bob := startBg(t, w.bob, "session", "--shelley-genesis", w.r.genesis)
	bob.waitFor(t, "coord is online")
	p.wait("1/1 peers online")
	p.wait("1 unread")

	// another program of the same workspace is told that the session runs here
	if out, err := party3(t, w.r.dir, nil, nil, "session", "--shelley-genesis", w.r.genesis); err == nil {
		t.Errorf("a second session:\n%s", out)
	}

	p.send("2")
	p.wait("relay two is ready")
	p.send(keyEnter) // a message: the conversation with its sender
	p.wait("Conversation with bob")
	p.wait("| relay two is ready")
	p.send(keyEsc)
	p.wait("0 unread")
	p.send("4")
	p.wait("ONLINE")
	p.send("q")
	p.wait("Quit? The session ends with it")
	p.send("y")
	if st := p.exited(); !st.Success() {
		t.Errorf("exit: %v", st)
	}
	p.checkRestored()
	p.noSecretAnywhere(testPass)
	bob.waitFor(t, "coord is offline")
	bob.stop(t)
	// everything was closed: the workspace and its tunnel are free again
	release, err := lockTunnel(w.r.dir)
	if err != nil {
		t.Fatal(err)
	}
	release()
	mustHave(t, mustParty(t, w.r.dir, nil, nil, "inbox", "list", "--unread"), "Nothing is unread.")
}

// spec: SPO-Xmail-IF-032
func TestPlainSpoOpensTheTUIForAPersonOnly(t *testing.T) {
	for _, c := range []struct {
		args []string
		term string
		home bool
	}{
		{nil, "xterm", true},
		{[]string{"-C", "/ws"}, "xterm", true},
		{[]string{"--store=dir:/x", "-C", "/ws"}, "xterm", true},
		{nil, "dumb", false},
		{nil, "", false},
		{[]string{"--help"}, "xterm", false},
		{[]string{"-h"}, "xterm", false},
		{[]string{"help"}, "xterm", false},
		{[]string{"version"}, "xterm", false},
		{[]string{"nonsense"}, "xterm", false},
		{[]string{"--nonsense"}, "xterm", false},
		{[]string{"-C"}, "xterm", false},
	} {
		want := c.args
		if c.home {
			want = append(slices.Clone(c.args), "tui")
		}
		if got := homeArgs(buildRoot(newDeps(io.Discard, io.Discard, nil)), c.args, c.term); !slices.Equal(got, want) {
			t.Errorf("%q on %q: %q", c.args, c.term, got)
		}
	}
}
