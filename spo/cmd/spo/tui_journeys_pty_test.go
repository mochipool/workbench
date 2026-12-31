//go:build linux

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The journeys of ADR 0016 done in the TUI, on a real terminal of 80 by 24, one
// test for what stopped an operator there (docs/development/tui-journey-findings.md).

const (
	keyPgDn = "\x1b[6~"
	small   = 24
	narrow  = 80
)

// session starts the session of a TUI with the genesis file of the test, which a
// release carries in its toolchain manifest, from its form.
func (p *ptyTUI) session(genesis string) {
	p.t.Helper()
	p.wait("session off")
	p.send("/")
	p.typeText("session")
	p.send(keyEnter)
	p.wait("--own-snapshot")
	for range 4 {
		p.send(keyDown)
	}
	p.typeText(genesis)
	p.send(keyCtrlR)
	p.wait("SESSION WAITS FOR AN ANSWER")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("session ON")
}

// Journey 4, both sides in the TUI: bob reads the request from his inbox, the
// warnings first, and can say yes only after he had all of it on the screen; alice
// goes from what her session says to the form that finishes; they write to each
// other in a conversation.
//
// spec: SPO-Xmail-SEC-015, SPO-Xmail-IF-048, SPO-Xmail-IF-049, SPO-Xmail-OUT-012
func TestPTYAskAndAnswerInTheTUI(t *testing.T) {
	if testing.Short() {
		t.Skip("long: two processes on pseudo-terminals over a relay")
	}
	alice, bob, k := coSigners(t)
	t.Setenv("SPO_PTY_CHAIN", k.funded)
	ip := ownAddress(t) // the relay: not by way of a proxy of the environment
	t.Setenv("NO_PROXY", ip)
	t.Setenv("no_proxy", ip)

	a := startSpo(t, small, narrow, "-C", alice.dir)
	a.session(alice.genesis)
	b := startSpo(t, small, narrow, "-C", bob.dir)
	b.session(bob.genesis)
	b.wait("1 TO DECIDE")
	a.send("1") // the home says who has not signed
	a.wait("signatures, waiting for bob")
	t.Log("alice, before\n" + a.screen())

	b.send("2")
	b.wait("signing request")
	b.send(keyEnter)
	b.wait("BEFORE YOU SIGN")
	b.wait("!! the rewards of ALL owners")
	b.wait("a approve")
	b.send("a")
	b.wait("Sign this transact")
	// the question is open and the warnings are still on the screen
	b.wait("BEFORE YOU SIGN")
	b.send("y")
	b.send(keyEnter)
	b.wait("Read it all first")
	for range 20 {
		b.send(keyPgDn)
		time.Sleep(60 * time.Millisecond) // every page is drawn
	}
	b.wait("!! 1 deposit or refund amount")
	b.send(keyEnter)
	b.wait("Type the workspace passphrase again")
	b.typeText(testPass)
	b.send(keyEnter)
	b.wait("Signed. The response")

	a.wait("signatures, complete") // on her home, with no key pressed
	t.Log("alice, after\n" + a.screen())

	// alice's session says what is next, and n opens it
	a.send("5")
	a.wait("The collection is comple")
	a.send("n")
	a.waitRow("spo pool register quartz apay")
	a.send(keyEnter)
	a.wait("> [ Run ]")
	a.wait("$ spo pool register -- quartz apay")
	a.send(keyEsc)

	// the conversation: written and read without leaving it
	a.send("4")
	a.wait("bob")
	a.send(keyEnter)
	a.wait("Conversation with bob")
	a.typeText("thank you, sending it now")
	a.send(keyEnter)
	a.wait("[delivered]")
	b.send("4") // from the finished command straight to a list
	b.wait("Peers")
	b.send(keyEnter)
	b.wait("| thank you, sending it now")
	b.typeText("good")
	b.send(keyEnter)
	a.wait("| good")

	// what is known of a peer, from the list
	a.send(keyEsc)
	a.wait("i details")
	a.send("i")
	a.wait("$ spo party show")
	a.wait("wallet:")

	for _, p := range []*ptyTUI{a, b} {
		p.send(keyEsc)
		p.send("q")
		p.wait("Quit? The session ends with it")
		p.send("y")
		p.exited()
		p.checkRestored()
		p.noSecretAnywhere(testPass)
	}
}

// Two programs with activity turned on: alice sees that bob has her request on his
// screen, and that he writes to her, and none of it when he has stopped.
//
// spec: SPO-Xmail-IF-733, SPO-Xmail-SEC-724, SPO-Xpeerlink-SEC-214
func TestPTYWhatAPeerDoes(t *testing.T) {
	if testing.Short() {
		t.Skip("long: two processes on pseudo-terminals over a relay")
	}
	alice, bob, k := coSigners(t)
	t.Setenv("SPO_PTY_CHAIN", k.funded)
	ip := ownAddress(t)
	t.Setenv("NO_PROXY", ip)
	t.Setenv("no_proxy", ip)
	for _, dir := range []string{alice.dir, bob.dir} {
		f, err := os.OpenFile(filepath.Join(dir, "config.toml"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("\n[tui]\nactivity = \"on\"\ncards = \"on\"\ncompanion = \"on\"\n")
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	a := startSpo(t, small, narrow, "-C", alice.dir)
	a.session(alice.genesis)
	b := startSpo(t, small, narrow, "-C", bob.dir)
	b.session(bob.genesis)
	b.wait("1 TO DECIDE")
	b.send("2")
	b.wait("signing request")
	b.send(keyEnter)
	b.wait("BEFORE YOU SIGN")
	a.send("1")
	a.wait("bob says: reading your request")
	t.Log("alice, while bob reads\n" + a.screen())

	b.wait("a approve")
	b.send(keyEsc)
	b.send("4")
	b.wait("Peers")
	b.send(keyEnter)
	b.wait("Conversation with alice")
	b.typeText("one mom")
	a.wait("bob says: writing to you")
	for end := time.Now().Add(30 * time.Second); strings.Contains(a.screen(), "says:"); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("bob stopped, and it still says that he writes:\n" + a.screen())
		}
	}

	a.send("4")
	a.wait("bob")
	a.send("v")
	a.wait("Kitty graphics: not available")
	a.wait("It proves nothing")
	a.wait("\u2580") // the picture is there
	t.Log("the card, in half blocks\n" + a.screen())
	a.send(keyEsc)

	for _, p := range []*ptyTUI{a, b} {
		p.send("\x1b")
		p.send("1")
		p.send("q")
		p.wait("Quit? The session ends with it")
		p.send("y")
		p.exited()
		p.checkRestored()
		p.noSecretAnywhere(testPass)
	}
}

// From a form to a review that must be read: bob opens the form of party
// approve, runs it, and on a terminal of 80 by 24 the run says how much of the
// request he has seen; a yes is refused until he paged to its end, and the
// banner then says it was all on the screen.
//
// spec: SPO-Xmail-SEC-015, SPO-Xmail-SEC-720, SPO-Xmail-IF-720, SPO-Xmail-IF-721, SPO-Xmail-IF-722
func TestPTYFormToAReviewReadToTheEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("long: two processes on pseudo-terminals over a relay")
	}
	alice, bob, k := coSigners(t)
	t.Setenv("SPO_PTY_CHAIN", k.funded)
	ip := ownAddress(t)
	t.Setenv("NO_PROXY", ip)
	t.Setenv("no_proxy", ip)

	a := startSpo(t, small, narrow, "-C", alice.dir)
	a.session(alice.genesis)
	b := startSpo(t, small, narrow, "-C", bob.dir)
	b.session(bob.genesis)
	b.wait("1 TO DECIDE")

	b.send("1")
	b.send("/")
	b.typeText("party approve")
	b.send(keyEnter)
	b.wait("spo party approve")
	b.wait("Optional (")
	b.wait("$ spo party approve")
	b.send(keyCtrlR)
	b.wait("Read to the end before you can approve")
	b.wait("rows seen")
	b.wait("Question from the command")
	b.wait("Sign this transact")
	b.send("y")
	b.send(keyEnter)
	b.wait("Read it all first")
	for range 20 {
		b.send(keyPgDn)
		time.Sleep(60 * time.Millisecond) // every page is drawn
	}
	b.wait("rows were on the screen")
	b.send(keyEnter)
	b.wait("Type the workspace passphrase again")
	b.wait("not even its length")
	b.typeText(testPass)
	b.send(keyEnter)
	b.wait("Signed. The response")
	b.wait("e run again") // ended, and it came from a form

	for _, p := range []*ptyTUI{a, b} {
		p.send(keyEsc)
		p.send("q")
		p.wait("Quit? The session ends with it")
		p.send("y")
		p.exited()
		p.checkRestored()
		p.noSecretAnywhere(testPass)
	}
}

var recoveryGroupRE = regexp.MustCompile(`(?m)^ {4}[A-Z0-9]{4}(?:-[A-Z0-9]{4})*-([A-Z0-9]{4})\s*$`)

// Journeys 1 and 2 from an empty directory: the welcome asks what init needs, the
// output leads on to the next command, a long form stays usable, a search does
// not swallow what is typed next, and nothing typed for a session that did not
// start acts as a key.
//
// spec: SPO-Xcustody-IF-016, SPO-Xmail-IF-032, SPO-Xmail-IF-049, SPO-Xmail-IF-051, SPO-Xmail-SEC-012
func TestPTYFirstRunInTheTUI(t *testing.T) {
	dir := t.TempDir()
	p := startSpo(t, small, narrow, "-C", dir)
	p.wait("Create a new workspace here")
	p.send(keyEnter)
	p.wait("--network")
	p.send(keyCtrlR)
	p.wait("Network [mainnet/preprod/preview]:")
	p.typeText("preview")
	p.send(keyEnter)
	p.wait("Mode [offline/light/online]:")
	p.typeText("offline")
	p.send(keyEnter)
	p.wait("New passphrase:")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("Repeat the passphrase:")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("To confirm, type the LAST group")
	m := recoveryGroupRE.FindStringSubmatch(p.screen())
	if m == nil {
		t.Fatalf("no recovery key:\n%s", p.screen())
	}
	p.typeText(m[1])
	p.send(keyEnter)
	p.wait("n next step")
	p.send("n")
	p.waitRow("spo wallet new")
	p.send(keyEnter)
	p.wait("Create a wallet")
	p.send(keyEsc)

	// a search, a command from it, and back: nothing of the search is left
	p.send("/")
	p.typeText("pool register")
	p.send(keyEnter)
	p.wait("rows below")
	p.send(keyUp)
	p.wait("> [ Run ]")
	p.send(keyCtrlR)
	p.wait("<pool> is required")
	p.send(keyEsc)
	// back on the home, whose first row says how to open the workspace
	p.waitRow(" NOT OPEN ")
	p.wait("Open the workspace: s starts the session")

	// offline has no session: the whole refusal is read, and the passphrase typed
	// for a question that never came goes nowhere
	p.send("s")
	p.wait("session off: it failed")
	p.typeText(testPass)
	p.wait("nothing typed was taken")
	if s := p.screen(); !strings.Contains(s, "Activity") || !strings.Contains(s, "offline mode has no") {
		t.Errorf("the keys acted, or the reason is not read:\n%s", s)
	}
	p.send(keyEnter)
	p.send("?")
	// the help opens on the keys of the screen it is asked on
	p.wait("This screen: Activity")
	p.send(keyEsc)
	p.send("q")
	p.exited()
	p.checkRestored()
	p.noSecretAnywhere(testPass)
}

// Journey 10 in the TUI: the steps of `spo lost` are longer than the screen, and
// the finished command shows their first line (T-23). An empty passphrase is
// refused in words (T-22).
//
// spec: SPO-Xmail-OUT-882, SPO-Xcustody-OUT-884
func TestPTYLostStartsAtTheTop(t *testing.T) {
	alice := newOperator(t, "alice", "offline")
	p := startSpo(t, small, narrow, "-C", alice.dir)
	open := func() {
		p.wait("session off")
		p.send("/")
		p.typeText("lost")
		p.wait("Print what to do")
		p.send(keyEnter)
		p.wait("[ Run ]")
		p.send(keyCtrlR)
		p.wait("Passphrase:")
	}
	open()
	p.send(keyEnter)
	p.wait("the passphrase is empty")
	p.send(keyEsc)
	p.wait("Start the session")
	open()
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("n next step")
	p.wait("[rows 1-")
	p.send("q")
	p.exited()
	p.checkRestored()
	p.noSecretAnywhere(testPass)
}
