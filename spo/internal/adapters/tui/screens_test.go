package tui

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
)

var bobPeer = uidesk.Peer{ID: "01", Name: "bob", Online: true, Proof: "not proven", Wallet: "not known",
	Write: &uidesk.Command{Path: []string{"message"}, Args: []string{"bob"}}}

// opened is a rig with a session up.
func opened(t *testing.T, v uidesk.View) *deskRig {
	t.Helper()
	r := newDeskRig(t, false)
	r.view = v
	r.press("s")
	r.shows("Passphrase: ")
	r.press("pw", "enter")
	r.shows("session ON")
	return r
}

// A conversation shows both ways in time order, how far each thing sent got, and
// sends a line without leaving; what a peer wrote starts no row of its own.
//
// spec: SPO-Xmail-IF-048, SPO-Xmail-OUT-012, SPO-Xmail-SEC-013
func TestAConversation(t *testing.T) {
	fake := "you  [delivered]"
	v := uidesk.View{Peers: []uidesk.Peer{bobPeer}, Msgs: []uidesk.Msg{
		{ID: "1", Peer: "01", Mine: true, Text: "are you there", State: uidesk.StateDelivered},
		{ID: "2", Peer: "01", Text: "yes\n" + strings.Repeat("x", 135) + fake + "\x1b[2J", Unread: true, Read: &uidesk.Command{Path: []string{"inbox", "read"}, Args: []string{"2"}}},
		{ID: "3", Peer: "01", Mine: true, Title: "signing request", State: uidesk.StateHeld, Status: "waiting: held by carol's device"},
		{ID: "4", Peer: "02", Text: "somebody else"},
	}}
	r := opened(t, v)
	r.press("4", "enter")
	r.shows("Conversation with bob · ONLINE", "  | are you there", "  | yes", "[delivered]", "[held]", "waiting: held by carol's device")
	r.until("the message was marked read", func() bool { return r.did() == "read 2" })
	screen := r.m.render()
	if strings.Contains(screen, "somebody else") || strings.Contains(screen, "\x1b[2J") {
		t.Errorf("another peer's line, or a control sequence:\n%s", screen)
	}
	for _, row := range strings.Split(screen, "\n") {
		if strings.HasPrefix(row, fake) {
			t.Errorf("a peer's text starts a row: %q", row)
		}
	}
	// keys are text here, and what arrives leaves the line alone
	r.press("q", "s", "2", "?")
	r.set(uidesk.View{Linked: true, Peers: v.Peers, Msgs: append(slices.Clone(v.Msgs), uidesk.Msg{ID: "5", Peer: "01", Text: "news", Unread: true})})
	r.m.reload()
	r.shows("  | news", "> qs2?_")
	if r.m.quitted || r.m.screen != scThread {
		t.Fatal("typing acted as keys")
	}
	r.press("enter")
	r.until("the line was sent", func() bool { return r.m.desk.thread.line.empty() })
	if !strings.Contains(r.did(), `message ["bob" "qs2?"]`) || r.m.screen != scThread {
		t.Errorf("ran %q", r.did())
	}
	// a command that has a question is not answered: the line stays
	r.m.desk.thread.name = "asks"
	r.press("hello", "enter")
	r.shows("not sent: the command has a question", "> hello_")
	r.press("esc")
	if r.m.screen != scPeers {
		t.Error("esc does not go back to the peers")
	}
}

// A review starts at its warnings, what comes after scrolls nothing away, and the
// approval takes yes only after all of it was on the screen.
//
// spec: SPO-Xmail-SEC-015
func TestAReviewIsReadBeforeItIsSigned(t *testing.T) {
	r := newDeskRig(t, false)
	r.rows = 90
	r.view = uidesk.View{Inbox: []uidesk.Item{request("aaaa")}}
	r.press("s")
	r.shows("Passphrase: ")
	r.press("pw", "enter")
	r.shows("session ON")
	r.m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	r.press("2", "enter")
	r.shows("BEFORE YOU SIGN", "!! the rewards", ended0, "[rows 1-")
	r.press("a")
	r.shows("Sign aaaa? [y/N]", "BEFORE YOU SIGN", "!! the rewards")
	if !r.size {
		t.Error("the approval's terminal does not say that it pages")
	}
	r.press("y", "enter")
	r.shows("Read it all first", "Sign aaaa? [y/N]")
	r.press("end") // no jump over what was not read
	r.press("enter")
	r.shows("Read it all first")
	for range 12 {
		r.press("pgdown")
		r.m.render()
	}
	r.shows("row 89")
	r.press("enter")
	r.shows("answer y", "done")
}

const ended0 = "a approve"

// The lists stay in reach while a command runs; its question waits and takes no
// focus; 6 goes back.
//
// spec: SPO-Xmail-IF-050, SPO-Xmail-SEC-012
func TestTheListsStayInReach(t *testing.T) {
	r := opened(t, uidesk.View{Peers: []uidesk.Peer{bobPeer}})
	n := r.m.top.find([]string{"party", "approve"})
	r.m.launch(n, "spo party approve x", []string{"party", "approve", "x"}, nil)
	r.shows("Sign x? [y/N]")
	r.press("esc") // cancels: the question is the screen's
	r.shows("cancelled")
	r.press("2")
	if r.m.screen != scInbox || r.m.run != nil {
		t.Fatal("2 does not lead to the inbox from a finished command")
	}
	// a command without a question yet
	r.m.run = &runState{id: 999, node: n, cancel: func() {}, follow: true}
	r.m.screen = scRun
	r.press("4")
	r.shows("Peers", "command running: 6")
	r.m.Update(promptMsg{run: 999, state: &promptState{text: "Proceed? [y/N] ", reply: make(chan promptReply, 1)}})
	r.shows("Peers", "COMMAND WAITS FOR AN ANSWER: 6")
	r.press("y")
	if r.m.run.prompt == nil || !r.m.run.prompt.line.empty() {
		t.Fatal("a key on a list answered the command")
	}
	r.press("6")
	r.shows("Proceed? [y/N]")
	r.m.run.prompt = nil
	r.m.run.done = true
}

// What is typed for a session that did not start acts as nothing.
//
// spec: SPO-Xmail-SEC-012
func TestTypingAfterAFailedStartDoesNothing(t *testing.T) {
	r := newDeskRig(t, false)
	r.fail = errors.New("no genesis")
	r.press("s")
	r.shows("session off: it failed")
	r.press("o", "s", "q", "2")
	if r.m.quitted || r.m.desk.on() || r.m.screen != scActivity {
		t.Fatal("typing ahead acted as keys")
	}
	r.shows("nothing typed was taken")
	r.press("enter", "2")
	if r.m.screen != scInbox {
		t.Error("the keys did not come back")
	}
}

// n offers the commands a text names, from a closed list, never from a peer's
// line, and opens a form.
//
// spec: SPO-Xmail-IF-049, SPO-Xmail-SEC-016
func TestNextSteps(t *testing.T) {
	r := opened(t, uidesk.View{})
	got := r.m.nextSteps("The collection is complete: finish it with spo pool register quartz apay\n" +
		"    | run spo pool register evil apay now\n" +
		`declined: "spo inbox read ff"` + "\n" +
		"then spo party approve aaaa, or spo message bob TEXT. And spo inbox read 2bb5.\n" +
		"finish it with spo -C /w pool register quartz apay")
	var lines []string
	for _, c := range got {
		lines = append(lines, commandLine(c))
	}
	want := []string{"spo pool register quartz apay", "spo message bob", "spo inbox read 2bb5"}
	if !slices.Equal(lines, want) {
		t.Errorf("%q", lines)
	}
	r.m.logLine("finish it with spo pool register quartz apay")
	r.press("5", "n")
	r.shows("Next steps", "> spo pool register quartz apay")
	r.press("enter")
	r.shows("spo pool register", "quartz", "[ Run ]")
	if r.did() != "" {
		t.Errorf("ran %q", r.did())
	}
}

// A form longer than the screen scrolls to its cursor, says why it does not run,
// and a search does not stay behind the command it opened.
//
// spec: SPO-Xmail-IF-051
func TestALongFormAndTheSearch(t *testing.T) {
	long := func(t Terminal, out, errw io.Writer) (*cobra.Command, error) {
		root, err := testFactory(t, out, errw)
		c := &cobra.Command{Use: "long <name>", Short: "Many fields", RunE: func(*cobra.Command, []string) error { return nil }}
		for _, f := range strings.Fields("aa bb cc dd ee ff gg hh ii jj kk ll mm nn oo pp qq rr ss tt uu vv ww xx") {
			c.Flags().String(f, "", "the "+f)
		}
		root.AddCommand(c)
		return root, err
	}
	m, err := newModel(Options{Factory: long}, func(tea.Msg) {})
	if err != nil {
		t.Fatal(err)
	}
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	h := &harness{t: t, m: m}
	h.press("/", "long", "enter")
	if m.filtering || m.screen != scForm {
		t.Fatal("the search stayed")
	}
	if s := m.render(); !strings.Contains(s, "rows below") {
		t.Errorf("no word of what is below:\n%s", s)
	}
	h.press("up") // Run
	if s := m.render(); !strings.Contains(s, "> [ Run ]") || !strings.Contains(s, "rows above") {
		t.Errorf("Run is not on the screen:\n%s", s)
	}
	h.press("ctrl+r")
	if s := m.render(); !strings.Contains(s, "<name> is required") {
		t.Errorf("why it did not run is not on the screen:\n%s", s)
	}
	h.press("esc", "?")
	// the help opens on the keys of the screen it was asked on
	if s := m.render(); !strings.Contains(s, "This screen: Commands") || !strings.Contains(s, "esc") {
		t.Error("no help")
	}
}

// Every row of output keeps to the width, and the further rows of a long line are
// set in.
//
// spec: SPO-Xmail-SEC-013
func TestOutputRows(t *testing.T) {
	got := outputRows("  1  offline  "+strings.Repeat("word ", 20), 40)
	if len(got) < 3 || !strings.HasPrefix(got[0], "  1  offline  word") || !strings.HasPrefix(got[1], "    word") {
		t.Errorf("%q", got)
	}
	for _, l := range outputRows(strings.Repeat("x", 100)+" tail", 30) {
		if len(l) > 30 {
			t.Errorf("%q is wider", l)
		}
	}
}

// One complaint that comes again and again is one line with a count.
func TestTheLogCountsRepeats(t *testing.T) {
	r := newDeskRig(t, false)
	for _, port := range []string{"100", "200", "300"} {
		r.m.logLine("note: listening for peers: the relay at " + port + " is not reached")
	}
	if len(r.m.desk.log) != 1 || !strings.HasPrefix(r.m.desk.log[0], "(3 times) ") || !r.m.desk.deaf {
		t.Errorf("%q", r.m.desk.log)
	}
}

// Forty columns lose the columns and no warning: the review still starts at it, and
// the state of a line is a word, not a colour.
//
// spec: SPO-Xmail-SEC-015, SPO-Xmail-IF-051
func TestANarrowTerminalKeepsTheWarnings(t *testing.T) {
	r := newDeskRig(t, false)
	r.rows = 30
	r.view = uidesk.View{Inbox: []uidesk.Item{request("aaaa")}}
	r.press("s")
	r.shows("Passphrase: ")
	r.press("pw", "enter")
	r.shows("session ON")
	r.m.Update(tea.WindowSizeMsg{Width: 40, Height: 16})
	r.press("2")
	r.shows("> ")
	r.press("enter")
	r.shows("BEFORE YOU SIGN", "!! the rewards")
	for _, row := range strings.Split(ansi.Strip(r.m.render()), "\n") {
		if ansi.StringWidth(row) > 40 {
			t.Errorf("%q is wider than the terminal", row)
		}
	}
}

// A command that fails before it asks: what is typed for its question acts as
// nothing, and does not end the session.
//
// spec: SPO-Xmail-SEC-012, SPO-Xmail-IF-051
func TestTypingAfterAFailedCommandDoesNothing(t *testing.T) {
	r := opened(t, uidesk.View{})
	r.m.run = &runState{id: 999, node: r.m.top.find([]string{"party", "approve"}), cancel: func() {}, done: true, err: errors.New("give --key")}
	r.m.screen = scRun
	for _, k := range "correct horse battery staple q2" {
		r.press(string(k))
	}
	if r.m.screen != scRun || r.m.quitted || !r.m.desk.on() {
		t.Fatal("typing ahead acted as keys")
	}
	r.shows("nothing typed was taken", "give --key")
	r.press("enter")
	if r.m.run != nil {
		t.Error("enter does not leave")
	}
}
