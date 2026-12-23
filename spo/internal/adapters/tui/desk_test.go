package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
)

// ended is on the screen once a command has returned.
const ended = "e run again"

// deskRig is a tree with a session and lists that a test sets.
type deskRig struct {
	*harness
	mu   sync.Mutex
	view uidesk.View
	open bool
	end  error // what the session returns
	// rows is how long a review is, fail how the session ends before it asks.
	rows int
	fail error
	ran  []string // the commands that ran: message, inbox read, pool register
	size bool     // the terminal of the last approval said that it pages
}

func (r *deskRig) note(s string) { r.mu.Lock(); r.ran = append(r.ran, s); r.mu.Unlock() }

func (r *deskRig) did() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.ran, "; ")
}

func (r *deskRig) View(context.Context) (uidesk.View, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.open {
		return uidesk.View{}, uidesk.ErrClosed
	}
	return r.view, nil
}

func (r *deskRig) set(v uidesk.View) { r.mu.Lock(); r.view = v; r.mu.Unlock() }

func (r *deskRig) tree(t Terminal, out, errw io.Writer) (*cobra.Command, error) {
	root, err := testFactory(t, out, errw)
	hold := func(kind string) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, _ []string) error {
			if r.fail != nil {
				return r.fail
			}
			p, err := t.ReadSecret(cmd.Context(), "Passphrase: ")
			if err != nil {
				return err
			}
			p.Destroy()
			r.mu.Lock()
			r.open, r.view.Linked = true, kind == uihint.DeskSession
			r.mu.Unlock()
			fmt.Fprintln(out, "open \x1b[2J"+kind)
			<-cmd.Context().Done()
			r.mu.Lock()
			defer r.mu.Unlock()
			r.open = false
			return r.end
		}
	}
	party := &cobra.Command{Use: "party", Short: "Parties"}
	for _, u := range []string{"review ID", "approve ID", "refuse ID [--reason TEXT]"} {
		c := &cobra.Command{Use: u, Short: u, Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Fprintf(out, "%s %s\n", cmd.Name(), args[0])
			if r.rows > 0 && cmd.Name() != "refuse" {
				fmt.Fprintln(out, "BEFORE YOU SIGN\n!! the rewards go elsewhere")
				for i := range r.rows {
					fmt.Fprintf(out, "row %d\n", i)
				}
				p, ok := t.(interface{ Pages() bool })
				r.mu.Lock()
				r.size = ok && p.Pages()
				r.mu.Unlock()
			}
			if cmd.Name() == "approve" {
				ans, err := t.ReadLine(cmd.Context(), "Sign "+args[0]+"? [y/N] ")
				fmt.Fprintf(out, "answer %s\n", ans)
				return err
			}
			return nil
		}}
		c.Flags().String("reason", "", "why")
		party.AddCommand(c)
	}
	inbox := &cobra.Command{Use: "inbox", Short: "Mail"}
	inbox.AddCommand(&cobra.Command{Use: "read ID", Short: "Read", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		r.note("read " + args[0])
		return nil
	}})
	pool := &cobra.Command{Use: "pool", Short: "Pools"}
	pool.AddCommand(&cobra.Command{Use: "register <pool> <payer>", Short: "Register", Args: cobra.ExactArgs(2), RunE: func(_ *cobra.Command, args []string) error {
		r.note("register " + strings.Join(args, " "))
		return nil
	}})
	// what the home's rows name (home_test.go)
	kes := &cobra.Command{Use: "kes", Short: "KES keys"}
	kes.AddCommand(&cobra.Command{Use: "generate NAME", Short: "Generate the next KES key", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		r.note("kes generate " + args[0])
		return nil
	}})
	pool.AddCommand(kes)
	tx := &cobra.Command{Use: "tx", Short: "Transactions"}
	tx.AddCommand(&cobra.Command{Use: "settle", Short: "Apply the confirmed ones", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		r.note("settle")
		return nil
	}})
	status := &cobra.Command{Use: "status", Short: "The overview", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		r.note("status")
		fmt.Fprintln(out, "Nothing needs attention.")
		return nil
	}}
	root.AddCommand(inbox, pool, tx, status)
	message := &cobra.Command{Use: "message NAME [TEXT]...", Short: "Write", Args: cobra.MinimumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if args[0] == "asks" {
			_, err := t.ReadSecret(cmd.Context(), "Passphrase: ")
			return err
		}
		r.note(fmt.Sprintf("message %q", args))
		fmt.Fprintf(out, "sent %q\n", args)
		return nil
	}}
	start := &cobra.Command{Use: "create", Short: "Create", Annotations: map[string]string{uihint.Welcome: "Create a workspace"}, RunE: func(*cobra.Command, []string) error { return nil }}
	root.AddCommand(party, message, start,
		&cobra.Command{Use: "session", Short: "Meet", Annotations: map[string]string{uihint.Desk: uihint.DeskSession}, RunE: hold(uihint.DeskSession)},
		&cobra.Command{Use: "desk", Hidden: true, Annotations: map[string]string{uihint.Desk: uihint.DeskLists}, RunE: hold(uihint.DeskLists)})
	return root, err
}

func newDeskRig(t *testing.T, empty bool) *deskRig {
	t.Helper()
	r := &deskRig{harness: &harness{t: t, ch: make(chan tea.Msg, 512)}}
	m, err := newModel(Options{Factory: r.tree, Desk: r, Status: func() Status { return Status{Workspace: "/ws", Empty: empty} }}, func(msg tea.Msg) { r.ch <- msg })
	if err != nil {
		t.Fatal(err)
	}
	r.m = m
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 34})
	t.Cleanup(func() {
		m.Wipe()
		if !m.wait(5 * time.Second) {
			t.Error("a command did not end")
		}
	})
	return r
}

func (r *deskRig) shows(want ...string) {
	r.t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		s, missing := r.m.render(), ""
		for _, w := range want {
			if !strings.Contains(s, w) {
				missing = w
			}
		}
		if missing == "" {
			return
		}
		select {
		case msg := <-r.ch:
			r.m.Update(msg)
		case <-deadline:
			r.t.Fatalf("no %q on:\n%s", missing, s)
		}
	}
}

func request(id string) uidesk.Item {
	c := func(what string) *uidesk.Command {
		return &uidesk.Command{Path: []string{"party", what}, Args: []string{id}}
	}
	return uidesk.Item{ID: id, Kind: uidesk.Request, Peer: "bob", Title: "signing request " + id, Unread: true, Open: *c("review"), Approve: c("approve"), Refuse: c("refuse")}
}

// The keys of a review decide the request that was reviewed, and a question names what
// it named when it opened, whatever arrives in the meantime.
//
// spec: SPO-Xmail-SEC-012
func TestWhatArrivesChangesNoDecision(t *testing.T) {
	r := newDeskRig(t, false)
	r.view = uidesk.View{Inbox: []uidesk.Item{request("aaaa")}}
	r.press("s")
	r.shows("Passphrase: ", "SESSION WAITS")
	r.press("pw", "enter")
	r.shows("session ON", "1 TO DECIDE")
	r.press("2", "enter")
	r.shows("review aaaa", "a approve")
	r.set(uidesk.View{Linked: true, Inbox: []uidesk.Item{request("bbbb"), request("aaaa")}})
	r.m.reload()
	r.shows("2 TO DECIDE", "review aaaa")
	r.press("a")
	r.shows("Sign aaaa? [y/N]")
	r.set(uidesk.View{Linked: true, Inbox: []uidesk.Item{request("bbbb")}}) // aaaa was closed by its coordinator
	r.m.reload()
	r.shows("1 TO DECIDE", "Sign aaaa? [y/N]")
	r.press("y", "enter")
	r.shows("approve aaaa", "answer y", ended)
	r.press("esc")
	r.shows("Inbox", "signing request bbbb")
	r.press("enter")
	r.shows("review bbbb", "r refuse")
	r.press("r")
	r.shows("spo party refuse", "bbbb", "[ Run ]") // a form: nothing was refused yet
	if r.m.run != nil {
		t.Error("the refusal ran without the operator")
	}
}

// The session's own question is drawn and answered on the activity screen only; keys
// typed elsewhere never reach it, and keys typed before it is there do nothing.
//
// spec: SPO-Xmail-SEC-012
func TestTheSessionTakesNoFocus(t *testing.T) {
	r := newDeskRig(t, false)
	r.press("s")
	r.press("q", "o", "s", "2") // the operator types ahead
	if r.m.screen != scActivity || r.m.quitted || r.m.desk.run.cancelling {
		t.Fatal("typing ahead acted as keys")
	}
	r.shows("Passphrase: ")
	r.press("half", "esc")
	r.press("/", "greet", "enter")
	r.typ("bob")
	if got := r.m.desk.prompt().mask.n(); got != 0 {
		t.Errorf("%d characters are left in, or reached, the session's question", got)
	}
	r.shows("spo greet", "SESSION WAITS")
	if strings.Contains(r.m.render(), "Passphrase: ") {
		t.Error("the question is drawn over a form")
	}
	r.press("ctrl+r")
	r.shows("hello bob", ended)
	r.press("esc", "esc", "5") // the run, the search
	r.press("pw", "enter")
	r.shows("session ON", "Passphrase: (hidden)", "open session")
	if strings.Contains(r.m.render(), "\x1b[2J") {
		t.Error("an escape sequence of the session is drawn")
	}
}

// Stopping and quitting ask first, and a tunnel that did not stop ends the program with
// its error.
//
// spec: SPO-Xmail-IF-030, SPO-Xmail-INV-012
func TestStopQuitAndAStuckTunnel(t *testing.T) {
	r := newDeskRig(t, false)
	r.end = errors.Join(errors.New("closing the peer link"), uidesk.ErrStuck)
	r.press("s")
	r.shows("Passphrase: ")
	r.press("pw", "enter")
	r.shows("session ON")
	r.press("1", "q")
	r.shows("Quit? The session ends with it")
	r.press("enter", "n")
	if r.m.quitted {
		t.Fatal("quit without a yes")
	}
	r.press("s", "y")
	r.shows("SESSION STUCK")
	r.press("s")
	if r.m.desk.on() {
		t.Error("another session was started")
	}
	if e := r.m.stuck.Load(); e == nil || !errors.Is(*e, uidesk.ErrStuck) {
		t.Error("the program would end without the failure")
	}
	r.press("q")
	if !r.m.quitted {
		t.Error("q does not quit without a session")
	}
}

// A line whose command does not fit this build runs nothing.
func TestALineThatDoesNotFitRunsNothing(t *testing.T) {
	r := newDeskRig(t, false)
	for _, c := range []uidesk.Command{
		{Path: []string{"no", "such"}},
		{Path: []string{"party", "approve"}, Args: []string{"aaaa"}, Flags: []string{"--own-snapshot=x"}},
		{Path: []string{"party", "approve"}, Args: []string{"aa\x1b[31maa"}},
		{Path: []string{"party", "approve"}, Args: []string{"aaaa", "bbbb"}},
	} {
		if r.m.runCommand(c) || r.m.form != nil || r.m.notice == "" {
			t.Errorf("%v was run or opened", c)
		}
		r.m.notice = ""
	}
}

// Lists before a session say what to do; a list of peers sends a message; the
// lists give way to a session.
//
// spec: SPO-Xmail-IF-031, SPO-Xmail-OUT-010
func TestListsWithoutASession(t *testing.T) {
	r := newDeskRig(t, false)
	r.press("4")
	r.shows("The workspace is sealed", "session off")
	r.view = uidesk.View{Peers: []uidesk.Peer{{ID: "1", Name: "bob", Proof: "not proven", Wallet: "not known", Lookup: &uidesk.Command{Path: []string{"greet"}, Args: []string{"handle"}},
		Write: &uidesk.Command{Path: []string{"message"}, Args: []string{"bob"}}}},
		Outbox: []uidesk.Out{{ID: "0123456789", Peer: "bob", What: "message", Waiting: true, Status: "waiting: bob has not been online yet"}}}
	r.press("o")
	r.shows("Passphrase: ")
	r.press("pw", "enter")
	r.shows("session off, lists open", "0/1 peers online", "1 waiting to go")
	r.press("3")
	r.shows("waiting: bob has not been online yet", "Expires ")
	r.press("4", "h")
	r.shows("the provider learns")
	r.press("esc")
	if r.m.run != nil {
		t.Error("a handle was looked up without a yes")
	}
	r.press("m", "hello there", "enter") // the conversation: enter sends, the screen stays
	r.until("the line was sent", func() bool { return r.m.desk.thread.line.empty() })
	r.shows("Conversation with bob")
	r.press("esc", "s")
	r.shows("SESSION WAITS")
	r.press("pw", "enter")
	r.shows("session ON")
}

// A directory without a workspace starts with the ways to one.
//
// spec: SPO-Xmail-IF-032
func TestWelcome(t *testing.T) {
	r := newDeskRig(t, true)
	r.shows("Welcome. There is no workspace", "Create a workspace")
	r.press("s")
	if r.m.desk.on() {
		t.Error("a session started without a workspace")
	}
	r.press("enter")
	r.shows("spo create")
}

// The log is bounded in lines and in the length of one.
func TestTheActivityLogIsBounded(t *testing.T) {
	r := newDeskRig(t, false)
	for range 2 * maxLog {
		r.m.logLine(strings.Repeat("x", 10*maxLogLine))
	}
	if n := len(r.m.desk.log); n != maxLog || len([]rune(r.m.desk.log[0])) > maxLogLine+1 {
		t.Errorf("%d lines", n)
	}
	for _, w := range []int{minCols, 70, 200} { // no screen is taller or wider than the terminal
		r.m.Update(tea.WindowSizeMsg{Width: w, Height: minRows})
		for _, k := range []string{"1", "2", "3", "4", "5"} {
			r.press(k)
			if got := strings.Count(r.m.render(), "\n") + 1; got > minRows {
				t.Errorf("screen %s has %d rows at %d columns", k, got, w)
			}
		}
	}
}

// Security review, round three: a long text of a peer ran over the edge of the
// activity log or of the lines under a list, and its next row could look like an
// event of its own.
//
// spec: SPO-Xmail-SEC-013
func TestReviewALongPeerTextCannotStartARow(t *testing.T) {
	r := newDeskRig(t, false)
	fake := "2026-12-22 08:00:00  carl is online"
	for _, w := range []int{40, 79, 140} {
		r.m.Update(tea.WindowSizeMsg{Width: w, Height: 34})
		pad := strings.Repeat("x", w-1)
		if got := strings.Join(wrap(pad+fake, w-1), "\n"); !strings.Contains(got, "\n"+fake[:20]) {
			t.Fatal("the test does not break the row where it should")
		}
		r.m.desk.log = nil
		r.m.logLine(pad + fake)
		r.m.screen = scActivity
		log, _ := r.m.activityView()
		r.m.desk.view.Inbox = []uidesk.Item{{ID: "a", Peer: "bob", Title: strings.Repeat("x", w-1-len("From bob: ")) + fake}}
		r.m.screen = scInbox
		list, _ := r.m.listView()
		for _, row := range append(log, list...) {
			if strings.HasPrefix(row, "2026") || ansi.StringWidth(row) > w-1 {
				t.Errorf("%d columns: %q", w, row)
			}
		}
		if !strings.Contains(strings.Join(log, "\n"), "\n      2026-12-22") {
			t.Errorf("the text is gone:\n%s", strings.Join(log, "\n"))
		}
	}
}

// A long workspace path gives way to the words that say how it is open.
//
// spec: SPO-Xmail-IF-047
func TestTheHeaderShortensThePathFirst(t *testing.T) {
	r := newDeskRig(t, false)
	r.m.status = Status{Workspace: "/home/someone/" + strings.Repeat("deep/", 30) + "my-pool", Network: "preview", Mode: "online", State: "read-only, sealed at s3://bucket/prefix"}
	for _, w := range []int{80, 100, 140} {
		r.m.Update(tea.WindowSizeMsg{Width: w, Height: 30})
		h := r.m.header()
		wants := []string{"my-pool", "…", "read-only"}
		if w >= 140 {
			// the network is a badge now: its name, in brackets on a terminal without colour
			wants = append(wants, "[preview]", "mode online", "sealed at s3://bucket/prefix")
		}
		for _, want := range wants {
			if !strings.Contains(h, want) {
				t.Errorf("%d columns: no %q in %q", w, want, h)
			}
		}
		if n := ansi.StringWidth(h); n > w-1 {
			t.Errorf("%d columns: the header is %d wide", w, n)
		}
	}
}
