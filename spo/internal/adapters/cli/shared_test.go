package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/adapters/tui"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/test/fakelink"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// countOpen counts the open handles of a fixture's workspace and the most there were.
type countOpen struct{ now, most, opened atomic.Int32 }

type countedStore struct {
	SealedStore
	c    *countOpen
	once sync.Once
}

func (s *countedStore) Close() error {
	s.once.Do(func() { s.c.now.Add(-1) })
	return s.SealedStore.Close()
}

func (c *countOpen) wrap(s SealedStore) SealedStore {
	c.opened.Add(1)
	if n := c.now.Add(1); n > c.most.Load() {
		c.most.Store(n)
	}
	return &countedStore{SealedStore: s, c: c}
}

// screenOf is the terminal UI over a fixture's workspace, with one shared handle.
func screenOf(t *testing.T, f *pfix) (*tui.Driver, *Shared, *countOpen) {
	t.Helper()
	shared, count := NewShared(), &countOpen{}
	f.wrapSealed = count.wrap
	d, err := tui.NewDriver(tui.Options{Desk: shared, Globals: []string{"-C=" + f.dir},
		Status: func() tui.Status { return tui.Status{Workspace: "ws", Network: "preview", Mode: "light"} },
		Factory: func(term tui.Terminal, out, errw io.Writer) (*cobra.Command, error) {
			d := f.deps(term)
			d.Out, d.Err, d.Shared = out, errw, shared
			root := NewRoot(d)
			MarkForUI(root)
			return root, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	d.Resize(140, 40)
	t.Cleanup(d.Close)
	return d, shared, count
}

func see(t *testing.T, d *tui.Driver, want ...string) {
	t.Helper()
	if err := d.Until(30*time.Second, func(s string) bool {
		for _, w := range want {
			if !strings.Contains(s, w) {
				return false
			}
		}
		return true
	}); err != nil {
		t.Fatalf("no %q: %v", want, err)
	}
}

func startSession(t *testing.T, d *tui.Driver) {
	t.Helper()
	d.Press("s")
	see(t, d, "Passphrase: ", "SESSION WAITS FOR AN ANSWER")
	d.Answer(ptPass)
	see(t, d, "session ON")
}

// A person works in one window: the session runs, a peer comes and writes while a
// form is open, the message is read and answered, and the session ends. The
// workspace is open once.
//
// spec: SPO-Xmail-IF-030, SPO-Xmail-INV-010, SPO-Xmail-OUT-010, SPO-Xmail-OUT-011, SPO-Xmail-SEC-012
func TestASessionLivesInTheTUI(t *testing.T) {
	p := newProofPair(t)
	hub := fakelink.NewHub()
	alice, bob := linked(t, hub, p.wa, p.wb, "bob"), linked(t, hub, p.wb, p.wa, "alice")
	d, _, count := screenOf(t, alice())
	see(t, d, "session off", "Set up a pool", "Look after a pool")
	d.Press("2")
	see(t, d, "The workspace is sealed")
	startSession(t, d)
	see(t, d, "0/1 peers online")

	// a form is open when the peer comes and writes: it stays as it is
	if err := d.Open("party", "list"); err != nil {
		t.Fatal(err)
	}
	b := bob()
	b.must(b.term(), "message", "alice", "shall", "we", "retire", "relay", "2?")
	bs := bob()
	stop := background(t, bs, "session")
	see(t, d, "1/1 peers online", "1 unread", "spo party list", "[ Run ]")
	if err := d.Run(); err != nil { // and a command runs beside the session
		t.Fatal(err)
	}
	if st, err := d.Await(30 * time.Second); err != nil || !st.Done || st.Err != nil || !strings.Contains(st.Out, "bob") {
		t.Fatalf("party list beside a session: %+v %v", st, err)
	}
	d.Back()
	d.Press("5")
	see(t, d, "bob is online", "a message from bob")
	if strings.Contains(d.Screen(), "retire relay") {
		t.Error("the activity log holds the text of a message")
	}
	d.Press("4")
	see(t, d, "ONLINE", "not proven", "Fingerprint")

	d.Press("2")
	see(t, d, "* ", `"shall we retire relay 2?"`)
	d.Press("enter")
	see(t, d, "Conversation with bob", "| shall we retire relay 2?")
	d.Press("esc")
	see(t, d, "Inbox", "0 unread")
	d.Press("r")
	see(t, d, "Conversation with bob")
	d.Type("yes, tonight")
	d.Press("enter")
	see(t, d, "| yes, tonight")
	d.Press("esc")
	awaitText(t, bs, "    | yes, tonight")
	d.Press("3")
	see(t, d, "delivered to bob's device at ")

	if err := stop(); err != nil {
		t.Error(err)
	}
	see(t, d, "0/1 peers online", "bob is offline")
	d.Press("s")
	see(t, d, "Stop the session?")
	d.Press("esc")
	see(t, d, "session ON")
	d.Press("s")
	d.Press("y")
	see(t, d, "session off", "The workspace is sealed")
	if n, most := count.now.Load(), count.most.Load(); n != 0 || most != 1 || count.opened.Load() != 1 {
		t.Errorf("open handles: %d now, %d at most, %d in all", n, most, count.opened.Load())
	}
}

// pageDown pages through the output, as the operator does before saying yes.
func pageDown(d *tui.Driver) {
	for range 40 {
		d.Press("pgdown")
		d.Screen() // what is drawn is what was seen
	}
}

// A request is read and approved from the inbox. The review and the question are the
// command's own; what arrives in the meantime changes neither, and the passphrase is
// asked before anything is signed.
//
// spec: SPO-Xmail-IF-030, SPO-Xmail-SEC-011, SPO-Xmail-SEC-012, SPO-Xmail-SEC-015
func TestARequestIsApprovedFromTheInbox(t *testing.T) {
	s := newPscene(t)
	hub := fakelink.NewHub()
	coord, bob := linked(t, hub, s.C, s.B, "bob"), linked(t, hub, s.B, s.C, "coord")
	if _, err := s.C.Coordinator().RequestSignatures(context.Background(), multisig.RequestInput{Ref: s.ref, Purpose: "register mypool"}, multisig.Transport{}); err != nil {
		t.Fatal(err)
	}
	stop := background(t, coord(), "session")
	d, _, _ := screenOf(t, bob())
	d.Resize(140, 60)
	startSession(t, d)
	d.Press("2")
	see(t, d, "1 TO DECIDE", "signing request", "from there")
	d.Press("enter")
	see(t, d, "a approve (asks first)")
	d.Press("a")
	see(t, d, "[y/N]")
	before := d.State().Prompt
	c := coord()
	c.must(c.term(), "message", "bob", "sign quickly!")
	see(t, d, "1 unread", "[y/N]")
	if st := d.State(); st.Prompt != before || st.Done {
		t.Errorf("the question changed: %q", st.Prompt)
	}
	d.Answer("y")
	see(t, d, "Read it all first") // not before the whole review was on the screen
	pageDown(d)
	d.Press("enter")
	see(t, d, "Type the workspace passphrase again to sign")
	d.Answer("not the passphrase")
	see(t, d, "nothing was signed", "e run again")
	d.Back()
	see(t, d, "1 TO DECIDE")
	d.Press("enter")
	see(t, d, "a approve")
	d.Press("a")
	see(t, d, "[y/N]")
	pageDown(d)
	d.Answer("y")
	see(t, d, "Type the workspace passphrase again to sign")
	d.Answer(ptPass)
	see(t, d, "Signed.", "e run again")
	d.Back()
	see(t, d, "Inbox")
	if err := d.Until(30*time.Second, func(s string) bool { return !strings.Contains(s, "TO DECIDE") }); err != nil {
		t.Error(err)
	}
	d.Close()
	if err := stop(); err != nil {
		t.Error(err)
	}
}

// Where another program runs the session, the TUI says so and shows the lists.
//
// spec: SPO-Xmail-IF-031
func TestTheSessionOfAnotherProgram(t *testing.T) {
	p := newProofPair(t)
	f := linked(t, fakelink.NewHub(), p.wa, p.wb, "bob")()
	edit := f.edit
	f.edit = func(e *Env, k *PartyKit) {
		edit(e, k)
		k.Link.Start = func(context.Context, LinkConfig) (peerport.Link, error) { return nil, uidesk.ErrElsewhere }
	}
	d, _, _ := screenOf(t, f)
	d.Press("s")
	see(t, d, "Passphrase: ")
	d.Answer(ptPass)
	see(t, d, "session runs in another program, lists only", "0/1 peers online")
	d.Press("4")
	see(t, d, "bob", "never online")
	d.Press("o") // closes them
	if err := d.Until(30*time.Second, func(s string) bool { return !strings.Contains(s, "session stopping") }); err != nil {
		t.Fatal(err)
	}
	d.Press("o")
	see(t, d, "SESSION WAITS FOR AN ANSWER")
	d.Answer(ptPass)
	see(t, d, "session off, lists open")
}

// Every command knows what it does beside a session, and one that must not run there
// asks nothing.
//
// spec: SPO-Xmail-INV-011, SPO-Xmail-SEC-011, SPO-Xmail-SEC-740
func TestCommandsBesideASession(t *testing.T) {
	p := newProofPair(t)
	w := linked(t, fakelink.NewHub(), p.wa, p.wb, "bob")
	f := w()
	shared, count := NewShared(), &countOpen{}
	f.wrapSealed = count.wrap
	tree := func(term Terminal) *cobra.Command {
		d := f.deps(term)
		d.Shared = shared
		root := NewRoot(d)
		root.SetOut(io.Discard)
		return root
	}
	paths := map[string]*cobra.Command{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Runnable() {
			paths[commandPath(c)] = c
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(tree(forbid{t}))
	for _, m := range []map[string]bool{notBesideSession, quietBesideSession, opensItself} {
		for path := range m {
			if paths[path] == nil {
				t.Errorf("no command %q", path)
			}
			if notBesideSession[path] && quietBesideSession[path] {
				t.Errorf("%q is in both tables", path)
			}
		}
	}
	for path, c := range paths {
		if StateAccess(c) == StateRefused && !notBesideSession[path] {
			t.Errorf("%q works on the workspace file and is not kept from a session", path)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		root := tree(f.term())
		root.SetArgs([]string{"-C", f.dir, "session"})
		done <- root.ExecuteContext(ctx)
	}()
	awaitText(t, f, "Session of ")
	for path := range notBesideSession {
		_, release, err := shared.enter(context.Background(), path, StateWrites, nil)
		if err == nil {
			release()
			t.Errorf("%q was let in beside a session", path)
		}
	}
	run := func(term Terminal, args ...string) error {
		root := tree(term)
		root.SetArgs(append([]string{"-C", f.dir}, args...))
		return root.ExecuteContext(context.Background())
	}
	if err := run(forbid{t}, "store", "recover"); err == nil || !strings.Contains(err.Error(), "stop the session first") {
		t.Errorf("store recover: %v", err)
	}
	if err := run(forbid{t}, "inbox"); err != nil { // asks nothing
		t.Errorf("inbox: %v", err)
	}
	if err := run(&ptTerm{t: t, secrets: []string{"wrong wrong wrong"}}, "party", "outbox", "status"); !errors.Is(err, ErrWrongPassphrase) {
		t.Errorf("a wrong passphrase beside a session: %v", err)
	}
	if err := run(&ptTerm{t: t, secrets: []string{ptPass}}, "party", "outbox", "status"); err != nil {
		t.Errorf("party card list: %v", err)
	}
	// the steps of one workflow ask once (SEC-740), and nothing outside its steps does so
	asked := func() bool {
		term := &ptTerm{t: t, secrets: []string{ptPass}}
		if err := run(term, "party", "outbox", "status"); err != nil {
			t.Error(err)
		}
		return len(term.secrets) == 0
	}
	shared.Step(true)
	if err := run(&ptTerm{t: t, secrets: []string{"wrong wrong wrong"}}, "party", "outbox", "status"); !errors.Is(err, ErrWrongPassphrase) {
		t.Errorf("a wrong passphrase in a workflow: %v", err)
	}
	if !asked() || asked() {
		t.Error("the steps of a workflow do not ask exactly once")
	}
	shared.Step(false)
	if !asked() {
		t.Error("a command beside the workflow asked nothing")
	}
	shared.Step(true)
	if asked() {
		t.Error("the next step asked again")
	}
	shared.Forget()
	if !asked() {
		t.Error("a command after the workflow asked nothing")
	}
	shared.Step(true)
	if !asked() {
		t.Error("the credential of one workflow served another")
	}
	if l := (&liveDesk{r: &partyRun{s: &session{factorSession: true}}}); shared.vouched(l) {
		t.Error("a workspace opened with authenticators is vouched for")
	}
	shared.Forget()
	names, err := WorkspaceNames(context.Background(), func() Deps { d := f.deps(forbid{t}); d.Shared = shared; return d }(), f.dir, "", false, false, nil)
	if err != nil || len(names["party"]) != 1 {
		t.Errorf("names beside a session: %v %v", names, err)
	}

	// commands and views at the same time: one command has the handle, nothing races
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := run(forbid{t}, "message", "bob", "hello"); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := shared.View(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	v, err := shared.View(context.Background())
	if err != nil || len(v.Outbox) != 4 || !v.Outbox[0].Waiting || !v.Linked {
		t.Errorf("view: %+v %v", v, err)
	}

	// an ending session waits for the command that has the workspace
	loan, release, err := shared.enter(context.Background(), "inbox", StateReads, nil)
	if err != nil || loan == nil {
		t.Fatal(loan, err)
	}
	cancel()
	awaitText(t, f, "Session ended.")
	select {
	case err := <-done:
		t.Fatalf("the workspace was closed under a command: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := shared.View(context.Background()); !errors.Is(err, uidesk.ErrClosed) {
		t.Errorf("a view of an ending session: %v", err)
	}
	release()
	if err := <-done; err != nil {
		t.Error(err)
	}
	if n := count.now.Load(); n != 0 || count.most.Load() != 1 {
		t.Errorf("handles: %d open, %d at most", n, count.most.Load())
	}
}

// The file a session holds is not opened a second time, whatever asks.
//
// spec: SPO-Xmail-INV-010
func TestTheOpenFileIsNotOpenedAgain(t *testing.T) {
	s := NewShared()
	dir := t.TempDir()
	o := s.guard(SealedOps{Open: func(string, *secret.Buffer, OpenOptions) (SealedStore, error) { return nil, os.ErrInvalid }})
	if _, err := o.Open(filepath.Join(dir, WorkspaceFile), nil, OpenOptions{}); !errors.Is(err, os.ErrInvalid) {
		t.Error(err)
	}
	retire := s.publish(&liveDesk{r: &partyRun{a: &app{workspace: dir}}})
	if _, err := o.Open(dir+"/./"+WorkspaceFile, nil, OpenOptions{}); err == nil || errors.Is(err, os.ErrInvalid) {
		t.Errorf("opened again: %v", err)
	}
	if _, err := o.Open(filepath.Join(dir, "backup"), nil, OpenOptions{}); !errors.Is(err, os.ErrInvalid) {
		t.Error(err)
	}
	retire()
}

// A handle is shown only after somebody looked, and only for the address that was asked.
//
// spec: SPO-Xmail-SEC-010
func TestAViewLooksNoHandleUp(t *testing.T) {
	s := NewShared()
	p := party.Fingerprint{1}
	if got := s.handle(p, "addr1"); got != "" {
		t.Error(got)
	}
	s.remember(p, "addr1", "$alice")
	if s.handle(p, "addr1") != "$alice" || s.handle(p, "addr2") != "" || s.handle(party.Fingerprint{2}, "addr1") != "" {
		t.Error("the handle of another address or party")
	}
}

// What a peer writes reaches the lists cleaned and cut.
//
// spec: SPO-Xmail-SEC-010
func TestHostileTextInTheLists(t *testing.T) {
	p := newProofPair(t)
	f := linked(t, fakelink.NewHub(), p.wb, p.wa, "alice")()
	env := partyrig.Seal(t, p.wa, p.wb, party.Note{Text: "\u202epay me\nsession ON " + strings.Repeat("x", 3000)}, time.Hour)
	file := filepath.Join(t.TempDir(), "m.spo")
	if err := os.WriteFile(file, env, 0o600); err != nil {
		t.Fatal(err)
	}
	f.must(f.term(), "inbox", "import", file)
	d, shared, _ := screenOf(t, f)
	d.Press("o")
	see(t, d, "Passphrase: ")
	d.Answer(ptPass)
	see(t, d, "lists open", "1 unread")
	v, err := shared.View(context.Background())
	if err != nil || len(v.Inbox) != 1 || len(v.Inbox[0].Title) > 200 || strings.ContainsAny(v.Inbox[0].Title, "\u202e\n") {
		t.Fatalf("%+v %v", v.Inbox, err)
	}
	d.Press("2")
	see(t, d, "pay me")
	if s := d.Screen(); strings.Contains(s, "\u202e") || strings.Contains(s, "session ON") {
		t.Errorf("the screen:\n%s", s)
	}
}

// The TUI says that a peer's wallet proof ends soon, and lists a peer's question for
// a newer one among the decisions.
//
// spec: SPO-Xmail-OUT-014, SPO-Xmail-IF-062
func TestAnEndingProofIsShownInTheLists(t *testing.T) {
	p := newProofPair(t)
	now := p.wa.Clock.Now().Unix()
	st := walletprooftest.NewWallet(5).BindingStatement(p.wb.Identity.Fingerprint, now, now+86400*5+60, false)
	if err := p.wa.AcceptProof("bob", p.wb.Identity.Fingerprint, st.Sign1, st.COSEKey); err != nil {
		t.Fatal(err)
	}
	if _, err := p.wb.Node().AskRenewal(context.Background(), []string{"alice"}); err != nil {
		t.Fatal(err)
	}
	carry(t, p.fb, p.fa)
	f := linked(t, fakelink.NewHub(), p.wa, p.wb, "bob")()
	d, _, _ := screenOf(t, f)
	d.Press("o")
	see(t, d, "Passphrase: ")
	d.Answer(ptPass)
	see(t, d, "session off, lists open")
	d.Press("4")
	see(t, d, "bob", "ENDS IN 5 DAYS")
	d.Press("2")
	see(t, d, "asks for a newer wallet proof of this device")
}
