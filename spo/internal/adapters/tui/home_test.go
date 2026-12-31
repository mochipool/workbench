package tui

import (
	"io"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/workflow"
)

var homeT0 = time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)

func kesNext(name string) *uidesk.Command {
	return &uidesk.Command{Path: []string{"pool", "kes", "generate"}, Args: []string{name}}
}

// attentionView is an open workspace with something of every kind to attend to.
func attentionView() uidesk.View {
	unread := uidesk.Item{ID: "n1", Kind: uidesk.Note, Peer: "carol", Title: "see you at the epoch boundary", Unread: true, At: homeT0.Add(-time.Hour),
		Reply: &uidesk.Command{Path: []string{"message"}, Args: []string{"carol"}}}
	req := request("aaaa")
	req.At, req.Until, req.Slot, req.Unread = homeT0.Add(-2*time.Hour), homeT0.Add(30*time.Hour), 4242, false
	return uidesk.View{Linked: true, State: "open for writing", At: homeT0,
		Peers: []uidesk.Peer{{ID: "p1", Name: "bob", Online: true, Proof: "wallet proven"}, {ID: "p2", Name: "carol", Proof: "no proof", LastSeen: homeT0.Add(-26 * time.Hour)}},
		Inbox: []uidesk.Item{req, unread},
		Outbox: []uidesk.Out{
			{ID: "o1", Peer: "bob", What: "message", At: homeT0.Add(-3 * time.Hour), Status: "delivered at 2026-12-23 06:10"},
			{ID: "o2", Peer: "carol", What: "signing request", At: homeT0.Add(-time.Hour), Until: homeT0.Add(50 * time.Hour), Waiting: true, Status: "waiting: carol has not been online since"},
			{ID: "o3", Peer: "carol", What: "message", At: homeT0.Add(-80 * time.Hour), Status: "expired: carol was not online in time"},
			{ID: "o4", Peer: "bob", What: "wallet proof", At: homeT0.Add(-5 * time.Hour), Status: "refused by bob's device: the proof is older"},
		},
		Msgs: []uidesk.Msg{
			{ID: "o1", Peer: "p1", Mine: true, At: homeT0.Add(-3 * time.Hour), Text: "relay two is up", State: uidesk.StateDelivered},
			{ID: "o2", Peer: "p2", Mine: true, At: homeT0.Add(-time.Hour), Title: "signing request", State: uidesk.StateWaiting, Status: "waiting: carol has not been online since"},
			{ID: "o3", Peer: "p2", Mine: true, At: homeT0.Add(-80 * time.Hour), Text: "are you there", State: uidesk.StateExpired},
			{ID: "o4", Peer: "p1", Mine: true, At: homeT0.Add(-5 * time.Hour), Title: "wallet proof", State: uidesk.StateDeclined},
			{ID: "n1", Peer: "p2", At: homeT0.Add(-time.Hour), Text: "see you at the epoch boundary", Unread: true},
		},
		Glance: &uidesk.Glance{Worst: uidesk.SeverityExpired, Pending: 2, PendingOldest: homeT0.Add(-26 * time.Hour),
			Settle: &uidesk.Command{Path: []string{"tx", "settle"}}, Status: uidesk.Command{Path: []string{"status"}}, ReadAt: homeT0.Add(-15 * time.Minute),
			Pools: []uidesk.PoolGlance{
				{Name: "fine", Severity: uidesk.SeverityOK, Key: 4, ExpiresAt: homeT0.Add(40 * 24 * time.Hour), DaysLeft: 40, Next: kesNext("fine")},
				{Name: "hurry", Severity: uidesk.SeverityUrgent, Key: 3, ExpiresAt: homeT0.Add(53 * time.Hour), DaysLeft: 2, Next: kesNext("hurry")},
				{Name: "later", Severity: uidesk.SeveritySoon, Key: 7, ExpiresAt: homeT0.Add(9 * 24 * time.Hour), DaysLeft: 9, Stored: true, Next: kesNext("later")},
				{Name: "lost", Severity: uidesk.SeverityUnknown, Key: -1, Why: "no certificate was issued in this workspace", Next: kesNext("lost")},
				{Name: "old", Severity: uidesk.SeverityExpired, Key: 1, ExpiresAt: homeT0.Add(-3 * 24 * time.Hour), DaysLeft: -3, Next: kesNext("old")},
			}}}
}

// calmView is an open workspace where nothing needs attention.
func calmView() uidesk.View {
	return uidesk.View{Linked: true, State: "open for writing", At: homeT0,
		Peers: []uidesk.Peer{{ID: "p1", Name: "bob", Online: true, Proof: "wallet proven"}},
		Glance: &uidesk.Glance{Worst: uidesk.SeverityOK, Status: uidesk.Command{Path: []string{"status"}}, ReadAt: homeT0.Add(-time.Minute),
			Pools: []uidesk.PoolGlance{{Name: "fine", Severity: uidesk.SeverityOK, Key: 4, ExpiresAt: homeT0.Add(40 * 24 * time.Hour), DaysLeft: 40, Next: kesNext("fine")}}}}
}

// openSessionWith starts the session of the rig on the view v.
func openSessionWith(r *deskRig, v uidesk.View) {
	r.set(v)
	r.press("s")
	r.shows("Passphrase")
	r.typ("x")
	r.press("enter")
	r.shows("session ON")
}

// homeIDs are the ids of the rows of the block, in order.
func homeIDs(m *model) []string {
	var out []string
	for _, e := range m.entries() {
		if e.home != nil {
			out = append(out, e.home.id)
		}
	}
	return out
}

// onRow puts the cursor of the root on the row of the block with the id.
func onRow(t *testing.T, r *deskRig, id string) {
	t.Helper()
	for i, e := range r.m.entries() {
		if e.home != nil && e.home.id == id {
			r.m.cursors[r.m.cursorKey()] = i
			return
		}
	}
	t.Fatalf("no row %s in %v", id, homeIDs(r.m))
}

// The home opens on what needs the operator: one row for each pool that is not
// ok, worst first, with its badge and its words; the transactions that wait; the
// decisions and the unread mail; when the glance was read, if a while ago. The
// texts are cleaned and cut, never wrapped.
//
// spec: SPO-Xmail-IF-706
func TestTheHomeSaysWhatNeedsAttention(t *testing.T) {
	r := lookRig(t, "mono", false, 80, 24)
	v := attentionView()
	v.Glance.Pools = append(v.Glance.Pools, uidesk.PoolGlance{Name: "evil\x1b[2J" + strings.Repeat("x", 120), Severity: uidesk.SeveritySoon, Key: 9,
		ExpiresAt: homeT0.Add(10 * 24 * time.Hour), DaysLeft: 10})
	openSessionWith(r, v)
	r.press("1")
	if got := strings.Join(homeIDs(r.m), " "); got != "pool:old pool:lost pool:hurry pool:later pool:evil\x1b[2J"+strings.Repeat("x", 120)+" pending decide unread" {
		t.Errorf("rows: %q", got)
	}
	s := ansi.Strip(r.m.render())
	for _, want := range []string{
		"Needs attention · as of 08:45 UTC",
		"[EXPIRED]   old: KES key 001 has expired (2026-12-20)",
		"[UNKNOWN]   lost: when its KES key ends is not known: no certificate",
		"[URGENT]    hurry: KES key 003 expires in 2 days (2026-12-25)",
		"[SOON]      later: KES key 007 expires in 9 days (2027-01-01, the stored date)"[:60],
		"[WAITING]   2 transactions wait for confirmation, the oldest since 2026-12-22 07:00 UTC"[:70],
		"[TO DECIDE] 1 decision waits for you in the inbox.",
		"[UNREAD]    1 unread message is in the inbox.",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q on:\n%s", want, s)
		}
	}
	if strings.Contains(s, "fine:") || strings.Contains(r.m.render(), "\x1b[2J") {
		t.Errorf("an ok pool, or an escape:\n%s", s)
	}
	checkFrame(t, "home", r.m.render(), 80, 24)
	for _, row := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimLeft(row, " >"), "xxxx") {
			t.Errorf("a long name wrapped: %q", row)
		}
	}
	// the date of a soon pool is the stored one
	if !strings.Contains(poolText(v.Glance.Pools[2]), "(2027-01-01, the stored date)") {
		t.Error(poolText(v.Glance.Pools[2]))
	}
	// a glance read a minute ago says no time
	r.set(calmView())
	r.m.reload()
	r.until("the calm view", func() bool { return strings.Contains(ansi.Strip(r.m.render()), "Nothing needs attention.") })
	if s := ansi.Strip(r.m.render()); strings.Contains(s, "as of") || !strings.Contains(s, "[OK]") {
		t.Errorf("the calm home:\n%s", s)
	}
}

// Enter on a row opens what the row names as uidesk allows it: the next step of a
// rotation and the settling of transactions as forms, filled in and not run; the
// decisions and the mail as the inbox; only the overview is run. Without a session
// the home says how to get there.
//
// spec: SPO-Xmail-IF-706, SPO-Xmail-SEC-705
func TestEnterOnTheHomeOpensAndDoesNotRun(t *testing.T) {
	r := newDeskRig(t, false)
	if s := ansi.Strip(r.m.render()); !strings.Contains(s, "[NOT OPEN] Open the workspace: s starts the session") || !strings.Contains(s, "The overview needs the workspace open.") {
		t.Errorf("no word of the way to the overview:\n%s", s)
	}
	if es := r.m.entries(); es[0].home == nil || es[0].home.id != "closed" ||
		es[0].label != "Open the workspace: s starts the session, or enter runs spo status" || !strings.Contains(es[0].short, "asks for the credential") {
		t.Errorf("rows without a session: %v", homeIDs(r.m))
	}
	openSessionWith(r, attentionView())
	r.press("1")
	for _, tc := range []struct{ id, form string }{{"pending", "tx settle"}} {
		onRow(t, r, tc.id)
		r.press("enter")
		if r.m.screen != scForm || r.m.form == nil || r.m.form.node.pathString() != tc.form || r.m.run != nil {
			t.Fatalf("%s: enter did not open the form of %s: screen %v", tc.id, tc.form, r.m.screen)
		}
		r.press("esc", "1")
	}
	// a key that ends opens the workflow that renews it, for that pool, and runs nothing
	onRow(t, r, "pool:hurry")
	r.press("enter")
	if f := r.m.flow; r.m.screen != scFlow || f == nil || f.run.W.ID != workflow.RenewKeys || f.run.Values["pool"] != "hurry" || r.m.run != nil {
		t.Fatalf("the row did not open the workflow:\n%s", ansi.Strip(r.m.render()))
	}
	r.press("esc")
	onRow(t, r, "decide")
	r.press("enter")
	if r.m.screen != scInbox {
		t.Error("the decisions do not lead to the inbox")
	}
	r.press("1")
	if r.did() != "" {
		t.Errorf("something ran: %q", r.did())
	}
	// nothing to attend to: enter shows the whole overview
	r.set(calmView())
	r.m.reload()
	r.until("the calm view", func() bool { return len(homeIDs(r.m)) == 1 && homeIDs(r.m)[0] == "ok" })
	onRow(t, r, "ok")
	r.press("enter")
	r.until("status ran", func() bool { return r.did() == "status" })
}

// What arrives does not move the cursor of the home off the entry it is on: a row
// that comes or goes above it leaves the operator's enter where it was.
//
// spec: SPO-Xmail-SEC-706
func TestWhatArrivesKeepsTheHomeCursor(t *testing.T) {
	r := newDeskRig(t, false)
	openSessionWith(r, attentionView())
	r.press("1")
	onRow(t, r, "pool:hurry")
	v := attentionView()
	v.Glance.Pools = append(v.Glance.Pools, uidesk.PoolGlance{Name: "aaa", Severity: uidesk.SeverityExpired, Key: 2, ExpiresAt: homeT0.Add(-time.Hour), Next: kesNext("aaa")})
	r.set(v)
	r.m.reload()
	r.until("the new row", func() bool { return len(homeIDs(r.m)) == 8 })
	if e := r.m.entries()[r.m.cursor()]; e.home == nil || e.home.id != "pool:hurry" {
		t.Fatalf("the cursor moved to %+v", e)
	}
	// a place below the block keeps its entry too
	for i, e := range r.m.entries() {
		if strings.HasPrefix(e.label, "Money") {
			r.m.cursors[r.m.cursorKey()] = i
		}
	}
	r.set(calmView())
	r.m.reload()
	r.until("the calm view", func() bool { return len(homeIDs(r.m)) == 1 })
	if e := r.m.entries()[r.m.cursor()]; e.label != "Money >" {
		t.Errorf("the cursor moved to %q", e.label)
	}
}

// A pool whose KES key has expired or is urgent is a badge of the status bar on
// every screen; the lock shows none of it.
//
// spec: SPO-Xmail-IF-707, SPO-Xmail-SEC-702
func TestTheKESBadgeIsOnEveryScreen(t *testing.T) {
	for _, th := range []string{"mono", "dark"} {
		r := lookRig(t, th, false, 120, 36)
		openSessionWith(r, attentionView())
		for _, k := range []string{"1", "2", "3", "4", "5"} {
			r.press(k)
			if s := ansi.Strip(r.m.statusLine()); !strings.Contains(s, "KES EXPIRED: old, 1 URGENT") {
				t.Errorf("%s, screen %s: %q", th, k, s)
			}
		}
		r.press("4", "enter")
		if s := ansi.Strip(r.m.statusLine()); !strings.Contains(s, "KES EXPIRED") {
			t.Errorf("%s, the conversation: %q", th, s)
		}
		v := attentionView()
		v.Glance.Pools = v.Glance.Pools[:2] // fine, hurry
		r.set(v)
		r.m.reload()
		r.until("one urgent pool", func() bool { return strings.Contains(ansi.Strip(r.m.statusLine()), "KES URGENT: hurry") })
		r.m.engage()
		if s := ansi.Strip(r.m.render()); strings.Contains(s, "KES") || strings.Contains(s, "hurry") || strings.Contains(s, "attention") {
			t.Errorf("%s: the lock shows the glance:\n%s", th, s)
		}
	}
}

// The lists have columns under a heading row, the state of a line as a badge with
// its word, the place of the cursor and a scroll bar when they are longer than the
// screen, and an empty list says what would fill it and the key that gets there.
//
// spec: SPO-Xmail-IF-708
func TestTheListsHaveColumns(t *testing.T) {
	r := lookRig(t, "mono", false, 80, 24)
	v := attentionView()
	for i := range 40 {
		v.Inbox = append(v.Inbox, uidesk.Item{ID: "x" + itoa(i), Kind: uidesk.Note, Peer: "bob", Title: "note " + itoa(i), At: homeT0})
	}
	openSessionWith(r, v)
	r.press("2")
	s := ansi.Strip(r.m.render())
	for _, want := range []string{"Inbox  1 of 42", "State          When              From            What", "! [TO DECIDE]  30 h left", "* [UNREAD]", "┃"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q on:\n%s", want, s)
		}
	}
	r.press("3")
	s = ansi.Strip(r.m.render())
	for _, want := range []string{"To", "Expires", "[DELIVERED]", "[WAITING]", "[EXPIRED]", "[REFUSED]"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q on:\n%s", want, s)
		}
	}
	r.press("4")
	if s := ansi.Strip(r.m.render()); !strings.Contains(s, "[ONLINE]") || !strings.Contains(s, "[offline]") || !strings.Contains(s, "seen 2026-12-22 07:00") {
		t.Errorf("peers:\n%s", s)
	}
	r.set(calmView())
	r.m.reload()
	r.press("2")
	r.shows("No mail.", "What your peers send arrives here while the session runs")
	r2 := newDeskRig(t, false)
	r2.press("o")
	r2.shows("Passphrase: ")
	r2.press("pw", "enter")
	r2.shows("session off, lists open")
	r2.press("2")
	r2.shows("No mail.", "Start the session (s) to receive what your peers sent.")
	r2.press("3")
	r2.shows("Nothing waits to go out", "peers (4)")
}

// From 100 columns a pane beside a list shows the line under the cursor: a note
// with its conversation, a request with its facts. Drawing it marks nothing read
// and runs nothing.
//
// spec: SPO-Xmail-IF-708, SPO-Xmail-SEC-707
func TestAPreviewChangesNothing(t *testing.T) {
	r := lookRig(t, "dark", false, 140, 36)
	v := attentionView()
	v.Msgs[4].Read = &uidesk.Command{Path: []string{"inbox", "read"}, Args: []string{"n1"}}
	openSessionWith(r, v)
	r.press("2")
	s := ansi.Strip(r.m.render())
	for _, want := range []string{"From bob", "Until", "(30 h left), slot", "4242", "enter shows what would be signed"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in the preview of the request:\n%s", want, s)
		}
	}
	r.press("down")
	s = ansi.Strip(r.m.render())
	for _, want := range []string{"From carol", "Conversation", "| see you at the epoch boundary", "you", "[expired]"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in the preview of the note:\n%s", want, s)
		}
	}
	r.press("4", "down")
	r.m.render()
	r.press("3", "down", "down")
	r.m.render()
	time.Sleep(50 * time.Millisecond)
	for len(r.ch) > 0 {
		r.m.Update(<-r.ch)
	}
	if r.did() != "" || r.m.run != nil || r.m.screen != scOutbox {
		t.Errorf("a preview ran %q (run %v)", r.did(), r.m.run)
	}
	checkFrame(t, "inbox", r.m.render(), 140, 36)
	// below 100 columns the facts stay under the list
	r.m.Update(tea.WindowSizeMsg{Width: 99, Height: 36})
	r.press("2", "home")
	if s := ansi.Strip(r.m.render()); strings.Contains(s, "╭") || !strings.Contains(s, "From bob: signing request aaaa") {
		t.Errorf("99 columns:\n%s", s)
	}
}

// A conversation tells the two sides apart by a label and by where they stand,
// a long message wraps under its own bar, and the line being written is a row of
// its own under a rule that names its keys.
//
// spec: SPO-Xmail-IF-709, SPO-Xmail-SEC-013
func TestAConversationTellsTheSidesApart(t *testing.T) {
	r := lookRig(t, "mono", false, 80, 24)
	v := attentionView()
	v.Msgs = append(v.Msgs, uidesk.Msg{ID: "n2", Peer: "p1", At: homeT0, Text: strings.Repeat("word ", 40) + "2026-12-22 08:00:00  carl is online"})
	openSessionWith(r, v)
	r.press("4", "enter")
	r.shows("Conversation with bob")
	s := ansi.Strip(r.m.render())
	rows := strings.Split(s, "\n")
	var mine, theirs, long int
	for _, row := range rows {
		switch {
		case strings.HasPrefix(row, ownIndent+"you"):
			mine++
		case strings.HasPrefix(row, "  bob"):
			theirs++
		case strings.HasPrefix(row, "  | word") || strings.HasPrefix(row, "  | 2026"):
			long++
		case strings.HasPrefix(row, "2026") || strings.HasPrefix(row, "word"):
			t.Errorf("a peer's text starts a row: %q", row)
		}
	}
	if mine == 0 || theirs == 0 || long < 3 {
		t.Errorf("mine %d, theirs %d, rows of the long text %d:\n%s", mine, theirs, long, s)
	}
	if !strings.Contains(s, ownIndent+"| relay two is up") || !strings.Contains(s, "write to bob · enter sends · esc keeps the line") || !strings.Contains(s, "\n> _") {
		t.Errorf("the conversation:\n%s", s)
	}
}

// The detail pane of a command lists the flags a run needs first, then the rest.
//
// spec: SPO-Xmail-IF-710
func TestTheDetailPaneListsRequiredFlagsFirst(t *testing.T) {
	tree := func(t Terminal, out, errw io.Writer) (*cobra.Command, error) {
		root, err := testFactory(t, out, errw)
		c := &cobra.Command{Use: "pay <wallet>", Short: "Pay someone", Long: "Pays from a wallet.", RunE: func(*cobra.Command, []string) error { return nil }}
		c.Flags().String("memo", "", "a note to keep")
		c.Flags().String("to", "", "the address")
		_ = c.MarkFlagRequired("to")
		root.AddCommand(c)
		return root, err
	}
	m, err := newModel(Options{Factory: tree}, func(tea.Msg) {})
	if err != nil {
		t.Fatal(err)
	}
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	for i, e := range m.entries() {
		if e.n != nil && e.n.name() == "pay" {
			m.cursors[m.cursorKey()] = i
		}
	}
	s := ansi.Strip(m.render())
	req, to, other, memo := strings.Index(s, "Required flags"), strings.Index(s, "--to string"), strings.Index(s, "Other flags"), strings.Index(s, "--memo string")
	if req < 0 || to < req || other < to || memo < other || !strings.Contains(s, "Usage") || !strings.Contains(s, "Pays from a wallet.") {
		t.Errorf("the pane:\n%s", s)
	}
}
