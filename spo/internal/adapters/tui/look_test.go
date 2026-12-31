package tui

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/workflow"
)

// -update writes the snapshots of testdata/screens anew.
var update = flag.Bool("update", false, "write the screen snapshots of testdata/screens")

// lookRig is a desk rig drawn in a theme named, with glyphs and no motion.
func lookRig(t *testing.T, themeName string, empty bool, w, h int) *deskRig {
	t.Helper()
	r := &deskRig{harness: &harness{t: t, ch: make(chan tea.Msg, 512)}}
	m, err := newModel(Options{Factory: r.tree, Desk: r, Theme: themeName, Glyphs: "unicode", Motion: "off",
		Getenv: func(string) string { return "" },
		Lock:   &LockOptions{Command: []string{"party", "review", "x"}},
		Status: func() Status {
			return Status{Workspace: "/home/op/pools/quartz", Network: "mainnet", Mode: "online", State: "sealed", Empty: empty}
		}}, func(msg tea.Msg) { r.ch <- msg })
	if err != nil {
		t.Fatal(err)
	}
	r.m = m
	m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	t.Cleanup(func() {
		m.Wipe()
		if !m.wait(5 * time.Second) {
			t.Error("a command did not end")
		}
	})
	return r
}

// snapshot compares a screen with testdata/screens/name, or writes it with
// -update.
func snapshot(t *testing.T, name, screen string) {
	t.Helper()
	path := filepath.Join("testdata", "screens", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(screen), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (go test -run %s -update writes it)", err, t.Name())
	}
	if string(want) != screen {
		t.Errorf("%s changed; the screen is now:\n%s", name, screen)
	}
}

// screens are the screens the snapshots take, each reached from a fresh rig.
var lookScreens = []struct {
	name  string
	empty bool
	to    func(r *deskRig)
}{
	{"menu", false, func(r *deskRig) {}},
	{"group", false, func(r *deskRig) {
		toParty(r)
	}},
	{"context", false, func(r *deskRig) { r.typ("jj"); r.press("enter") }},
	{"workflow", false, func(r *deskRig) {
		openSessionWith(r, flowView0())
		r.m.startFlow(workflow.Find("register"), workflow.Values{"pool": "quartz", "wallet": "main"})
	}},
	{"workflow-asks", false, func(r *deskRig) {
		openSessionWith(r, flowView0())
		r.m.startFlow(workflow.Find("send"), workflow.Values{"wallet": "main"})
	}},
	{"welcome", true, func(r *deskRig) {}},
	{"palette", false, func(r *deskRig) { r.press("/"); r.typ("reg") }},
	{"help", false, func(r *deskRig) { r.press("?") }},
	{"lock", false, func(r *deskRig) { r.m.engage() }},
	{"form", false, func(r *deskRig) { r.press("/"); r.typ("pool register"); r.press("enter") }},
	{"question", false, func(r *deskRig) {
		r.press("s")
		r.shows("Passphrase")
		r.typ("x")
		r.press("enter")
		r.shows("session ON")
		r.press("1", "q")
	}},
	{"inbox", false, func(r *deskRig) { openSession(r); r.press("2") }},
	{"peers", false, func(r *deskRig) { openSession(r); r.press("4") }},
	{"activity", false, func(r *deskRig) { openSession(r); r.press("5") }},
	{"thread", false, func(r *deskRig) { openSession(r); r.press("4", "enter"); r.shows("Conversation with bob") }},
	{"home", false, func(r *deskRig) { openSessionWith(r, attentionView()); r.press("1") }},
	{"home-ok", false, func(r *deskRig) { openSessionWith(r, calmView()); r.press("1") }},
	{"inbox-empty", false, func(r *deskRig) { openSessionWith(r, calmView()); r.press("2") }},
	{"outbox", false, func(r *deskRig) { openSessionWith(r, attentionView()); r.press("3") }},
	{"run", false, func(r *deskRig) {
		r.press("/")
		r.typ("greet")
		r.press("enter")
		r.typ("bob")
		r.press("ctrl+r")
		r.shows("done")
	}},
}

// toParty enters the group party from the search, which lists every command.
func toParty(r *deskRig) {
	r.press("/")
	for i, e := range r.m.entries() {
		if e.n != nil && e.n.name() == "party" {
			r.m.cursors[r.m.cursorKey()] = i
		}
	}
	r.press("enter")
}

// openSession starts the session of the rig with a peer, an inbox and a conversation.
func openSession(r *deskRig) {
	r.set(uidesk.View{Linked: true, State: "open for writing",
		Peers: []uidesk.Peer{{ID: "p1", Name: "bob", Online: true, Proof: "wallet proven"}, {ID: "p2", Name: "carol", Proof: "no proof"}},
		Inbox: []uidesk.Item{{ID: "i1", Kind: uidesk.Note, Peer: "bob", Title: "relay two is ready", Unread: true}, {ID: "i2", Kind: uidesk.Note, Peer: "carol", Title: "see you at the epoch boundary"}},
		Msgs:  []uidesk.Msg{{Peer: "p1", Text: "relay two is ready"}, {Peer: "p1", Mine: true, Text: "thanks", State: uidesk.StateDelivered}}})
	r.press("s")
	r.shows("Passphrase")
	r.typ("x")
	r.press("enter")
	r.shows("session ON")
}

// The screens in mono, stripped of their attributes, at the two sizes the frame
// lays out for (compact and roomy); and the same screens in the dark theme with
// their escapes, at 120x36.
//
// spec: SPO-Xmail-IF-701, SPO-Xmail-IF-703, SPO-Xmail-IF-704, SPO-Xmail-SEC-702
func TestScreenSnapshots(t *testing.T) {
	for _, sc := range lookScreens {
		for _, size := range [][2]int{{80, 24}, {120, 36}} {
			r := lookRig(t, "mono", sc.empty, size[0], size[1])
			sc.to(r)
			s := r.m.render()
			checkFrame(t, sc.name, s, size[0], size[1])
			snapshot(t, sc.name+"-mono-"+itoa(size[0])+"x"+itoa(size[1])+".txt", ansi.Strip(s))
			evidence(sc.name+"-mono-"+itoa(size[0])+"x"+itoa(size[1]), s)
		}
		r := lookRig(t, "dark", sc.empty, 120, 36)
		sc.to(r)
		s := r.m.render()
		checkFrame(t, sc.name, s, 120, 36)
		snapshot(t, sc.name+"-dark-120x36.ansi", s)
		evidence(sc.name+"-dark-120x36", s)
	}
}

var sgr = regexp.MustCompile(`\x1b\[[0-9;:]*m`)

// checkFrame: a screen has exactly its rows, none wider than the content.
func checkFrame(t *testing.T, name, s string, w, h int) {
	t.Helper()
	rows := strings.Split(s, "\n")
	if len(rows) != h {
		t.Errorf("%s at %dx%d: %d rows", name, w, h, len(rows))
	}
	for i, row := range rows {
		if n := ansi.StringWidth(row); n > w-1 {
			t.Errorf("%s at %dx%d: row %d is %d wide: %q", name, w, h, i, n, ansi.Strip(row))
		}
	}
}

// The lock shows nothing of the workspace: no path, no network badge, no mode,
// no list; mainnet is a warning badge with its word everywhere else.
//
// spec: SPO-Xmail-SEC-702
func TestTheLockShowsNothingOfTheWorkspace(t *testing.T) {
	for _, th := range []string{"mono", "dark", "light"} {
		r := lookRig(t, th, false, 120, 36)
		menu := ansi.Strip(r.m.render())
		if !strings.Contains(menu, "MAINNET") {
			t.Errorf("%s: the network badge is not on the menu:\n%s", th, menu)
		}
		r.m.engage()
		s := ansi.Strip(r.m.render())
		for _, no := range []string{"quartz", "pools", "MAINNET", "mainnet", "online", "sealed", "Inbox", "session"} {
			if strings.Contains(s, no) {
				t.Errorf("%s: the lock shows %q:\n%s", th, no, s)
			}
		}
		if !strings.Contains(s, "spo · locked") || !strings.Contains(s, "enter unlock") {
			t.Errorf("%s: no lock:\n%s", th, s)
		}
	}
}

// Below 40x10 there is a notice, and nothing of the screen.
//
// spec: SPO-Xmail-IF-701
func TestASmallTerminalGetsANotice(t *testing.T) {
	for _, size := range [][2]int{{39, 24}, {80, 9}, {20, 5}} {
		r := lookRig(t, "dark", false, size[0], size[1])
		s := ansi.Strip(r.m.render())
		if !strings.Contains(s, "40x10") || strings.Contains(s, "Home") || strings.Contains(s, "quartz") {
			t.Errorf("%dx%d: %q", size[0], size[1], s)
		}
		for _, row := range strings.Split(r.m.render(), "\n") {
			if ansi.StringWidth(row) > max(size[0]-1, 4) {
				t.Errorf("%dx%d: a row is %d wide", size[0], size[1], ansi.StringWidth(row))
			}
		}
	}
	r := lookRig(t, "mono", false, 40, 10)
	if s := ansi.Strip(r.m.render()); strings.Contains(s, "40x10") || !strings.Contains(s, "Home") {
		t.Errorf("40x10 is drawn:\n%s", s)
	}
}

// hostile is what a peer, a command or a file may say to the terminal: an escape
// that clears the screen, a C1 control, a bidirectional override, an OSC 8 link
// and a title.
const hostile = "ok\x1b[2J\x9b31m\u202ekcatta\x1b]8;;https://evil.example\x07link\x1b]8;;\x07\x1b]0;title\x07end"

// Text from outside is cleaned before it is styled, in every theme: a peer's
// name and message, an inbox title, a field value and a command's output reach
// the screen with no control sequence of their own.
//
// spec: SPO-Xmail-SEC-703, SPO-Xmail-SEC-013
func TestHostileTextIsInertInEveryTheme(t *testing.T) {
	for _, th := range []string{"mono", "dark", "light"} {
		r := lookRig(t, th, false, 140, 34)
		r.set(uidesk.View{Linked: true,
			Peers: []uidesk.Peer{{ID: "p1", Name: "bob" + hostile, Online: true, Proof: hostile}},
			Inbox: []uidesk.Item{{ID: "i1", Kind: uidesk.Note, Peer: "bob" + hostile, Title: "title " + hostile, Unread: true}},
			Msgs:  []uidesk.Msg{{Peer: "p1", Text: "hello " + hostile}}})
		r.press("s")
		r.shows("Passphrase")
		r.typ("x")
		r.press("enter")
		r.shows("session ON")
		var screens []string
		r.press("2")
		screens = append(screens, r.m.render())
		r.press("4")
		screens = append(screens, r.m.render())
		r.press("enter")
		r.shows("Conversation with bob")
		screens = append(screens, r.m.render())
		r.press("esc", "1", "/")
		r.typ("message")
		r.press("enter")
		r.typ("bob" + hostile)
		screens = append(screens, r.m.render())
		r.press("esc", "esc")
		for _, s := range screens {
			assertInert(t, th, s)
		}
		// peer text keeps its bar, on every row
		if s := ansi.Strip(screens[2]); !strings.Contains(s, "| hello ok") {
			t.Errorf("%s: the peer's text has no bar:\n%s", th, s)
		}
	}
	// a command's output
	h := newHarness(t)
	h.m.th = lookRig(t, "dark", false, 80, 24).m.th
	h.m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	h.open("vault", "evil")
	h.press("ctrl+r")
	h.until("the run ends", h.done)
	assertInert(t, "dark", h.m.render())
}

// assertInert: the only escapes are SGR (styles), and the text of the hostile
// sequences is not there.
func assertInert(t *testing.T, th, s string) {
	t.Helper()
	rest := sgr.ReplaceAllString(s, "")
	// what is left of a sequence once its introducer is gone is text, and inert
	for _, bad := range []string{"\x1b", "\x9b", "\u009b", "\u202e", "\x07"} {
		if strings.Contains(rest, bad) {
			t.Errorf("%s: %q reached the screen:\n%q", th, bad, s)
		}
	}
}

// The palette: subsequence matches, word starts and runs count, a command named
// what was typed comes first, and the matched characters are known.
//
// spec: SPO-Xmail-IF-703
func TestThePaletteScorer(t *testing.T) {
	for _, tc := range []struct{ q, s string }{{"plr", "pool register"}, {"POOL", "pool register"}, {"wn", "wallet new"}} {
		if _, at, ok := fuzzy(tc.q, tc.s); !ok || len(at) != len([]rune(tc.q)) {
			t.Errorf("%q in %q: %v %v", tc.q, tc.s, at, ok)
		}
	}
	if _, _, ok := fuzzy("rp", "pool register"); ok {
		t.Error("the letters out of order matched")
	}
	// a word start beats the middle of a word, a run beats letters apart
	a, _, _ := fuzzy("reg", "pool register")
	b, _, _ := fuzzy("reg", "porewgx")
	if a <= b {
		t.Errorf("a run at a word start scores %d, letters apart %d", a, b)
	}
	if _, at, _ := fuzzy("pr", "pool register"); at[0] != 0 || at[1] != 5 {
		t.Errorf("the word starts are not taken: %v", at)
	}
	pm, ok := matchEntry("session", "session", "Meet")
	pn, _ := matchEntry("session", "session ls", "List")
	pt, _ := matchEntry("session", "party", "Start a session with peers")
	if !ok || pm.tier != tierExact || pn.tier != tierPrefix || pt.tier != tierText {
		t.Errorf("tiers: %+v %+v %+v", pm, pn, pt)
	}
	if _, ok := matchEntry("zzz", "pool register", "Register a pool"); ok {
		t.Error("nothing matched and it was found")
	}
	// letters scattered across a long description do not match it
	if _, ok := matchEntry("xyz", "pool", "x and y are the zones of this"); ok {
		t.Error("scattered letters in the description matched")
	}

	// in the tree: a command named the query first, before one that mentions it
	r := newDeskRig(t, false)
	r.press("/")
	r.typ("session")
	es := r.m.entries()
	if len(es) == 0 || es[0].label != "session" {
		t.Fatalf("not first: %v", labels(es))
	}
	r.press("esc", "/")
	r.typ("pool register")
	if es := r.m.entries(); len(es) == 0 || es[0].label != "pool register" {
		t.Fatalf("not first: %v", labels(es))
	}
	// the matched characters are marked on the screen
	r2 := lookRig(t, "dark", false, 120, 36)
	r2.press("/")
	r2.typ("preg")
	if s := r2.m.render(); !strings.Contains(ansi.Strip(s), "pool register") || !strings.Contains(s, ";4m") {
		t.Errorf("the match is not marked:\n%q", s)
	}
	// opening a result ends the search (T-04)
	r.press("enter")
	if r.m.filtering || !r.m.filter.empty() || r.m.screen != scForm {
		t.Error("the search is still open after opening a command")
	}
}

func labels(es []entry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.label)
	}
	return out
}

// The menu: a breadcrumb of the groups entered, and at 100 columns and more the
// detail of the entry under the cursor, from the command's own metadata.
//
// spec: SPO-Xmail-IF-704
func TestTheMenuTree(t *testing.T) {
	r := lookRig(t, "mono", false, 120, 36)
	toParty(r)
	s := ansi.Strip(r.m.render())
	if !strings.Contains(s, "commands › party") || !strings.Contains(s, "Usage") || !strings.Contains(s, "spo party approve ID") {
		t.Errorf("no breadcrumb or detail:\n%s", s)
	}
	r.m.Update(tea.WindowSizeMsg{Width: 99, Height: 36})
	if s := ansi.Strip(r.m.render()); strings.Contains(s, "Usage") {
		t.Errorf("a detail pane below 100 columns:\n%s", s)
	}
}

// evidence writes a screen, stripped and with its escapes, to the directory
// SPO_TUI_EVIDENCE names: screens to look at, kept out of the repository.
func evidence(name, screen string) {
	dir := os.Getenv("SPO_TUI_EVIDENCE")
	if dir == "" {
		return
	}
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(filepath.Join(dir, name+".txt"), []byte(ansi.Strip(screen)), 0o644)
	_ = os.WriteFile(filepath.Join(dir, name+".ansi"), []byte(screen), 0o644)
}
