package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
)

// The screens that ask, drawn: forms, the run in each of its states, the file
// picker, a step of the guided import and the next steps. Their snapshots are in
// testdata/screens beside those of look_test.go, written the same way (-update)
// and, with SPO_TUI_EVIDENCE, as evidence.

// askRig is lookRig with a tree of its own: the desk rig's, and commands that
// work until cancelled, ask with hostile words and fail with them.
func askRig(t *testing.T, themeName string, w, h int) *deskRig {
	t.Helper()
	r := &deskRig{harness: &harness{t: t, ch: make(chan tea.Msg, 1024)}}
	factory := func(term Terminal, out, errw io.Writer) (*cobra.Command, error) {
		root, err := r.tree(term, out, errw)
		root.AddCommand(
			&cobra.Command{Use: "wait", Short: "Works until cancelled", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
				for i := 1; i <= 40; i++ {
					fmt.Fprintf(out, "checked block %d of the epoch\n", i)
				}
				<-cmd.Context().Done()
				return cmd.Context().Err()
			}},
			&cobra.Command{Use: "asks-hostile", Short: "Asks in hostile words", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
				_, err := term.ReadLine(cmd.Context(), "Sign "+hostile+"? [y/N] ")
				return err
			}},
			&cobra.Command{Use: "fails-hostile", Short: "Fails in hostile words", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
				return errors.New("refused: " + hostile + "\n- first reason " + hostile + "\n- second reason")
			}},
		)
		return root, err
	}
	m, err := newModel(Options{Factory: factory, Desk: r, Theme: themeName, Glyphs: "unicode", Motion: "off",
		Getenv: func(string) string { return "" },
		Status: func() Status {
			return Status{Workspace: "/home/op/pools/quartz", Network: "mainnet", Mode: "online", State: "sealed"}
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

// hintRig is a rig of the commands with hints (names, files), drawn in a theme.
func hintRig(t *testing.T, themeName string, w, h int) *harness {
	t.Helper()
	hh := &harness{t: t, ch: make(chan tea.Msg, 64)}
	names := func(context.Context, *secret.Buffer) (map[string][]string, error) { return testNames, nil }
	m, err := newModel(Options{Factory: hintFactory, Names: names, StartDir: t.TempDir(), Theme: themeName, Glyphs: "unicode", Motion: "off",
		Getenv: func(string) string { return "" },
		Status: func() Status {
			return Status{Workspace: "/home/op/pools/quartz", Network: "preview", Mode: "online", State: "sealed"}
		}},
		func(msg tea.Msg) { hh.ch <- msg })
	if err != nil {
		t.Fatal(err)
	}
	hh.m = m
	m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	return hh
}

// approve starts the approval of a request whose review is rows long.
func approve(r *deskRig, rows int) {
	r.rows = rows
	n := r.m.top.find([]string{"party", "approve"})
	r.m.launch(n, "spo party approve -- aaaa", []string{"party", "approve", "aaaa"}, nil)
	r.shows("Sign aaaa? [y/N]")
}

// readAll pages through a review until all of it was on the screen.
func readAll(r *deskRig) {
	for i := 0; i < 100 && r.m.run.unread() > 0; i++ {
		r.press("pgdown")
		r.m.render()
	}
}

// fixedPicker is a picker over a listing that does not depend on the disk, for
// a snapshot: a directory, a link waiting for its second enter, files.
func fixedPicker(h *harness) {
	h.open("send")
	h.focus("--in")
	f := h.m.form.fields[h.m.form.cursor]
	h.m.picker = &picker{spec: *f.hint, dir: "/home/op/pools/quartz", field: f, cursor: 2,
		confirm: "/home/op/pools/quartz/archive",
		note:    "archive is a symbolic link to /mnt/cold/archive: press Enter again to use it",
		entries: []pentry{{name: "..", dir: true, parent: true}, {name: "keys", dir: true},
			{name: "archive", dir: true, link: "/mnt/cold/archive"}, {name: "offlineTransfer.json"}, {name: "pool.json"}}}
}

var askScreens = []struct {
	name string
	to   func(t *testing.T, theme string, w, h int) string
}{
	{"form-filled", func(t *testing.T, th string, w, h int) string {
		r := askRig(t, th, w, h)
		r.press("/")
		r.typ("pool register")
		r.press("enter")
		r.typ("quartz")
		r.press("tab")
		r.typ("apay")
		return r.m.render()
	}},
	{"form-tried", func(t *testing.T, th string, w, h int) string {
		r := askRig(t, th, w, h)
		r.press("/")
		r.typ("pool register")
		r.press("enter", "tab")
		r.typ("apay")
		r.press("ctrl+r")
		return r.m.render()
	}},
	{"form-complete", func(t *testing.T, th string, w, h int) string {
		hh := hintRig(t, th, w, h)
		hh.open("send")
		hh.typ("a")
		hh.press("tab", "tab")
		return hh.m.render()
	}},
	{"run-running", func(t *testing.T, th string, w, h int) string {
		r := askRig(t, th, w, h)
		r.press("/")
		r.typ("wait")
		r.press("enter", "ctrl+r")
		r.shows("checked block 40")
		return r.m.render()
	}},
	{"run-confirm", func(t *testing.T, th string, w, h int) string {
		r := askRig(t, th, w, h)
		r.press("/")
		r.typ("vault confirm")
		r.press("enter", "ctrl+r")
		r.shows("Proceed? [y/N]")
		r.typ("y")
		return r.m.render()
	}},
	{"run-secret", func(t *testing.T, th string, w, h int) string {
		r := askRig(t, th, w, h)
		r.press("/")
		r.typ("vault unlock")
		r.press("enter", "ctrl+r")
		r.shows("Passphrase:")
		r.typ("hunter2")
		return r.m.render()
	}},
	{"run-review-unread", func(t *testing.T, th string, w, h int) string {
		r := askRig(t, th, w, h)
		approve(r, 120)
		r.press("pgdown")
		return r.m.render()
	}},
	{"run-review-read", func(t *testing.T, th string, w, h int) string {
		r := askRig(t, th, w, h)
		approve(r, 120)
		readAll(r)
		return r.m.render()
	}},
	{"run-failed", func(t *testing.T, th string, w, h int) string {
		r := askRig(t, th, w, h)
		r.press("/")
		r.typ("vault confirm")
		r.press("enter", "ctrl+r")
		r.shows("Proceed? [y/N]")
		r.press("enter")
		r.shows("declined")
		return r.m.render()
	}},
	{"picker", func(t *testing.T, th string, w, h int) string {
		hh := hintRig(t, th, w, h)
		fixedPicker(hh)
		return hh.m.render()
	}},
	{"import-select", func(t *testing.T, th string, w, h int) string {
		hh, _ := newImportHarness(t)
		hh.m.look.Theme, hh.m.look.ASCII = th, false
		hh.m.status = Status{Workspace: "/home/op/pools/quartz", Network: "mainnet", Mode: "online", State: "sealed"}
		hh.m.setLook()
		hh.m.Update(tea.WindowSizeMsg{Width: w, Height: h})
		hh.open("workspace", "import")
		hh.press("ctrl+g", "a")
		hh.typeLine("/w/pool")
		hh.press("enter", "a")
		hh.typeLine("/w/wallets")
		hh.press("enter", "+", "enter")
		hh.until("the discovery", hh.atImport(stSelect))
		hh.press("space")
		return hh.m.render()
	}},
	{"next", func(t *testing.T, th string, w, h int) string {
		r := askRig(t, th, w, h)
		r.m.offerNext("The collection is complete: finish it with spo pool register quartz apay\n" +
			"Next: spo inbox read 2bb5, then spo message bob TEXT.")
		return r.m.render()
	}},
}

// The screens that ask, in mono at 80x24 and 120x36 and in dark at 120x36.
//
// spec: SPO-Xmail-IF-720, SPO-Xmail-IF-721, SPO-Xmail-IF-722, SPO-Xmail-IF-723, SPO-Xmail-IF-724, SPO-Xmail-IF-725, SPO-Xmail-IF-726
func TestAskScreenSnapshots(t *testing.T) {
	for _, sc := range askScreens {
		for _, size := range [][2]int{{80, 24}, {120, 36}} {
			s := sc.to(t, "mono", size[0], size[1])
			name := sc.name + "-mono-" + itoa(size[0]) + "x" + itoa(size[1])
			checkFrame(t, sc.name, s, size[0], size[1])
			snapshot(t, name+".txt", ansi.Strip(s))
			evidence(name, s)
		}
		s := sc.to(t, "dark", 120, 36)
		checkFrame(t, sc.name, s, 120, 36)
		snapshot(t, sc.name+"-dark-120x36.ansi", s)
		evidence(sc.name+"-dark-120x36", s)
	}
}

// What each screen says, in words, in mono: a word for every state, never a
// colour alone.
//
// spec: SPO-Xmail-IF-720, SPO-Xmail-IF-721, SPO-Xmail-IF-722, SPO-Xmail-IF-723, SPO-Xmail-IF-724, SPO-Xmail-IF-725, SPO-Xmail-IF-726, SPO-Xmail-SEC-701, SPO-Xmail-SEC-720, SPO-Xmail-SEC-721
func TestAskScreensSayItInWords(t *testing.T) {
	want := map[string][]string{
		"form-filled":       {"spo pool register", "* required", "> payer", "[ Run ]", "── Command", "$ spo pool register -- quartz apay"},
		"form-tried":        {"* required: empty", "cannot run yet: 1 required field is empty", "<pool> is required"},
		"form-complete":     {"tab completes: ", "[alice]", "alpha", "Optional (3)", "tab completes the name"},
		"run-running":       {"[running]", "$ spo wait", "[rows ", "of 41]", "checked block 40", "running"},
		"run-confirm":       {"[asks]", "Question from the command", "Proceed? [y/N]", "> y_", "enter answer", "esc cancel"},
		"run-secret":        {"[asks]", "Secret", "not even its length", "> " + hiddenMask + "_"},
		"run-review-unread": {"[MAINNET: real funds]", "Read to the end before you can approve:", "rows seen", "pgdn reads on", "Sign aaaa? [y/N]"},
		"run-review-read":   {"[MAINNET: real funds]", "all 123 rows were on the screen", "123 of 123 rows seen"},
		"run-failed":        {"[failed · exit 1]", "spo: declined: nothing was changed", "e takes you back to the form"},
		"picker":            {"choose a file (.json)", "/ › home › op › pools › quartz", "> link  archive/ -> /mnt/cold/archive", "dir   keys/", "file  pool.json", "up    ../", "press Enter again", "hidden not shown"},
		"import-select":     {"Guided import: spo workspace import", "Step 2 of 4: choose what to import", "> [x] pool", "[-] wallet bad", "the signing key does not belong"},
		"next":              {"Next steps named by the text (3)", "> spo pool register quartz apay", "Register", "spo inbox read 2bb5", "Read", "nothing runs before you run it"},
	}
	for _, sc := range askScreens {
		s := ansi.Strip(sc.to(t, "mono", 120, 36))
		for _, w := range want[sc.name] {
			if !strings.Contains(s, w) {
				t.Errorf("%s lacks %q:\n%s", sc.name, w, s)
			}
		}
	}
	// the secret's mask is the same whatever was typed: no length
	short, long := askRig(t, "mono", 80, 24), askRig(t, "mono", 80, 24)
	for r, typed := range map[*deskRig]string{short: "a", long: "correct horse battery staple"} {
		r.press("/")
		r.typ("vault unlock")
		r.press("enter", "ctrl+r")
		r.shows("Passphrase:")
		r.typ(typed)
	}
	if a, b := ansi.Strip(short.m.render()), ansi.Strip(long.m.render()); a != b {
		t.Errorf("the screen tells how long a secret is:\n%s\n%s", a, b)
	}
	// another network than mainnet is named, in a neutral badge, and a question
	// that signs nothing has no badge
	for _, net := range []string{"preview", "preprod"} {
		short.m.status.Network = net
		if b := ansi.Strip(short.m.networkBadge()); b != "["+net+"]" {
			t.Errorf("the badge of %s is %q", net, b)
		}
	}
	if short.m.run.signs(short.m.run.prompt) {
		t.Error("the question for a passphrase is taken for one that signs")
	}
}

// outputRow is "row N" of the review the desk rig prints, as it is drawn: its
// number, or -1.
var outputRow = regexp.MustCompile(`^row (\d+)\s`)

// With the head, the banner, the bar and the question drawn around it, the
// review still counts exactly the rows of the output that were on the screen: at
// every page the rows it counts as seen end at the last output row drawn, a yes
// is refused until the last row was drawn, and taken after.
//
// spec: SPO-Xmail-SEC-015, SPO-Xmail-SEC-720
func TestTheGateCountsOnlyTheOutputWithTheChromeInPlace(t *testing.T) {
	const rows = 120
	for _, th := range []string{"mono", "dark"} {
		for _, size := range [][2]int{{80, 24}, {120, 36}} {
			r := askRig(t, th, size[0], size[1])
			approve(r, rows)
			run := r.m.run
			prev := 0
			for step := 0; ; step++ {
				screen := r.m.render()
				lines := strings.Split(screen, "\n")
				if len(lines) != size[1] {
					t.Fatalf("%s %v: %d rows", th, size, len(lines))
				}
				last := -1
				for _, l := range lines {
					if m := outputRow.FindStringSubmatch(ansi.Strip(l) + " "); m != nil {
						last, _ = strconv.Atoi(m[1])
					}
				}
				// The output is "approve aaaa", two rows of warnings, then row 0
				// to row 119. Seen is the most that was ever on the screen: before
				// the question came, the output had its rows too (step 0).
				drawn := 3 + last + 1
				if last >= 0 && (run.seen < drawn || step > 0 && run.seen != max(prev, drawn)) {
					t.Fatalf("%s %v step %d: %d rows counted as seen, %d drawn, %d before:\n%s", th, size, step, run.seen, drawn, prev, ansi.Strip(screen))
				}
				prev = run.seen
				if run.page < 1 || run.page > ui.BodyRows(size[1]) {
					t.Fatalf("%s %v: a page of %d rows", th, size, run.page)
				}
				run.prompt.line.set("y")
				why, refused := run.refusesYes(run.prompt)
				if last < rows-1 && !refused {
					t.Fatalf("%s %v step %d: yes taken with output row %d the last on the screen", th, size, step, last)
				}
				if last == rows-1 {
					if refused {
						t.Fatalf("%s %v: yes refused with the last row on the screen: %s", th, size, why)
					}
					if !strings.Contains(ansi.Strip(screen), "all 123 rows were on the screen") {
						t.Errorf("%s %v: the banner does not say it was read:\n%s", th, size, ansi.Strip(screen))
					}
					break
				}
				if !strings.Contains(ansi.Strip(screen), fmt.Sprintf("%d of 123 rows seen", run.seen)) {
					t.Errorf("%s %v step %d: the banner does not count what was seen (%d):\n%s", th, size, step, run.seen, ansi.Strip(screen))
				}
				run.prompt.line.reset()
				if step > 60 {
					t.Fatalf("%s %v: never read to the end", th, size)
				}
				// end counts nothing that was not drawn; pgdown reads on
				seen := run.seen
				r.press("end")
				r.m.render()
				if run.seen != seen {
					t.Fatalf("%s %v: end counted %d rows that were not drawn", th, size, run.seen-seen)
				}
				r.press("pgdown")
			}
			run.prompt.line.set("y")
			r.press("enter")
			r.shows("answer y", "done")
		}
	}
}

// Hostile text in a command's question, a field's value, a file name and an
// error reaches the screens that ask with no control sequence of its own, in
// every theme.
//
// spec: SPO-Xmail-SEC-703, SPO-Xmail-SEC-722
func TestHostileTextIsInertOnTheScreensThatAsk(t *testing.T) {
	dir := t.TempDir()
	name := "pool" + hostile + ".json"
	if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
		t.Skipf("this file system takes no such name: %v", err)
	}
	if err := os.Symlink(hostile, filepath.Join(dir, "link"+hostile+".json")); err != nil {
		t.Fatal(err)
	}
	for _, th := range []string{"mono", "dark", "light"} {
		var screens []string
		r := askRig(t, th, 120, 36)
		r.press("/")
		r.typ("asks-hostile")
		r.press("enter", "ctrl+r")
		r.shows("Question from the command")
		screens = append(screens, r.m.render())
		r.press("esc")
		r.shows("cancelled")
		r.press("esc", "/")
		r.typ("fails-hostile")
		r.press("enter", "ctrl+r")
		r.shows("failed")
		screens = append(screens, r.m.render())
		r.press("e")
		r.press("esc", "/")
		r.typ("pool register")
		r.press("enter")
		r.typ("quartz" + hostile)
		r.press("tab")
		screens = append(screens, r.m.render())

		hh := hintRig(t, th, 120, 36)
		hh.m.opts.StartDir = dir
		hh.open("send")
		hh.typ("a" + hostile)
		screens = append(screens, hh.m.render())
		hh.focus("--in")
		hh.press("ctrl+o")
		if hh.m.picker == nil {
			t.Fatal("no picker")
		}
		for i, e := range hh.m.picker.entries {
			if e.link != "" {
				hh.m.picker.cursor = i
			}
		}
		hh.press("enter") // the link's target, in a banner
		screens = append(screens, hh.m.render())
		for i, s := range screens {
			assertInert(t, th+" screen "+itoa(i), s)
		}
		if s := ansi.Strip(screens[3]); !strings.Contains(s, "send") {
			t.Errorf("%s: no form:\n%s", th, s)
		}
	}
}
