package ui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
)

var (
	dark  = theme.New(theme.Dark, colorprofile.TrueColor, false, true)
	ascii = theme.New(theme.Dark, colorprofile.TrueColor, true, true)
	mono  = theme.New(theme.Mono, colorprofile.TrueColor, false, false)
	monoA = theme.New(theme.Mono, colorprofile.TrueColor, true, false)
	all   = map[string]theme.Theme{"dark": dark, "ascii": ascii, "mono": mono, "mono ascii": monoA,
		"light": theme.New(theme.Light, colorprofile.TrueColor, false, true)}
)

func plain(s string) string { return ansi.Strip(s) }

func widest(t *testing.T, what string, rows []string, w int) {
	t.Helper()
	for _, r := range rows {
		if Width(r) > w {
			t.Errorf("%s: %q is %d columns, more than %d", what, plain(r), Width(r), w)
		}
	}
}

// Truncation and wrapping count a wide rune as two columns and never split one.
//
// spec: SPO-Xmail-IF-701
func TestTextIsMeasuredInColumns(t *testing.T) {
	wide := "日本語のテキスト" // 16 columns
	for name, th := range all {
		for w := 1; w <= 18; w++ {
			if got := Truncate(th, wide, w); Width(got) > w {
				t.Errorf("%s: Truncate(%d) = %q (%d)", name, w, got, Width(got))
			}
			if got := TruncateLeft(th, "/home/operator/"+wide, w); Width(got) > w {
				t.Errorf("%s: TruncateLeft(%d) = %q", name, w, got)
			}
			widest(t, name+" Wrap", Wrap(wide+" and words "+wide, w), max(w, 2))
		}
	}
	if got := Truncate(dark, "abcdef", 4); got != "abc…" {
		t.Errorf("unicode ellipsis: %q", got)
	}
	if got := Truncate(ascii, "abcdefgh", 6); got != "abc..." {
		t.Errorf("ascii ellipsis: %q", got)
	}
	if got := TruncateLeft(dark, "/a/b/cdef", 5); got != "…cdef" {
		t.Errorf("left: %q", got)
	}
	if got := Pad("日本", 6); Width(got) != 6 {
		t.Errorf("Pad: %q", got)
	}
	if got := Wrap("one two three four", 9); strings.Join(got, "|") != "one two|three|four" {
		t.Errorf("Wrap: %q", got)
	}
	if got := Wrap("abcdefghij", 4); strings.Join(got, "|") != "abcd|efgh|ij" {
		t.Errorf("Wrap of a long word: %q", got)
	}
	if got := Wrap("日本語", 1); len(got) != 3 {
		t.Errorf("a rune wider than the row goes alone: %q", got)
	}
	if got := plain(Highlight(dark, "wallet new", []int{0, 7}, dark.Text)); got != "wallet new" {
		t.Errorf("Highlight changed the text: %q", got)
	}
	if got := Highlight(dark, "ab", []int{1}, dark.Text); !strings.Contains(got, dark.Match.Render("b")) {
		t.Errorf("Highlight does not mark the match: %q", got)
	}
}

// A frame has exactly the rows of the terminal and none wider than it, with
// the body rows BodyRows says, a rule each side of the body when it is roomy.
//
// spec: SPO-Xmail-IF-701
func TestFrame(t *testing.T) {
	long := strings.Repeat("x", 300)
	for name, th := range all {
		for _, size := range [][2]int{{40, 10}, {80, 24}, {120, 36}, {160, 30}, {100, 29}} {
			w, h := size[0], size[1]
			body := make([]string, 100)
			for i := range body {
				body[i] = long
			}
			out := Frame{Header: long, Tabs: long, Body: body, Status: long, Keys: long}.Render(th, w, h)
			rows := strings.Split(out, "\n")
			if len(rows) != h {
				t.Errorf("%s %dx%d: %d rows", name, w, h, len(rows))
			}
			widest(t, name, rows, w-1)
			want := h - 4
			if h >= RoomyHeight {
				want = h - 6
				if !strings.Contains(plain(rows[2]), th.Glyphs.Rule) || !strings.Contains(plain(rows[h-3]), th.Glyphs.Rule) {
					t.Errorf("%s %dx%d: no rules", name, w, h)
				}
			}
			if BodyRows(h) != want {
				t.Errorf("BodyRows(%d) = %d", h, BodyRows(h))
			}
		}
	}
	if BodyRows(5) != 3 {
		t.Error("the body keeps three rows")
	}
	n := Notice(mono, "spo: the terminal is 20x5; this screen needs at least 40x10.", 20)
	widest(t, "notice", strings.Split(n, "\n"), 19)
	if !strings.Contains(plain(n), "40x10") {
		t.Errorf("notice: %q", n)
	}
}

// Mainnet's badge is in capitals on the warning tone; any other network has the
// calm one; the word is there in every theme.
//
// spec: SPO-Xmail-SEC-702
func TestNetworkBadge(t *testing.T) {
	for _, n := range []string{"preview", "preprod", "sanchonet", "custom"} {
		if NetworkTone(n) == theme.Warn {
			t.Errorf("%s has the warning tone", n)
		}
	}
	for _, n := range []string{"mainnet", "Mainnet", " mainnet "} {
		if NetworkTone(n) != theme.Warn {
			t.Errorf("%q is not in the warning tone", n)
		}
	}
	for name, th := range all {
		main, test := NetworkBadge(th, "mainnet"), NetworkBadge(th, "preview")
		if !strings.Contains(plain(main), "MAINNET") || !strings.Contains(plain(test), "preview") {
			t.Errorf("%s: the word is missing: %q %q", name, main, test)
		}
		if main == strings.Replace(test, "preview", "MAINNET", 1) {
			t.Errorf("%s: mainnet is drawn as a test network", name)
		}
	}
	if !strings.Contains(NetworkBadge(dark, "mainnet"), "48;2;224;175;104") {
		t.Errorf("dark mainnet is not on the warning colour: %q", NetworkBadge(dark, "mainnet"))
	}
	if plain(NetworkBadge(mono, "mainnet")) != "[MAINNET]" || !strings.Contains(NetworkBadge(mono, "mainnet"), "7") {
		t.Errorf("mono mainnet: %q", NetworkBadge(mono, "mainnet"))
	}
	if NetworkBadge(dark, "") != "" {
		t.Error("a badge for no network")
	}
}

// The tab bar keeps keys and counts when the labels do not fit.
//
// spec: SPO-Xmail-IF-701
func TestTabs(t *testing.T) {
	tabs := []Tab{{Key: "1", Label: "Commands", Active: true}, {Key: "2", Label: "Inbox", Counts: []Count{{"!2", theme.Warn}, {"*3", theme.Info}}},
		{Key: "3", Label: "Outbox"}, {Key: "4", Label: "Peers", Counts: []Count{{"1/2", theme.Neutral}}}, {Key: "5", Label: "Activity"}, {Key: "6", Label: "Run", Mark: "⠋"}}
	for name, th := range all {
		for _, w := range []int{39, 50, 79, 119} {
			s := Tabs(th, tabs, w)
			widest(t, name+" tabs", []string{s}, w)
			if w >= 79 && (!strings.Contains(plain(s), "Commands") || !strings.Contains(plain(s), "Inbox") || !strings.Contains(plain(s), "!2")) {
				t.Errorf("%s %d: %q", name, w, plain(s))
			}
		}
		narrow := plain(Tabs(th, tabs, 50))
		if !strings.Contains(narrow, "!2") || !strings.Contains(narrow, "Commands") || strings.Contains(narrow, "Outbox") {
			t.Errorf("%s narrow: %q", name, narrow)
		}
	}
}

// The row the cursor is on has the mark and the selection style: mono exactly as
// the TUI drew it before (the mark and reverse video), a colour theme a bar.
//
// spec: SPO-Xmail-IF-051, SPO-Xmail-SEC-701
func TestListRow(t *testing.T) {
	if got := ListRow(mono, "wallet", true, 20); got != "\x1b[7m> wallet\x1b[m" {
		t.Errorf("mono selected: %q", got)
	}
	if got := ListRow(mono, "wallet", false, 20); got != "  wallet" {
		t.Errorf("mono: %q", got)
	}
	if got := plain(ListRow(monoA, "wallet", true, 20)); got != "> wallet" {
		t.Errorf("mono ascii: %q", got)
	}
	if got := plain(ListRow(ascii, "wallet", true, 20)); !strings.HasPrefix(got, "> wallet") {
		t.Errorf("ascii: %q", got)
	}
	if got := ListRow(dark, "wallet", true, 20); !strings.HasPrefix(plain(got), "┃ wallet") || !strings.Contains(got, "48;2;") {
		t.Errorf("dark: %q", got)
	}
	for name, th := range all {
		widest(t, name, []string{ListRow(th, strings.Repeat("日", 40), true, 30), ListRow(th, strings.Repeat("x", 40), false, 30)}, 30)
	}
}

// Banners, blocks, panels and dialogs keep to their width and say their tone
// with a mark as well as a colour.
//
// spec: SPO-Xmail-IF-701, SPO-Xmail-SEC-701
func TestBlocks(t *testing.T) {
	text := "The workspace is sealed, so there is nothing to show yet. 日本語 s starts the session."
	for name, th := range all {
		for _, w := range []int{20, 39, 79} {
			for _, tone := range []theme.Tone{theme.Info, theme.Warn, theme.Danger, theme.OK} {
				b := Banner(th, tone, text, w)
				widest(t, name+" banner", b, w)
				if !strings.HasPrefix(plain(b[0]), th.Glyphs.Mark(tone)+" ") {
					t.Errorf("%s: no mark: %q", name, plain(b[0]))
				}
			}
			widest(t, name+" kv", KeyValue(th, []KV{{"Usage", text}, {"A very long key indeed", "v"}}, w), w)
			p := Panel(th, "Title 日本", []string{text, ""}, w)
			for _, r := range p {
				if Width(r) != max(w, 6) {
					t.Errorf("%s: panel row %q is %d, not %d", name, plain(r), Width(r), w)
				}
			}
			widest(t, name+" empty", Empty(th, "Nothing here.", text, w), w)
			widest(t, name+" dialog", Dialog(th, "Keys", []string{text}, w), w)
		}
		if th.Glyphs.ASCII && strings.ContainsAny(plain(strings.Join(Panel(th, "t", []string{"x"}, 10), "")), "╭╮╰╯│─") {
			t.Errorf("%s: a Unicode border in ASCII", name)
		}
	}
	kv := KeyValue(mono, []KV{{"Usage", "spo wallet new NAME"}, {"Flags", "--stake"}}, 40)
	if plain(kv[0]) != "Usage  spo wallet new NAME" || plain(kv[1]) != "Flags  --stake" {
		t.Errorf("kv: %q", kv)
	}
}

// A dialog is laid over the middle of the screen, which is dimmed and drawn
// without its own styles.
//
// spec: SPO-Xmail-IF-702
func TestOverlay(t *testing.T) {
	under := make([]string, 20)
	for i := range under {
		under[i] = dark.Danger.Render(strings.Repeat("u", 79))
	}
	box := Dialog(dark, "Keys", []string{"enter open", "esc back"}, 40)
	out := Overlay(dark, under, box, 79, 20)
	if len(out) != 20 {
		t.Fatalf("%d rows", len(out))
	}
	widest(t, "overlay", out, 79)
	joined := strings.Join(out, "\n")
	if !strings.Contains(plain(joined), "enter open") || !strings.Contains(plain(out[0]), "uuu") {
		t.Errorf("overlay:\n%s", plain(joined))
	}
	if strings.Contains(joined, "38;2;247;118;142") {
		t.Error("the content under the dialog keeps its colours")
	}
	mid := plain(out[len(out)/2])
	if !strings.HasPrefix(mid, "uuuu") || strings.Count(mid, "u") >= 79 {
		t.Errorf("the box is not in the middle: %q", mid)
	}
}

// The scroll bar's thumb is where the view is; position and help say it in words.
//
// spec: SPO-Xmail-IF-701, SPO-Xmail-IF-702
func TestScrollPositionAndKeys(t *testing.T) {
	thumb := func(col []string) (first, n int) {
		first = -1
		for i, c := range col {
			if plain(c) == dark.Glyphs.ScrollThumb {
				if first < 0 {
					first = i
				}
				n++
			}
		}
		return
	}
	if f, n := thumb(Scrollbar(dark, 10, 100, 0)); f != 0 || n != 1 {
		t.Errorf("top: %d %d", f, n)
	}
	if f, n := thumb(Scrollbar(dark, 10, 100, 90)); f != 9 || n != 1 {
		t.Errorf("end: %d %d", f, n)
	}
	if f, _ := thumb(Scrollbar(dark, 10, 5, 0)); f != -1 {
		t.Error("a thumb when all is in view")
	}
	if Position(20, 20, 107) != "rows 21-40 of 107" {
		t.Error(Position(20, 20, 107))
	}
	hints := []Hint{{"up/down", "move"}, {"enter", "open"}, {"/", "search"}, {"?", "help"}, {"q", "quit"}}
	for name, th := range all {
		for w := 10; w < 70; w += 7 {
			s := KeyHelp(th, "", hints, w)
			widest(t, name+" keys", []string{s}, w)
			p := plain(s)
			for _, h := range hints {
				item := h.Key + " " + h.Desc
				if strings.Contains(p, h.Key+" ") && !strings.Contains(p, item) && strings.Contains(p, h.Desc[:1]) && !strings.HasSuffix(p, th.Glyphs.Ellipsis) {
					t.Errorf("%s %d: a hint cut in two: %q", name, w, p)
				}
			}
		}
		if p := plain(KeyHelp(th, "", hints, 80)); !strings.Contains(p, "up/down move") || !strings.Contains(p, "q quit") {
			t.Errorf("%s: %q", name, p)
		}
		if p := plain(KeyHelp(th, "cleared when you leave", hints[:1], 80)); !strings.HasPrefix(p, "cleared when you leave") {
			t.Errorf("%s note: %q", name, p)
		}
		bc := plain(Breadcrumb(th, []string{"commands", "party", "card", "export"}, 80))
		if bc != strings.Join([]string{"commands", "party", "card", "export"}, th.Glyphs.Crumb) {
			t.Errorf("%s crumb: %q", name, bc)
		}
		if bc := plain(Breadcrumb(th, []string{"commands", "party", "card", "export"}, 14)); !strings.HasSuffix(bc, "export") || Width(bc) > 14 {
			t.Errorf("%s narrow crumb: %q", name, bc)
		}
	}
	if p := plain(Pill(mono, "session ON", theme.OK)); p != "[session ON]" {
		t.Errorf("mono pill: %q", p)
	}
	if p := plain(Pill(dark, "session ON", theme.OK)); p != " session ON " {
		t.Errorf("dark pill: %q", p)
	}
}
