package ui

import (
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
)

// Every widget of the screens that ask stays inside its width in every theme,
// down to a few columns, and says what it says in words and ASCII marks when the
// theme has no colour or no Unicode.
//
// spec: SPO-Xmail-IF-720, SPO-Xmail-IF-722, SPO-Xmail-IF-725
func TestFormWidgetsFitAndSayItInWords(t *testing.T) {
	for name, th := range all {
		for _, w := range []int{1, 6, 20, 40, 79, 119} {
			rows := []string{
				Cursor(th),
				Divider(th, "Optional (3)", w),
				Progress(th, 34, 120, "34 of 120 rows seen", w),
				Button(th, "Run", true, "2 required fields are empty", "", w),
				Button(th, "Run", false, "", "enter runs it", w),
				Steps(th, 2, 4, "choose what to import", w),
			}
			rows = append(rows, BannerRows(th, theme.Danger, []string{"spo: refused", "- a reason"}, w)...)
			rows = append(rows, Sheet(th, "Question from the command", Pill(th, "MAINNET: real funds", theme.Danger),
				[]string{"Sign aaaa? [y/N]"}, "> y"+Cursor(th), []Hint{{Key: "enter", Desc: "answer"}}, w)...)
			rows = append(rows, Choices(th, "tab completes: ", []string{"alice", "alpha", "bob"}, [][]int{{0, 1}, {0, 1}, nil}, 1, 2, w)...)
			widest(t, name, rows, w)
		}
		at := 80
		if s := plain(Progress(th, 34, 120, "34 of 120 rows seen", at)); !strings.HasSuffix(s, " 34 of 120 rows seen") {
			t.Errorf("%s: progress %q", name, s)
		}
		if s := plain(Button(th, "Run", true, "2 required fields are empty", "", at)); s != "> [ Run ]  cannot run yet: 2 required fields are empty" {
			t.Errorf("%s: a disabled button is %q", name, s)
		}
		if s := plain(Steps(th, 2, 4, "choose what to import", at)); !strings.HasPrefix(s, "Step 2 of 4: choose what to import") {
			t.Errorf("%s: steps %q", name, s)
		}
		sheet := Sheet(th, "Question", "", []string{"a", "b"}, "> ", nil, at)
		if len(sheet) != 4 {
			t.Errorf("%s: a sheet of a 2-row question is %d rows, not 4", name, len(sheet))
		}
		ch := Choices(th, "tab completes: ", []string{"a1", "a2", "a3", "a4"}, nil, 3, 2, at)
		if len(ch) != 3 || !strings.Contains(plain(ch[1]), "[a4]") || !strings.Contains(plain(ch[2]), "+2 more") {
			t.Errorf("%s: choices %q", name, ch)
		}
	}
	// In ASCII, and in mono, no glyph a plain terminal lacks.
	for _, th := range []theme.Theme{ascii, monoA} {
		for _, s := range []string{Cursor(th), Progress(th, 1, 2, "", 20), Steps(th, 1, 2, "x", 40), Divider(th, "x", 20)} {
			for _, r := range plain(s) {
				if r > 0x7e {
					t.Errorf("not ASCII: %q", plain(s))
					break
				}
			}
		}
	}
	if Cursor(mono) != "_" {
		t.Errorf("the mono cursor is %q", Cursor(mono))
	}
	// A bar that is not full never looks full, one that is is.
	if s := plain(Progress(ascii, 119, 120, "", 20)); strings.Count(s, "#") == 20 {
		t.Errorf("119 of 120 drawn full: %q", s)
	}
	if s := plain(Progress(ascii, 120, 120, "", 20)); strings.Count(s, "#") != 20 {
		t.Errorf("120 of 120 not drawn full: %q", s)
	}
}
