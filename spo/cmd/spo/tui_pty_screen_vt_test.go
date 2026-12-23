//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The emulator the pty tests read the screen through does what xterm does with
// the sequences the TUI's renderer writes (see vt). Each case starts from a
// screen of 6 rows of 10 columns whose rows hold "0" to "5".

func numberedVT(t *testing.T) *vt {
	t.Helper()
	v := newVT(6, 10)
	for i := range 6 {
		v.Write([]byte("\x1b[" + strconv.Itoa(i+1) + ";1H" + strconv.Itoa(i)))
	}
	return v
}

func wantScreen(t *testing.T, v *vt, want ...string) {
	t.Helper()
	if got := v.String(); got != strings.Join(want, "\n") {
		t.Errorf("the screen is\n%s\nwant\n%s", got, strings.Join(want, "\n"))
	}
}

func wantCursor(t *testing.T, v *vt, r, c int) {
	t.Helper()
	if v.r != r || v.c != c {
		t.Errorf("the cursor is at %d,%d, want %d,%d", v.r, v.c, r, c)
	}
}

func TestVTScrollRegion(t *testing.T) {
	cases := []struct {
		name, in string
		want     []string
		r, c     int
	}{
		// what ultraviolet's hard scroll writes to move rows 2-5 down by one, and
		// what the old emulator took for a cursor move
		{"RI at the top margin scrolls the region down", "\x1b[2;5r\x1b[2;1H\x1bM\x1b[1;6r",
			[]string{"0", "", "1", "2", "3", "5"}, 0, 0},
		{"RI below the top margin moves up", "\x1b[2;5r\x1b[4;3H\x1bM",
			[]string{"0", "1", "2", "3", "4", "5"}, 2, 2},
		{"RI above the region stops at the top", "\x1b[2;5r\x1b[1;1H\x1bM",
			[]string{"0", "1", "2", "3", "4", "5"}, 0, 0},
		{"RI with the whole screen scrolls it", "\x1b[1;1H\x1bM",
			[]string{"", "0", "1", "2", "3", "4"}, 0, 0},
		{"LF at the bottom margin scrolls the region up", "\x1b[2;5r\x1b[5;3H\n",
			[]string{"0", "2", "3", "4", "", "5"}, 4, 2},
		{"IND is LF", "\x1b[2;5r\x1b[5;3H\x1bD",
			[]string{"0", "2", "3", "4", "", "5"}, 4, 2},
		{"NEL is CR LF", "\x1b[2;5r\x1b[5;3H\x1bE",
			[]string{"0", "2", "3", "4", "", "5"}, 4, 0},
		{"LF below the region does not scroll", "\x1b[2;4r\x1b[6;1H\n",
			[]string{"0", "1", "2", "3", "4", "5"}, 5, 0},
		{"SU scrolls the region whatever the cursor", "\x1b[2;5r\x1b[1;4H\x1b[2S",
			[]string{"0", "3", "4", "", "", "5"}, 0, 3},
		{"SD scrolls the region down", "\x1b[2;5r\x1b[2T",
			[]string{"0", "", "", "1", "2", "5"}, 0, 0},
		{"IL inserts at the cursor down to the bottom margin", "\x1b[2;5r\x1b[3;4H\x1b[L",
			[]string{"0", "1", "", "2", "3", "5"}, 2, 0},
		{"DL deletes at the cursor up from the bottom margin", "\x1b[2;5r\x1b[3;4H\x1b[2M",
			[]string{"0", "1", "4", "", "", "5"}, 2, 0},
		{"IL outside the region does nothing", "\x1b[2;5r\x1b[6;4H\x1b[L",
			[]string{"0", "1", "2", "3", "4", "5"}, 5, 3},
		{"CUU stops at the top margin", "\x1b[3;5r\x1b[4;1H\x1b[9A",
			[]string{"0", "1", "2", "3", "4", "5"}, 2, 0},
		{"CUD stops at the bottom margin", "\x1b[2;4r\x1b[2;1H\x1b[9B",
			[]string{"0", "1", "2", "3", "4", "5"}, 3, 0},
		{"CUD below the region goes to the last row", "\x1b[2;4r\x1b[5;1H\x1b[9B",
			[]string{"0", "1", "2", "3", "4", "5"}, 5, 0},
		{"DECSTBM homes the cursor", "\x1b[4;4H\x1b[2;5r",
			[]string{"0", "1", "2", "3", "4", "5"}, 0, 0},
		{"a DECSTBM of one row is refused", "\x1b[2;5r\x1b[3;3r\x1b[5;1H\n",
			[]string{"0", "2", "3", "4", "", "5"}, 4, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := numberedVT(t)
			v.Write([]byte(tc.in))
			wantScreen(t, v, tc.want...)
			wantCursor(t, v, tc.r, tc.c)
		})
	}
}

func TestVTDeferredWrap(t *testing.T) {
	t.Run("the last column leaves the cursor there", func(t *testing.T) {
		v := newVT(3, 10)
		v.Write([]byte("0123456789"))
		wantCursor(t, v, 0, 9)
		v.Write([]byte("\x1b[DX")) // from the last column, not from past it
		wantScreen(t, v, "01234567X9", "", "")
	})
	t.Run("the next character wraps", func(t *testing.T) {
		v := newVT(3, 10)
		v.Write([]byte("0123456789ab"))
		wantScreen(t, v, "0123456789", "ab", "")
		wantCursor(t, v, 1, 2)
	})
	t.Run("a move cancels the wrap", func(t *testing.T) {
		v := newVT(3, 10)
		v.Write([]byte("0123456789\rX"))
		wantScreen(t, v, "X123456789", "", "")
	})
	t.Run("the last row does not scroll until the next character", func(t *testing.T) {
		v := newVT(2, 4)
		v.Write([]byte("\x1b[1;1Habcd\x1b[2;1Hefgh"))
		wantScreen(t, v, "abcd", "efgh")
		v.Write([]byte("i"))
		wantScreen(t, v, "efgh", "i")
	})
	t.Run("without DECAWM the last column is written over", func(t *testing.T) {
		v := newVT(2, 4)
		v.Write([]byte("\x1b[?7l\x1b[2;1Hefghij\x1b[?7h"))
		wantScreen(t, v, "", "efgj")
		wantCursor(t, v, 1, 3)
	})
	t.Run("a wide character that does not fit wraps whole", func(t *testing.T) {
		v := newVT(2, 4)
		v.Write([]byte("abc字d"))
		wantScreen(t, v, "abc", "字d")
		wantCursor(t, v, 1, 3)
	})
}

func TestVTLineEdits(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"REP repeats the last character", "ab\x1b[3b", "abbbb"},
		{"ECH erases without moving", "abcdef\x1b[2G\x1b[3XZ", "aZ  ef"},
		{"ICH inserts blanks at the cursor", "abcdef\x1b[2G\x1b[2@Z", "aZ bcdef"},
		{"DCH deletes at the cursor", "abcdef\x1b[2G\x1b[2PZ", "aZef"},
		{"EL 0 erases to the end", "abcdef\x1b[3G\x1b[K", "ab"},
		{"EL 1 erases to the cursor", "abcdef\x1b[3G\x1b[1K", "   def"},
		{"IRM inserts what is written", "abcdef\x1b[2G\x1b[4hXY\x1b[4lZ", "aXYZcdef"},
		{"CHA, HPR and CUB", "abcdef\x1b[5G\x1b[2aX\x1b[3DY", "abcdYfX"},
		{"HT goes to the next stop of eight", "a\tb\x1b[ZX", "a       X"},
		{"a wide character takes two columns", "字b\x1b[2GX", " Xb"},
		{"OSC, DCS and APC strings are not text", "a\x1b]0;title\x07b\x1bP+q544e\x1b\\c\x1b_x\x1b\\d", "abcd"},
		{"a sequence with an intermediate byte is not acted on", "ab\x1b[2 qc\x1b[?2026$pd", "abcd"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := newVT(1, 20)
			v.Write([]byte(tc.in))
			wantScreen(t, v, tc.want)
		})
	}
}

func TestVTAlternateScreen(t *testing.T) {
	v := newVT(2, 10)
	v.Write([]byte("shell\r\n$ spo"))
	v.Write([]byte("\x1b[?1049h\x1b[Htui"))
	wantScreen(t, v, "tui", "")
	v.Write([]byte("\x1b[?1049l"))
	wantScreen(t, v, "shell", "$ spo")
	wantCursor(t, v, 1, 5)
}

// A captured run of TestPTYAskAndAnswerInTheTUI failed on a screen where the
// signing review sat one row higher than the TUI drew it, over its progress
// row: the renderer had moved the rows of the output down with a reverse index
// at the top of a scroll region, which xterm and tmux scroll and the emulator
// did not. The stream in testdata/vt/reverse-index-in-region.stream is that
// step, made up and small: a frame, the scroll, and the one row the renderer
// writes after it. A real terminal (tmux 3.8, fed the same bytes) shows the
// screen in the .screen file.
func TestVTReplayReverseIndexInARegion(t *testing.T) {
	stream, err := os.ReadFile(filepath.Join("testdata", "vt", "reverse-index-in-region.stream"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "vt", "reverse-index-in-region.screen"))
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	for i, line := range strings.Split(string(stream), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, err := strconv.Unquote(line)
		if err != nil {
			t.Fatalf("line %d of the stream: %v", i+1, err)
		}
		raw = append(raw, s...)
	}
	v := newVT(10, 40)
	v.Write(raw)
	if got := v.String(); got != strings.TrimSuffix(string(want), "\n") {
		t.Errorf("the screen is\n%s\nwant\n%s", got, want)
	}
}
