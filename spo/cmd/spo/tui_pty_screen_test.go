//go:build linux

package main

import (
	"strconv"
	"strings"
)

// vt is a small terminal emulator: enough of the escape sequences a
// full-screen program uses to draw to know what is on the screen, because the
// TUI's renderer redraws only the cells that changed, so the byte stream alone
// does not contain whole lines. It ignores colours and does what xterm (and the
// VT100 and VT510 before it) does with every sequence the renderer of the TUI
// (charmbracelet/ultraviolet's TerminalRenderer under Bubble Tea) can write:
//
//   - text, with a deferred wrap: a character in the last column leaves the
//     cursor there, and only the next character wraps (DECAWM, CSI ?7 h/l,
//     turns the wrap off: the last column is written over); a wide character
//     takes two columns
//   - CR, LF, VT, FF, BS, HT; IND (ESC D), NEL (ESC E) and RI (ESC M), which
//     scroll the scroll region at its bottom or top margin
//   - DECSC/DECRC (ESC 7/8, CSI s/u)
//   - CUU, CUD, CUF, CUB, CNL, CPL (stopping at a margin the cursor is inside),
//     CHA, HPA, HPR, VPA, VPR, CUP, HVP, CHT, CBT
//   - EL, ED, ECH, ICH, DCH, IL and DL (which only act inside the scroll region
//     and put the cursor in the first column), SU, SD, REP
//   - DECSTBM (CSI t;b r, which homes the cursor), IRM (CSI 4 h/l), the
//     alternate screen (CSI ?1049, ?1047, ?47)
//
// Strings (OSC, DCS, APC, PM, SOS) and sequences with an intermediate byte
// (DECSCUSR, DECRQM and the like) are read and ignored. Origin mode, left and
// right margins and reverse wrap are not emulated: the renderer sets none of
// them. tmux, which the cases of tui_pty_screen_vt_test.go were checked
// against, differs from xterm in three places the renderer never depends on: it
// keeps the column after IL and DL, moves back from a pending wrap as if the
// cursor were past the last column, and has no HPR.
type vt struct {
	rows, cols int
	top, bot   int // the scroll region, inclusive
	cells      [][]rune
	other      [][]rune // the screen not shown: the normal one while the alternate one is up
	alt        bool
	r, c       int
	wrapNext   bool // the last column was written; the next character wraps first
	noWrap     bool // DECAWM reset
	insert     bool // IRM set
	saved      vtCursor
	altSaved   vtCursor // the cursor saved by CSI ?1049 h
	last       rune
	state      int // 0 text, 1 after ESC, 2 in CSI, 3 in a string, 4 ESC inside a string, 5 one byte after ESC ( ) #
	params     []byte
	inter      bool // the CSI has an intermediate byte
	utf        []byte
}

type vtCursor struct {
	r, c     int
	wrapNext bool
}

// wideCont marks the second column of a wide character.
const wideCont rune = 0

func newVT(rows, cols int) *vt {
	v := &vt{}
	v.resize(rows, cols)
	return v
}

// resize changes the size and blanks the screen. A terminal keeps what fits,
// but the renderer redraws all of it after a resize, and a blank screen makes a
// wait after a resize see only what was drawn for the new size.
func (v *vt) resize(rows, cols int) {
	v.rows, v.cols = rows, cols
	v.cells = blankScreen(rows, cols)
	if v.other != nil {
		v.other = blankScreen(rows, cols)
	}
	v.top, v.bot = 0, rows-1
	v.r, v.c, v.wrapNext = 0, 0, false
}

func blankScreen(rows, cols int) [][]rune {
	cells := make([][]rune, rows)
	for i := range cells {
		cells[i] = blankRow(cols)
	}
	return cells
}

func blankRow(n int) []rune {
	row := make([]rune, n)
	for i := range row {
		row[i] = ' '
	}
	return row
}

// String is the screen, one line per row, trailing blanks removed.
func (v *vt) String() string {
	lines := make([]string, v.rows)
	for i, row := range v.cells {
		var b strings.Builder
		for j, r := range row {
			switch {
			case r != wideCont:
				b.WriteRune(r)
			case j == 0 || runeWidth(row[j-1]) != 2:
				b.WriteByte(' ') // the second half of a character since written over
			}
		}
		lines[i] = strings.TrimRight(b.String(), " ")
	}
	return strings.Join(lines, "\n")
}

// runeWidth is the number of columns a terminal gives r: two for the East
// Asian wide and fullwidth ranges and the emoji, none for combining marks,
// joiners and variation selectors, one for the rest.
func runeWidth(r rune) int {
	switch {
	case r >= 0x0300 && r <= 0x036f, r >= 0x200b && r <= 0x200f, r >= 0xfe00 && r <= 0xfe0f,
		r >= 0x20d0 && r <= 0x20ff, r >= 0xe0100 && r <= 0xe01ef:
		return 0
	case r >= 0x1100 && r <= 0x115f, r >= 0x2e80 && r <= 0x303e, r >= 0x3041 && r <= 0x33ff,
		r >= 0x3400 && r <= 0x4dbf, r >= 0x4e00 && r <= 0x9fff, r >= 0xa000 && r <= 0xa4cf,
		r >= 0xac00 && r <= 0xd7a3, r >= 0xf900 && r <= 0xfaff, r >= 0xfe30 && r <= 0xfe4f,
		r >= 0xff00 && r <= 0xff60, r >= 0xffe0 && r <= 0xffe6, r >= 0x1f300 && r <= 0x1f64f,
		r >= 0x1f900 && r <= 0x1f9ff, r >= 0x20000 && r <= 0x3fffd:
		return 2
	}
	return 1
}

// scrollUp moves the rows of the scroll region n up; blank rows come in at its
// bottom.
func (v *vt) scrollUp(n int) {
	n = min(n, v.bot-v.top+1)
	copy(v.cells[v.top:v.bot+1-n], v.cells[v.top+n:v.bot+1])
	for i := v.bot + 1 - n; i <= v.bot; i++ {
		v.cells[i] = blankRow(v.cols)
	}
}

// scrollDown moves the rows of the scroll region n down; blank rows come in at
// its top.
func (v *vt) scrollDown(n int) {
	n = min(n, v.bot-v.top+1)
	copy(v.cells[v.top+n:v.bot+1], v.cells[v.top:v.bot+1-n])
	for i := v.top; i < v.top+n; i++ {
		v.cells[i] = blankRow(v.cols)
	}
}

// unsplit blanks the other half of a wide character that column c of row r
// is part of, before c is written over.
func (v *vt) unsplit(r, c int) {
	row := v.cells[r]
	if c < 0 || c >= v.cols {
		return
	}
	if row[c] == wideCont && c > 0 {
		row[c-1] = ' '
	}
	if c+1 < v.cols && row[c+1] == wideCont {
		row[c+1] = ' '
	}
}

func (v *vt) put(r rune) {
	w := runeWidth(r)
	if w == 0 {
		return // a combining mark stays with the cell before it
	}
	if v.wrapNext {
		v.c, v.wrapNext = 0, false
		v.index()
	}
	if w == 2 && v.c == v.cols-1 {
		if v.noWrap {
			v.c-- // xterm keeps it whole, in the last two columns
		} else {
			v.unsplit(v.r, v.c)
			v.cells[v.r][v.c] = ' '
			v.c = 0
			v.index()
		}
	}
	row := v.cells[v.r]
	if v.insert {
		v.unsplit(v.r, v.c)
		copy(row[v.c+w:], row[v.c:v.cols-w])
	}
	v.unsplit(v.r, v.c)
	if w == 2 {
		v.unsplit(v.r, v.c+1)
	}
	row[v.c] = r
	if w == 2 {
		row[v.c+1] = wideCont
	}
	v.last = r
	if v.c+w >= v.cols {
		v.c = v.cols - 1
		v.wrapNext = !v.noWrap
	} else {
		v.c += w
	}
}

// index is LF and IND: down a row, scrolling the region at its bottom margin.
func (v *vt) index() {
	v.wrapNext = false
	switch {
	case v.r == v.bot:
		v.scrollUp(1)
	case v.r < v.rows-1:
		v.r++
	}
}

// reverseIndex is RI: up a row, scrolling the region down at its top margin.
func (v *vt) reverseIndex() {
	v.wrapNext = false
	switch {
	case v.r == v.top:
		v.scrollDown(1)
	case v.r > 0:
		v.r--
	}
}

func (v *vt) Write(b []byte) {
	for _, x := range b {
		v.feed(x)
	}
}

func (v *vt) feed(b byte) {
	switch v.state {
	case 1:
		v.state = 0
		switch b {
		case '[':
			v.state, v.params, v.inter = 2, v.params[:0], false
		case ']', 'P', '_', '^', 'X':
			v.state = 3
		case '7':
			v.saved = vtCursor{v.r, v.c, v.wrapNext}
		case '8':
			v.restore(v.saved)
		case 'D':
			v.index()
		case 'E':
			v.c = 0
			v.index()
		case 'M':
			v.reverseIndex()
		case 'c':
			*v = *newVT(v.rows, v.cols)
		case '(', ')', '*', '+', '#', ' ':
			v.state = 5 // a one-byte argument follows
		case 0x1b:
			v.state = 1
		}
		return
	case 5:
		v.state = 0
		return
	case 2:
		switch {
		case b >= 0x40 && b <= 0x7e:
			v.state = 0
			if !v.inter {
				v.csi(b, string(v.params))
			}
		case b >= 0x30 && b <= 0x3f:
			v.params = append(v.params, b)
		case b >= 0x20 && b <= 0x2f:
			v.inter = true
		case b == 0x1b:
			v.state = 1 // the sequence is cut off
		case b < 0x20:
			v.control(b)
		}
		return
	case 3:
		switch b {
		case 0x07:
			v.state = 0
		case 0x1b:
			v.state = 4
		}
		return
	case 4:
		if b == '\\' {
			v.state = 0
		} else {
			v.state = 1 // ESC began something new
			v.feed(b)
		}
		return
	}
	switch {
	case b == 0x1b:
		v.utf = v.utf[:0]
		v.state = 1
	case b < 0x20 || b == 0x7f:
		v.control(b)
	case b < 0x80:
		v.utf = v.utf[:0]
		v.put(rune(b))
	default:
		v.utf = append(v.utf, b)
		if r := []rune(string(v.utf)); len(r) == 1 && r[0] != 0xfffd {
			v.utf = v.utf[:0]
			v.put(r[0])
		} else if len(v.utf) >= 4 {
			v.utf = v.utf[:0]
		}
	}
}

func (v *vt) control(b byte) {
	switch b {
	case '\r':
		v.c, v.wrapNext = 0, false
	case '\n', '\v', '\f':
		v.index()
	case '\b':
		if v.c > 0 {
			v.c--
		}
		v.wrapNext = false
	case '\t':
		v.c, v.wrapNext = min((v.c/8+1)*8, v.cols-1), false
	}
}

func (v *vt) restore(s vtCursor) {
	v.r, v.c, v.wrapNext = min(s.r, v.rows-1), min(s.c, v.cols-1), s.wrapNext
}

// params of a CSI: missing or empty ones are 0
func nums(p string) []int {
	var out []int
	for _, f := range strings.Split(p, ";") {
		if i := strings.IndexByte(f, ':'); i >= 0 {
			f = f[:i] // a sub-parameter
		}
		n, _ := strconv.Atoi(f)
		out = append(out, n)
	}
	return out
}

func (v *vt) altScreen(on, saveCursor, clear bool) {
	if on == v.alt {
		return
	}
	if on && saveCursor {
		v.altSaved = vtCursor{v.r, v.c, v.wrapNext}
	}
	if v.other == nil {
		v.other = blankScreen(v.rows, v.cols)
	}
	v.cells, v.other = v.other, v.cells
	v.alt = on
	if on && clear {
		for i := range v.cells {
			v.cells[i] = blankRow(v.cols)
		}
	}
	if !on && saveCursor {
		v.restore(v.altSaved)
	}
}

func (v *vt) mode(params string, set bool) {
	private := strings.HasPrefix(params, "?")
	for _, m := range nums(strings.TrimPrefix(params, "?")) {
		switch {
		case private && m == 7:
			v.noWrap = !set
			v.wrapNext = v.wrapNext && set
		case private && m == 1049:
			v.altScreen(set, true, true)
		case private && (m == 47 || m == 1047):
			v.altScreen(set, false, m == 1047)
		case !private && m == 4:
			v.insert = set
		}
	}
}

func (v *vt) csi(final byte, params string) {
	switch final {
	case 'h', 'l':
		if params == "" || params[0] == '?' || params[0] >= '0' && params[0] <= '9' {
			v.mode(params, final == 'h')
		}
		return
	case 'm':
		return
	}
	if params != "" && (params[0] < '0' || params[0] > ';') {
		return // private (? > < =): queries and modes of other kinds
	}
	n := nums(params)
	arg := func(i, def int) int {
		if i >= len(n) || n[i] == 0 {
			return def
		}
		return n[i]
	}
	k := arg(0, 1)
	clampR := func(r int) int { return min(max(r, 0), v.rows-1) }
	clampC := func(c int) int { return min(max(c, 0), v.cols-1) }
	up := func() {
		lim := 0
		if v.r >= v.top {
			lim = v.top
		}
		v.r = max(v.r-k, lim)
	}
	down := func() {
		lim := v.rows - 1
		if v.r <= v.bot {
			lim = v.bot
		}
		v.r = min(v.r+k, lim)
	}
	if final != 'b' {
		v.wrapNext = false
	}
	row := v.cells[v.r]
	switch final {
	case 'H', 'f':
		v.r, v.c = clampR(arg(0, 1)-1), clampC(arg(1, 1)-1)
	case 'A':
		up()
	case 'B':
		down()
	case 'e':
		v.r = clampR(v.r + k)
	case 'C', 'a':
		v.c = clampC(v.c + k)
	case 'D':
		v.c = clampC(v.c - k)
	case 'E':
		down()
		v.c = 0
	case 'F':
		up()
		v.c = 0
	case 'G', '`':
		v.c = clampC(k - 1)
	case 'd':
		v.r = clampR(k - 1)
	case 'I':
		for range k {
			v.c = min((v.c/8+1)*8, v.cols-1)
		}
	case 'Z':
		for range k {
			v.c = max((v.c-1)/8*8, 0)
		}
	case 'K':
		from, to := v.c, v.cols
		switch arg(0, 0) {
		case 1:
			from, to = 0, v.c+1
		case 2:
			from = 0
		}
		v.unsplit(v.r, from)
		v.unsplit(v.r, to-1)
		for i := from; i < to; i++ {
			row[i] = ' '
		}
	case 'J':
		switch arg(0, 0) {
		case 0:
			v.csi('K', "0")
			for r := v.r + 1; r < v.rows; r++ {
				v.cells[r] = blankRow(v.cols)
			}
		case 1:
			for r := 0; r < v.r; r++ {
				v.cells[r] = blankRow(v.cols)
			}
			v.csi('K', "1")
		case 2:
			for r := range v.cells {
				v.cells[r] = blankRow(v.cols)
			}
		}
	case 'X':
		to := min(v.c+k, v.cols)
		v.unsplit(v.r, v.c)
		v.unsplit(v.r, to-1)
		for i := v.c; i < to; i++ {
			row[i] = ' '
		}
	case 'P':
		k = min(k, v.cols-v.c)
		v.unsplit(v.r, v.c)
		v.unsplit(v.r, v.c+k-1)
		copy(row[v.c:], row[v.c+k:])
		for i := v.cols - k; i < v.cols; i++ {
			row[i] = ' '
		}
	case '@':
		k = min(k, v.cols-v.c)
		v.unsplit(v.r, v.c)
		copy(row[v.c+k:], row[v.c:v.cols-k])
		for i := v.c; i < v.c+k; i++ {
			row[i] = ' '
		}
		if row[v.cols-1] != wideCont && runeWidth(row[v.cols-1]) == 2 {
			row[v.cols-1] = ' ' // a wide character pushed half off the line
		}
	case 'L', 'M':
		if v.r < v.top || v.r > v.bot {
			return
		}
		top := v.top
		v.top = v.r
		if final == 'L' {
			v.scrollDown(k)
		} else {
			v.scrollUp(k)
		}
		v.top, v.c = top, 0
	case 'S':
		v.scrollUp(k)
	case 'T':
		if len(n) <= 1 { // with more it is the mouse highlight tracking of old
			v.scrollDown(k)
		}
	case 'r':
		top, bot := arg(0, 1), arg(1, v.rows)
		if top < bot && bot <= v.rows {
			v.top, v.bot, v.r, v.c = top-1, bot-1, 0, 0
		}
	case 'b':
		if v.last != 0 {
			for range k {
				v.put(v.last)
			}
		}
	case 's':
		v.saved = vtCursor{v.r, v.c, false}
	case 'u':
		v.restore(v.saved)
	}
}
