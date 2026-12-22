package tui

import (
	"fmt"
	"strings"
)

// A signing request inside the TUI. The review and the approval are the commands
// `party review` and `party approve`; this file only draws them. Their output
// starts at its top, where the warnings are (BEFORE YOU SIGN), and stays there:
// nothing that is printed afterwards, whoever chose its words, scrolls it away.
// And the approval's yes is taken only once every row above the question has
// been on the screen, which is why the command need not refuse a terminal that
// is too short to hold the whole summary (it asks Pages).
//
// spec: SPO-Xmail-SEC-015

// reviewRun reports that a run shows a signing request.
func reviewRun(n *node) bool {
	p := n.pathString()
	return p == "party review" || p == "party approve"
}

// Pages says that the terminal keeps all output and takes no yes before it was
// read (see the CLI's pager).
func (t *guiTerminal) Pages() bool { return t.pages }

// unread is how many rows of the output were never on the screen.
func (r *runState) unread() int { return max(r.total-r.seen, 0) }

// saw records that rows from top to end of total were drawn at width w. Only what
// joins on to what was seen counts: a jump to the end skips nothing.
func (r *runState) saw(top, end, total, w int) {
	if w != r.width {
		r.width, r.seen = w, 0
	}
	if top <= r.seen {
		r.seen = max(r.seen, end)
	}
	r.total = total
}

// refusesYes reports that the answer is a yes to an approval that was not read,
// and says what to do.
func (r *runState) refusesYes(p *promptState) (string, bool) {
	if !r.review || p.secret || r.unread() == 0 {
		return "", false
	}
	switch strings.ToLower(strings.TrimSpace(p.line.String())) {
	case "y", "yes":
		return fmt.Sprintf("Read it all first: %d rows below were not on the screen yet (pgdn). Then answer again.", r.unread()), true
	}
	return "", false
}

// outputRows breaks the output of a command into rows of at most w columns, at
// spaces, keeping each line's indent and setting its further rows in, so that no
// long text starts a row that looks like a line of its own.
//
// spec: SPO-Xmail-SEC-013
func outputRows(text string, w int) []string {
	w = max(w, 8)
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if len(wrap(line, w)) < 2 {
			out = append(out, line)
			continue
		}
		body := strings.TrimLeft(line, " ")
		indent := min(len(line)-len(body), w/3)
		pre, room := indent, w-indent
		for body != "" {
			head, rest := cutRow(body, room)
			out = append(out, strings.Repeat(" ", pre)+head)
			body, pre, room = rest, indent+2, w-indent-2
		}
	}
	return out
}

// cutRow takes what fits in w columns off s, at the last space that allows it,
// and keeps the spacing inside the row.
func cutRow(s string, w int) (row, rest string) {
	all := wrap(s, w)
	if len(all) < 2 {
		return s, ""
	}
	head := all[0]
	if i := strings.LastIndexByte(head, ' '); i > 0 && s[len(head)] != ' ' {
		head = head[:i]
	}
	return strings.TrimRight(head, " "), strings.TrimLeft(s[len(head):], " ")
}
