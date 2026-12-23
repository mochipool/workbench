package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
)

// The run: a command's output as it comes, how it stands, its question and how
// it ended. From the top of the body:
//
//   - the head: the state as a word on a badge (running, asks, done, failed with
//     its exit status, cancelled), the command line as it runs, and which rows of
//     the output are in view;
//   - for a signing request (review.go), how much of it was on the screen, in
//     words and as a bar;
//   - the output, with a scroll bar beside it;
//   - the question, as a sheet under the output, or how the run ended.
//
// Only the rows of the output count as seen (runState.saw): everything else is
// drawn outside them, and the output takes what the rest leaves of the body.
//
// spec: SPO-Xmail-IF-720, SPO-Xmail-SEC-015, SPO-Xmail-SEC-720

// outputCols is the width of the output at a terminal of the given width: the
// content less the scroll bar and the space before it. A command's terminal
// reports it (outputArea), so a block laid out for it is drawn as it was laid.
func outputCols(width int) int { return max(ui.ContentWidth(width)-2, 8) }

func (m *model) runView() ([]string, keys) {
	t := m.th
	r := m.run
	w := ui.ContentWidth(m.w)
	cols := outputCols(m.w)
	body := m.bodyHeight()
	var text strings.Builder
	for _, s := range r.segs {
		text.Write(s.data)
	}
	all := outputRows(Clean(text.String()), cols)
	if r.quiet && !r.done {
		all = []string{"working..."}
	}

	// under the output: the question, or how the run ended
	var below []string
	if p := r.prompt; p != nil {
		all = trimPrompt(all, p.text, cols)
		below = m.promptSheet(r, p, w)
		if m.notice != "" {
			below = append(below, ui.Banner(t, theme.Warn, CleanLine(m.notice), w)...)
		}
	}
	if r.done {
		end := m.runEnd(w)
		if len(end) <= max(body/2, 4) {
			below = append(below, end...)
		} else {
			// too long to stand under the output: it is read as its end, whole
			all = append(append(all, ""), end...)
		}
	}

	// over the output: the head, and the progress of a review
	head := 1
	gate := 0 // the rows of the review's banner
	review := r.review && len(all) > 0 && !(r.quiet && !r.done)
	if review {
		// laid out for the longer of its two texts at the most rows there are, so
		// that it keeps its height while it is read
		for _, read := range []bool{false, true} {
			gate = max(gate, len(ui.Wrap(m.reviewWords(len(all), len(all), read), w-ui.BannerIndent(t, theme.Warn))))
		}
	}
	progress := 0
	if review {
		progress = 1
	}
	// a small terminal keeps the question and one row of output first
	for body-head-gate-progress-len(below) < 1 && (gate > 0 || progress > 0 || head > 0) {
		switch {
		case gate > 0:
			gate = 0
		case progress > 0:
			progress = 0
		default:
			head = 0
		}
	}
	h := max(body-head-gate-progress-len(below), 1)

	maxScroll := max(len(all)-h, 0)
	if r.follow || r.scroll > maxScroll {
		r.scroll = maxScroll
	}
	if r.scroll < 0 {
		r.scroll = 0
	}
	shown := min(r.scroll+h, len(all))
	r.page = h
	r.saw(r.scroll, shown, len(all), m.w)

	var lines []string
	if head > 0 {
		lines = append(lines, m.runHead(len(all) > h, shown, len(all), w))
	}
	if gate > 0 {
		tone := theme.Warn
		if r.unread() == 0 {
			tone = theme.OK
		}
		rows := ui.Banner(t, tone, m.reviewWords(r.seen, r.total, r.unread() == 0), w)
		lines = append(lines, padRows(rows, gate)[:gate]...)
	}
	if progress > 0 {
		lines = append(lines, ui.Progress(t, min(r.seen, r.total), r.total, fmt.Sprintf("%d of %d rows seen", min(r.seen, r.total), r.total), w))
	}
	// The scroll bar is beside output that does not fit, but never beside a
	// secret the command shows (a recovery key): its rows are left as the
	// command wrote them, to be copied by hand. The head still says where it is.
	scrolls := len(all) > h && !r.sensitive
	bar := ui.Scrollbar(t, h, len(all), r.scroll)
	for i := range h {
		row := ""
		if r.scroll+i < shown {
			row = all[r.scroll+i]
		}
		if scrolls {
			row = ui.Pad(row, cols) + " " + bar[i]
		}
		lines = append(lines, row)
	}
	lines = append(lines, below...)

	var ks keys
	switch {
	case r.prompt != nil:
	case !r.done && r.cancelling:
		ks.note = "cancelling… ctrl+c again quits"
		ks.hints = []ui.Hint{}
	case !r.done:
		ks.note = "running"
	case r.sensitive:
		ks.note = "this output is cleared when you leave"
	}
	return lines, ks
}

// runHead is the first row of a run: its state, the command line, and where the
// view is in the output when it does not all fit.
func (m *model) runHead(scrolls bool, shown, total int, w int) string {
	t, r := m.th, m.run
	var state string
	switch {
	case r.prompt != nil:
		state = ui.Pill(t, "asks", theme.Warn)
	case !r.done && r.cancelling:
		state = m.busyMark() + " " + ui.Pill(t, "cancelling", theme.Warn)
	case !r.done:
		state = m.busyMark() + " " + ui.Pill(t, "running", theme.Accent)
	case errors.Is(r.err, context.Canceled):
		state = ui.Pill(t, "cancelled", theme.Neutral)
	case r.err != nil:
		state = ui.Pill(t, fmt.Sprintf("failed · exit %d", exitStatus(r.err)), theme.Danger)
	default:
		state = ui.Pill(t, "done", theme.OK)
	}
	where := ""
	if scrolls {
		where = fmt.Sprintf("[rows %d-%d of %d]", r.scroll+1, shown, total)
	}
	room := max(w-ui.Width(state)-1-ui.Width(where)-1, 4)
	cmd := t.Title.Render(ui.Truncate(t, "$ "+CleanLine(r.cmdline), room))
	left := state + " " + cmd
	if where == "" {
		return ui.Truncate(t, left, w)
	}
	return ui.Truncate(t, ui.Pad(left, w-ui.Width(where))+t.Muted.Render(where), w)
}

// reviewWords is what the banner of a review says when seen of total rows were
// on the screen, before it was read to its end and after. The gate is the
// review's (runState.unread); a jump to the end does not move these numbers,
// so the words say which keys do.
func (m *model) reviewWords(seen, total int, read bool) string {
	r := m.run
	approves := r.node != nil && r.node.pathString() == "party approve"
	on := "pgdn or space reads on" // while a question is open, space is typed
	if r.prompt != nil {
		on = "pgdn reads on"
	}
	switch {
	case !read && approves:
		return fmt.Sprintf("Read to the end before you can approve: %d of %d rows seen. %s.", seen, total, on)
	case !read:
		return fmt.Sprintf("Read it to the end: %d of %d rows seen. %s.", seen, total, on)
	case approves:
		return fmt.Sprintf("Read to the end: all %d rows were on the screen. You can answer.", total)
	}
	return fmt.Sprintf("Read to the end: all %d rows were on the screen.", total)
}

// runEnd is how a finished run ended, whole: done, or the command's error with
// its own words line by line (wrapError), cancelled; then what the keys offer.
func (m *model) runEnd(w int) []string {
	t, r := m.th, m.run
	var out []string
	switch {
	case r.err == nil:
		out = ui.Banner(t, theme.OK, "done", w)
	default:
		tone, status := theme.Danger, "spo: "
		if errors.Is(r.err, context.Canceled) {
			tone, status = theme.Warn, "cancelled: "
		}
		out = ui.BannerRows(t, tone, wrapError(status+r.err.Error(), w-ui.BannerIndent(t, tone)), w)
		if m.form != nil {
			e, b := km.Done.Edit.Help().Key, km.Done.Leave.Help().Key
			out = append(out, t.Muted.Render(ui.Truncate(t, e+" takes you back to the form to run it again, "+b+" goes back", w)))
		}
	}
	if m.notice != "" {
		out = append(out, ui.Banner(t, theme.Warn, CleanLine(m.notice), w)...)
	}
	return out
}

// exitCoder is an error that carries the exit status the command line would end
// with (the CLI's ExitError).
type exitCoder interface{ ExitCode() int }

// exitStatus is the status spo would exit with for err: the code an error in its
// chain carries, else 1.
func exitStatus(err error) int {
	var ec exitCoder
	if errors.As(err, &ec) && ec.ExitCode() > 0 {
		return ec.ExitCode()
	}
	return 1
}

// trimPrompt removes the pending prompt's own text from the end of the
// transcript rows, so it is drawn once, in the question. The prompt starts a
// line of its own, so it took the rows outputRows gives it alone.
func trimPrompt(all []string, prompt string, w int) []string {
	n := len(outputRows(Clean(prompt), w))
	if n > len(all) {
		return all
	}
	return all[:len(all)-n]
}

// wrapError is wrapWords for an error of several lines: each keeps a row of its
// own, and what continues an item of a list stands under it.
//
// spec: SPO-Xmail-OUT-890
func wrapError(s string, w int) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		text := CleanLine(line)
		first, rest := "", ""
		if t, ok := strings.CutPrefix(strings.TrimSpace(text), "- "); ok {
			text, first, rest = t, "  - ", "    "
		}
		for i, l := range wrapWords(text, w-len(rest)) {
			if i == 0 {
				out = append(out, first+l)
				continue
			}
			out = append(out, rest+l)
		}
	}
	return out
}
