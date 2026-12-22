package tui

import (
	tea "charm.land/bubbletea/v2"
	"context"
	"errors"
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/mochipool/workbench/spo/internal/platform/uihint"
)

var (
	titleStyle  = lipgloss.NewStyle().Bold(true)
	dimStyle    = lipgloss.NewStyle().Faint(true)
	selStyle    = lipgloss.NewStyle().Reverse(true)
	errStyle    = lipgloss.NewStyle().Bold(true)
	promptStyle = lipgloss.NewStyle().Bold(true)
)

// fit cuts a plain line to w columns.
func fit(s string, w int) string {
	if w < 4 {
		w = 4
	}
	return ansi.Truncate(s, w, "…")
}

// wrap breaks a plain text into lines of at most w columns.
func wrap(s string, w int) []string {
	if w < 4 {
		w = 4
	}
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if line == "" {
			out = append(out, "")
			continue
		}
		var cur strings.Builder
		width := 0
		for _, r := range line {
			rw := ansi.StringWidth(string(r))
			if width+rw > w {
				out = append(out, cur.String())
				cur.Reset()
				width = 0
			}
			cur.WriteRune(r)
			width += rw
		}
		out = append(out, cur.String())
	}
	return out
}

// wrapUnder is wrap with every row after the first of a line set in, so that a long
// text a peer chose cannot start a row that looks like a line of this program.
//
// spec: SPO-Xmail-SEC-013
func wrapUnder(s string, w int) []string {
	const in = "      "
	first := wrap(s, w)
	if len(first) < 2 {
		return first
	}
	out := first[:1:1]
	for _, l := range wrap(strings.TrimPrefix(s, first[0]), w-len(in)) {
		out = append(out, in+l)
	}
	return out
}

func (m *model) bodyHeight() int {
	if h := m.h - 4; h > 3 {
		return h
	}
	return 3
}

// View is the screen: on the alternate screen, with no mouse reporting.
func (m *model) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	return v
}

// The smallest terminal the screens are laid out for. Below it nothing but a
// notice is drawn: a prompt is still answered (keys work) and a typed secret
// is still never drawn.
const (
	minCols = 40
	minRows = 10
)

func (m *model) render() string {
	if m.w < minCols || m.h < minRows {
		msg := fmt.Sprintf("spo: the terminal is %dx%d; this screen needs at least %dx%d. Make it larger, or press ctrl+c to cancel or quit.", m.w, m.h, minCols, minRows)
		return strings.Join(wrapWords(msg, max(m.w-1, 4)), "\n")
	}
	if m.lock.on {
		return m.lockView()
	}
	var body []string
	var help string
	switch {
	case m.ask != nil:
		body, help = m.askView()
	case m.unlock != nil:
		body, help = m.unlockView()
	case m.picker != nil:
		body, help = m.pickerView()
	case m.next != nil:
		body, help = m.nextView()
	case m.help:
		body, help = []string{}, "any key goes back"
		for _, l := range helpText {
			body = append(body, outputRows(l, m.w-1)...)
		}
	case m.screen == scImport:
		body, help = m.importView()
	case m.screen == scForm:
		body, help = m.formView()
	case m.screen == scRun:
		body, help = m.runView()
	case m.screen == scInbox || m.screen == scOutbox || m.screen == scPeers:
		body, help = m.listView()
	case m.screen == scActivity:
		body, help = m.activityView()
	case m.screen == scThread:
		body, help = m.threadView()
	default:
		body, help = m.menuView()
	}
	h := m.bodyHeight()
	for len(body) < h {
		body = append(body, "")
	}
	body = body[:h]
	var b strings.Builder
	b.WriteString(m.header() + "\n\n")
	b.WriteString(strings.Join(body, "\n"))
	b.WriteString("\n" + m.statusLine() + "\n" + dimStyle.Render(fit(help, m.w-1)))
	return b.String()
}

// header names the workspace, its network and mode, and how it is open. When
// that does not fit, the path of the workspace is shortened from the left: how
// it is open (read-only, open for writing) matters more than where it is.
func (m *model) header() string {
	s := m.status
	var rest []string
	if s.Network != "" {
		rest = append(rest, "network "+s.Network)
	}
	if s.Mode != "" {
		rest = append(rest, "mode "+s.Mode)
	}
	switch {
	case m.desk.have && m.desk.view.State != "":
		rest = append(rest, m.desk.view.State)
	case s.State != "":
		rest = append(rest, s.State)
	}
	const sep, label = "  ·  ", "workspace "
	// shortest is what is kept of a path: its last part, mostly
	const shortest = 12
	line := func(path string) string {
		parts := []string{"spo"}
		if path != "" {
			parts = append(parts, label+path)
		}
		return CleanLine(strings.Join(append(parts, rest...), sep))
	}
	path, width := CleanLine(s.Workspace), m.w-1
	if over := ansi.StringWidth(line(path)) - width; over > 0 {
		have := ansi.StringWidth(path)
		if keep := max(have-over, shortest); keep < have {
			// one column goes to the ellipsis
			path = ansi.TruncateLeft(path, have-keep+1, "…")
		}
	}
	full := line(path)
	if ansi.StringWidth(full) > width && len(rest) > 0 {
		// still too long: how it is open goes first, and the rest is cut
		head := []string{"spo", rest[len(rest)-1], label + path}
		full = CleanLine(strings.Join(append(head, rest[:len(rest)-1]...), sep))
	}
	return titleStyle.Render(fit(full, width))
}

func (m *model) menuView() ([]string, string) {
	es := m.entries()
	cur := m.cursor()
	where := "commands"
	if len(m.group) > 0 {
		where = m.current().pathString()
	}
	var lines []string
	title := where
	if m.filtering {
		title = "search: " + m.filter.view() + "_"
	}
	lines = append(lines, titleStyle.Render(fit(CleanLine(title), m.w-1)))
	h := m.bodyHeight() - 1
	if len(m.group) == 0 && !m.filtering && m.status.Empty {
		for _, l := range wrapWords("Welcome. There is no workspace in this directory yet. A workspace is one sealed file with your pool's keys and records; start with one of these.", m.w-1) {
			lines = append(lines, l)
			h--
		}
	}
	if m.notice != "" {
		lines = append(lines, errStyle.Render(fit(CleanLine(m.notice), m.w-1)))
		h--
	}
	start := 0
	if cur >= h {
		start = cur - h + 1
	}
	width := 0
	for _, e := range es {
		width = max(width, ansi.StringWidth(CleanLine(e.label)))
	}
	width = min(width, 34)
	for i := start; i < len(es) && i < start+h; i++ {
		e := es[i]
		label := fit(CleanLine(e.label), width)
		pad := strings.Repeat(" ", max(width-ansi.StringWidth(label), 0))
		lines = append(lines, row(label+pad+"  "+CleanLine(e.short), i == cur, m.w-1))
	}
	if len(es) == 0 {
		lines = append(lines, dimStyle.Render("  nothing matches"))
	}
	help := "up/down move · enter open · esc back · / search · ? help · q quit"
	if m.opts.Desk != nil {
		help = "up/down move · enter open · / search · s session · 2-5 lists · ? help · q quit"
	}
	return lines, help
}

func (m *model) formView() ([]string, string) {
	fm := m.form
	c := fm.node.cmd
	// The head stays; the fields scroll so that the one with the cursor is seen.
	head := []string{titleStyle.Render(fit("spo "+CleanLine(fm.node.pathString()), m.w-1))}
	if c.Short != "" {
		head = append(head, fit(CleanLine(c.Short), m.w-1))
	}
	if m.notice != "" {
		for _, l := range wrapWords(CleanLine(m.notice), m.w-1) {
			head = append(head, errStyle.Render(l))
		}
	}
	head = append(head, "")
	var lines []string
	from, to := 0, 0 // the rows of the focused field
	for i, f := range fm.fields {
		focus := i == fm.cursor
		mark := "  "
		if focus {
			mark = "> "
		}
		var val string
		by := fm.blockedBy(f)
		switch {
		case by != "":
			val = dimStyle.Render("(not with " + CleanLine(by) + ")")
		case f.kind == kindBool:
			val = "[ ]"
			if f.on {
				val = "[x]"
			}
		case f.kind == kindSecret:
			val = f.secret.view()
			if focus {
				val += "_"
			}
			if val == "" {
				val = dimStyle.Render("(empty: the command asks when it needs it)")
			}
		default:
			val = f.text.view()
			if focus {
				val += "_"
			}
			if len(f.values) > 0 {
				val = strings.Join(cleanAll(f.values), ", ") + "  +  " + val
			}
			if f.text.empty() && len(f.values) == 0 && !focus {
				val = ""
			}
			if val == "" || val == "_" {
				hint := f.usage
				if f.def != "" {
					hint = "default " + f.def
				}
				if f.kind == kindPositional && f.required {
					hint = "required"
				}
				val += dimStyle.Render(CleanLine(hint))
				if focus {
					val = "_ " + dimStyle.Render(CleanLine(hint))
				}
			}
		}
		if need := fm.neededWith(f); need != "" && !focus {
			val += " " + dimStyle.Render("(needed with "+CleanLine(need)+")")
		}
		line := mark + fmt.Sprintf("%-22s", fit(CleanLine(f.label), 22)) + " " + val
		if focus {
			line = titleStyle.Render(line)
			from = len(lines)
		}
		lines = append(lines, line)
		if focus {
			for _, g := range fm.groupsOf(f) {
				lines = append(lines, "      "+dimStyle.Render(fit(CleanLine(g), m.w-8)))
			}
			if f.hint != nil && f.hint.Kind != uihint.KindName {
				lines = append(lines, "      "+dimStyle.Render("ctrl+o picks a "+map[uihint.Kind]string{uihint.KindFile: "file", uihint.KindNewFile: "file", uihint.KindDir: "directory"}[f.hint.Kind]))
			}
			if nl := m.nameLine(f); nl != "" {
				lines = append(lines, "      "+dimStyle.Render(fit(nl, m.w-8)))
			}
		}
		if focus && f.usage != "" && f.kind != kindPositional {
			for _, u := range wrap(CleanLine(f.usage), m.w-8) {
				lines = append(lines, "      "+dimStyle.Render(u))
			}
		}
		if focus {
			to = len(lines)
		}
	}
	run := "  [ Run ]"
	if fm.cursor == len(fm.fields) {
		run = selStyle.Render("> [ Run ]")
	}
	lines = append(lines, "", run, "", dimStyle.Render(fit("$ "+fm.preview(), m.w-1)))
	if fm.cursor == len(fm.fields) {
		from, to = len(lines)-3, len(lines)
	}
	if p := fm.groupProblem(); p != "" && m.notice == "" {
		lines = append(lines, dimStyle.Render(fit(CleanLine(p), m.w-1)))
	}
	if h := max(m.bodyHeight()-len(head), 3); len(lines) > h {
		top := max(min(from-1, len(lines)-h), to-h, 0)
		top = min(top, from)
		view := append([]string(nil), lines[top:top+h]...)
		if top > 0 {
			view[0] = dimStyle.Render(fmt.Sprintf("  ... %d rows above (up)", top+1))
		}
		if rest := len(lines) - top - h; rest > 0 {
			view[h-1] = dimStyle.Render(fmt.Sprintf("  ... %d rows below (down)", rest+1))
		}
		lines = view
	}
	lines = append(head, lines...)
	help := "tab/down next · up prev · space toggles · enter next or adds · ctrl+r run · esc back"
	if c.Annotations[uihint.Guided] == uihint.GuidedImport {
		help = "ctrl+g guided import · " + help
	}
	return lines, help
}

func cleanAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = CleanLine(s)
	}
	return out
}

func (m *model) runView() ([]string, string) {
	r := m.run
	var text strings.Builder
	for _, s := range r.segs {
		text.Write(s.data)
	}
	all := outputRows(Clean(text.String()), m.w-1)
	if r.quiet && !r.done {
		all = []string{"working..."}
	}
	// the prompt, if any, is the last thing: shown apart from the transcript
	var modal []string
	if p := r.prompt; p != nil {
		all = trimPrompt(all, p.text, m.w-1)
		ans := ""
		if p.secret {
			ans = p.mask.view()
		} else {
			ans = p.line.view()
		}
		kind := "typed text"
		if p.secret {
			kind = "hidden: nothing you type is shown or kept"
		}
		// The question is wrapped, never clipped: a question that carries
		// the net and the request is read whole.
		for _, l := range wrap(CleanLine(p.text), m.w-1) {
			modal = append(modal, promptStyle.Render(l))
		}
		modal = append(modal, "> "+ans+"_", dimStyle.Render("("+kind+")"))
		if m.notice != "" {
			for _, l := range wrapWords(CleanLine(m.notice), m.w-1) {
				modal = append(modal, errStyle.Render(l))
			}
		}
	}
	var end []string // how it ended, whole
	if r.done {
		switch {
		case r.err == nil:
			end = append(end, dimStyle.Render("done"))
		default:
			status := "spo: "
			if errors.Is(r.err, context.Canceled) {
				status = "cancelled: "
			}
			for _, l := range wrapError(status+r.err.Error(), m.w-1) {
				end = append(end, errStyle.Render(l))
			}
			end = end[:min(len(end), max(m.bodyHeight()-4, 1))]
		}
		if m.notice != "" {
			end = append(end, errStyle.Render(fit(CleanLine(m.notice), m.w-1)))
		}
	}
	h := m.bodyHeight() - 1 - len(modal) - len(end)
	if h < 1 {
		h = 1
	}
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
	title := "$ " + r.cmdline
	if len(all) > h {
		where := fmt.Sprintf("[rows %d-%d of %d] ", r.scroll+1, shown, len(all))
		title = where + title
	}
	lines := []string{titleStyle.Render(fit(title, m.w-1))}
	lines = append(lines, all[r.scroll:shown]...)
	for len(lines) < h+1 {
		lines = append(lines, "")
	}
	lines = append(lines, modal...)
	help := ""
	switch {
	case r.prompt != nil:
		help = "enter answer · pgup/pgdown scroll the output · esc or ctrl+c cancel the command"
	case !r.done && r.cancelling:
		help = "cancelling… ctrl+c again quits"
	case !r.done:
		help = "running · esc cancel · up/down scroll · 2-5 lists, 6 back"
	default:
		lines = append(lines, end...)
		help = "esc back · n next step · e run again · ? help · q quit"
		if h := r.decideHelp(); h != "" {
			help = h + "esc back · ? help"
		}
		if r.sensitive {
			help = "this output is cleared when you leave · " + help
		}
	}
	return lines, help
}

// row is a line of a list: the one the cursor is on has a mark as well as being
// drawn reversed, which a terminal without attributes does not show.
func row(s string, selected bool, w int) string {
	if selected {
		return selStyle.Render(fit("> "+s, w))
	}
	return fit("  "+s, w)
}

// trimPrompt removes the pending prompt's own text from the end of the
// transcript lines, so it is drawn once, in the modal.
func trimPrompt(all []string, prompt string, w int) []string {
	n := len(wrap(Clean(prompt), w))
	if n > len(all) {
		return all
	}
	return all[:len(all)-n]
}

// unlockView is the passphrase modal that lets the names be listed. It
// replaces the form while it is open, so it is never cut off by a long form.
func (m *model) unlockView() ([]string, string) {
	u := m.unlock
	lines := []string{titleStyle.Render(fit("spo "+CleanLine(m.form.node.pathString()), m.w-1)), ""}
	for _, l := range wrap(CleanLine(u.text), m.w-1) {
		lines = append(lines, promptStyle.Render(l))
	}
	lines = append(lines, "> "+u.mask.view()+"_", dimStyle.Render("(hidden: nothing you type is shown or kept)"))
	return lines, "enter list the names · esc cancel"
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

// wrapWords breaks text at spaces into lines of at most w columns; a word
// longer than a line is cut.
func wrapWords(s string, w int) []string {
	var out []string
	cur := ""
	for _, word := range strings.Fields(s) {
		for ansi.StringWidth(word) > w {
			if cur != "" {
				out, cur = append(out, cur), ""
			}
			head := ansi.Truncate(word, w, "")
			out, word = append(out, head), word[len(head):]
		}
		switch {
		case cur == "":
			cur = word
		case ansi.StringWidth(cur)+1+ansi.StringWidth(word) <= w:
			cur += " " + word
		default:
			out, cur = append(out, cur), word
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}
