package tui

import (
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
)

// A form is a panel titled with the command: its short text, then its fields,
// the required ones first with their mark, the optional ones after a divider
// that counts them, and the Run button, which says in words why it cannot run
// yet. Under the panel, always in sight, the command line the form stands for
// (form.preview: a secret is never in it). The fields scroll inside the panel so
// that the one with the cursor is in view. Nothing here decides what the command
// receives: that is form.build, unchanged.
//
// spec: SPO-Xmail-IF-722, SPO-Xmail-IF-723, SPO-Xmail-IF-051

// formMaxWidth is the widest a form is drawn: wider, its values sit too far
// from their labels to be read together.
const formMaxWidth = 100

func (m *model) formView() ([]string, keys) {
	t := m.th
	fm := m.form
	c := fm.node.cmd
	w := min(ui.ContentWidth(m.w), formMaxWidth)
	inner := w - 4
	title, about := "spo "+CleanLine(fm.node.pathString()), c.Short
	var foot []string
	if fm.ask != nil {
		title, about = fm.ask.title, fm.ask.intro
	} else {
		foot = m.commandSection("Command", "$ "+fm.preview())
	}
	// The head stays; the fields scroll so that the one with the cursor is seen.
	var head []string
	if about != "" {
		short := ui.Wrap(CleanLine(about), inner)
		for _, l := range short[:min(len(short), 2)] {
			head = append(head, t.Muted.Render(l))
		}
	}
	if m.notice != "" {
		head = append(head, ui.Banner(t, theme.Warn, CleanLine(m.notice), inner)...)
	}
	head = append(head, "")
	lines, from, to, completing := m.formRows(fm, inner)
	if h := max(m.bodyHeight()-len(foot)-2-len(head), 3); len(lines) > h {
		lines = scrollTo(t, lines, from, to, h)
	}
	out := ui.Panel(t, title, append(head, lines...), w)
	// the command line is the footer of the body
	out = append(padRows(out, m.bodyHeight()-len(foot)), foot...)
	var ks keys
	if completing {
		ks.note = "tab completes the name"
	}
	return out, ks
}

// scrollTo is the h rows of lines that show the rows from to to (the field with
// the cursor and what is said under it), with the first and the last row saying
// how many rows are above and below when there are. The field itself is never
// one of those two.
func scrollTo(t theme.Theme, lines []string, from, to, h int) []string {
	top := min(max(from-1, 0), len(lines)-h)
	if to > top+h-1 && top+h < len(lines) {
		top = min(to-h+1, len(lines)-h)
	}
	if top > 0 && from <= top {
		top = max(from-1, 0)
	}
	view := append([]string(nil), lines[top:top+h]...)
	if top > 0 {
		view[0] = t.Faint.Render(fmt.Sprintf("  ... %d rows above (up)", top+1))
	}
	if rest := len(lines) - top - h; rest > 0 {
		view[h-1] = t.Faint.Render(fmt.Sprintf("  ... %d rows below (down)", rest+1))
	}
	return view
}

// padRows fills lines with empty rows up to n; it never cuts.
func padRows(lines []string, n int) []string {
	for len(lines) < n {
		lines = append(lines, "")
	}
	return lines
}

// commandSection is the command line under a form or a guided flow: a divider
// with the label and the line broken anywhere, only where the terminal ends,
// with no border beside it, so that what is read is the line as it is,
// character for character.
func (m *model) commandSection(label, line string) []string {
	w := ui.ContentWidth(m.w)
	out := []string{ui.Divider(m.th, label, w)}
	for _, l := range wrap(CleanLine(line), w) {
		out = append(out, m.th.Text.Render(l))
	}
	return out
}

// required reports that the form needs the field filled to run.
func (f *field) isRequired() bool { return f.flag == "" && f.required }

// optionalFrom is the index of the first field after which every field is
// optional, where the divider goes; len(fields) when the last one is required.
func (fm *form) optionalFrom() int {
	i := len(fm.fields)
	for i > 0 && !fm.fields[i-1].isRequired() {
		i--
	}
	return i
}

// formRows are the fields and the Run button in w columns; from and to are the
// rows of the one with the cursor, and completing says a list of names is open.
func (m *model) formRows(fm *form, w int) (lines []string, from, to int, completing bool) {
	t := m.th
	labelW := 8
	for _, f := range fm.fields {
		labelW = max(labelW, ui.Width(CleanLine(f.label)))
	}
	labelW = min(labelW, 22, max(w/3, 8))
	opt := fm.optionalFrom()
	for i, f := range fm.fields {
		if i == opt {
			if i > 0 {
				lines = append(lines, "")
			}
			lines = append(lines, ui.Divider(t, fmt.Sprintf("Optional (%d)", len(fm.fields)-i), w))
		}
		focus := i == fm.cursor
		if focus {
			from = len(lines)
		}
		lines = append(lines, m.fieldRow(fm, f, focus, labelW, w))
		if focus {
			help, names := m.fieldHelp(fm, f, w-4)
			for _, l := range help {
				lines = append(lines, "    "+l)
			}
			completing = names
			to = len(lines)
		}
	}
	lines = append(lines, "")
	focus := fm.cursor == len(fm.fields)
	if focus {
		from = len(lines)
	}
	name, how := "Run", "enter or ctrl+r runs it"
	if fm.ask != nil {
		name, how = "Continue", "enter or ctrl+r goes on"
	}
	lines = append(lines, ui.Button(t, name, focus, fm.runBlocked(), how, w))
	if focus {
		to = len(lines)
	}
	return lines, from, to, completing
}

// fieldRow is one field as an input row: the mark of the cursor, the label, the
// value with a cursor when it has the focus, and at the right end whether it is
// required, and whether it is still empty once a run was tried.
func (m *model) fieldRow(fm *form, f *field, focus bool, labelW, w int) string {
	t := m.th
	mark := "  "
	if focus {
		mark = "> "
	}
	label := ui.Pad(ui.Truncate(t, CleanLine(f.label), labelW), labelW)
	if focus {
		label = t.Title.Render(label)
	}
	tag := ""
	if f.isRequired() {
		switch {
		case fm.tried && fm.missing(f):
			tag = t.Danger.Render("* required: empty")
		case !fm.missing(f):
			tag = t.Muted.Render("* required")
		default:
			tag = t.Warn.Render("* required")
		}
	}
	room := max(w-2-labelW-2-ui.Width(tag)-1, 4)
	val := m.fieldValue(fm, f, focus)
	if focus && ui.Width(val) > room {
		val = ui.TruncateLeft(t, val, room) // the end, where typing goes
	}
	line := mark + label + "  " + ui.Truncate(t, val, room)
	if tag != "" {
		line = ui.Pad(line, w-ui.Width(tag)) + tag
	}
	return line
}

// fieldValue is what a field shows: its value, cleaned, or what it would be.
func (m *model) fieldValue(fm *form, f *field, focus bool) string {
	t := m.th
	cur := ""
	if focus {
		cur = ui.Cursor(t)
	}
	var val string
	switch by := fm.blockedBy(f); {
	case by != "":
		val = t.Faint.Render("(not with " + CleanLine(by) + ")")
	case f.kind == kindBool:
		val = "[ ]"
		if f.on {
			val = "[x]"
		}
	case f.kind == kindSecret:
		val = f.secret.hidden() + cur
		if f.secret.empty() {
			val = cur + t.Faint.Render("(empty: the command asks when it needs it)")
		}
	default:
		val = f.text.view() + cur
		if len(f.values) > 0 {
			val = strings.Join(cleanAll(f.values), ", ") + "  +  " + val
		}
		if f.text.empty() && len(f.values) == 0 {
			hint := f.usage
			if f.def != "" {
				hint = "default " + f.def
			}
			if f.kind == kindPositional && (f.required || fm.ask != nil) {
				hint = ""
			}
			if focus && hint != "" {
				hint = " " + hint
			}
			val = cur + t.Faint.Render(CleanLine(hint))
		}
	}
	if need := fm.neededWith(f); need != "" && !focus {
		val += " " + t.Faint.Render("(needed with "+CleanLine(need)+")")
	}
	return val
}

// fieldHelp is what is said under the field with the cursor, in the muted
// tone: its usage, what the command declared of it with other flags, how to pick
// a path, and the names it completes to, as a list; names reports that list.
func (m *model) fieldHelp(fm *form, f *field, w int) (out []string, names bool) {
	t := m.th
	muted := func(s string) {
		for _, l := range ui.Wrap(CleanLine(s), w) {
			out = append(out, t.Muted.Render(l))
		}
	}
	if f.usage != "" && (f.kind != kindPositional || fm.ask != nil) {
		muted(f.usage)
	}
	if f.kind == kindSecret {
		muted(hiddenWords)
	}
	for _, g := range fm.groupsOf(f) {
		muted(g)
	}
	if f.hint != nil && f.hint.Kind != uihint.KindName {
		muted("ctrl+o picks a " + map[uihint.Kind]string{uihint.KindFile: "file", uihint.KindNewFile: "file", uihint.KindDir: "directory"}[f.hint.Kind])
	}
	if items, at, cur := m.nameChoices(f); len(items) > 0 {
		out = append(out, ui.Choices(t, "tab completes: ", items, at, cur, 5, w)...)
		names = true
	} else if nl := m.nameLine(f); nl != "" {
		muted(nl)
	}
	return out, names
}

// guidedForm reports that the form open is the one with a guided flow.
func (m *model) guidedForm() bool {
	return m.form != nil && m.form.node.cmd.Annotations[uihint.Guided] == uihint.GuidedImport
}

func cleanAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = CleanLine(s)
	}
	return out
}
