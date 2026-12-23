package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
)

// Every screen is drawn in one frame (ui.Frame): the header (the workspace, its
// network as a badge, its mode and how it is open), the tab bar of the places,
// the body, the status bar and the line of keys. The styles are the theme's
// tokens (m.th), and a style is applied only to text that was cleaned first.
//
// spec: SPO-Xmail-IF-701, SPO-Xmail-SEC-703

// The tones, by their names here.
const (
	toneNeutral = theme.Neutral
	toneAccent  = theme.Accent
	toneOK      = theme.OK
	toneWarn    = theme.Warn
	toneDanger  = theme.Danger
	toneInfo    = theme.Info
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

// bodyHeight is the rows of the frame's body: what every screen lays out for,
// and what the review counts as seen.
func (m *model) bodyHeight() int { return ui.BodyRows(m.h) }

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
	minCols = ui.MinWidth
	minRows = ui.MinHeight
)

// keys is what a screen says on the line of keys: a note about its state, and
// the hints when they are not the short help of its context.
type keys struct {
	note  string
	hints []ui.Hint
}

func (m *model) render() string {
	if m.w < minCols || m.h < minRows {
		msg := fmt.Sprintf("spo: the terminal is %dx%d; this screen needs at least %dx%d. Make it larger, or press ctrl+c to cancel or quit.", m.w, m.h, minCols, minRows)
		return ui.Notice(m.th, msg, m.w)
	}
	if m.lock.on {
		return m.lockView()
	}
	w, h := ui.ContentWidth(m.w), m.bodyHeight()
	ctx := m.context()
	var body []string
	var ks keys
	switch {
	case m.help && m.ask == nil:
		// Alone on the body: a screen drawn under the help would count as read
		// (the review of a signing request) while the operator cannot see it.
		body = ui.Overlay(m.th, nil, m.helpBox(min(w, 84), h), w, h)
	case m.screen == scMenu && m.filtering && m.ask == nil && m.unlock == nil && m.picker == nil && m.next == nil:
		under, _ := m.menuView()
		body = ui.Overlay(m.th, under, m.paletteBox(min(w-2, 100), h), w, h)
	default:
		body, ks = m.bodyView()
	}
	return ui.Frame{
		Header: m.header(),
		Tabs:   m.tabBar(),
		Body:   body,
		Status: m.statusLine(),
		Keys:   m.keyLine(ctx, ks),
	}.Render(m.th, m.w, m.h)
}

// bodyView is the body of the screen and what its line of keys says.
func (m *model) bodyView() ([]string, keys) {
	switch {
	case m.ask != nil:
		return m.askView()
	case m.unlock != nil:
		return m.unlockView()
	case m.picker != nil:
		return m.pickerView()
	case m.next != nil:
		return m.nextView()
	case m.screen == scImport:
		return m.importView()
	case m.screen == scForm:
		return m.formView()
	case m.screen == scRun:
		return m.runView()
	case m.screen == scInbox || m.screen == scOutbox || m.screen == scPeers:
		return m.listView()
	case m.screen == scActivity:
		return m.activityView()
	case m.screen == scThread:
		return m.threadView()
	}
	return m.menuView()
}

// context is what the keys mean now, for the line of keys and the help.
func (m *model) context() keyCtx {
	switch {
	case m.lock.on:
		return ctxLock
	case m.ask != nil:
		return ctxAsk
	case m.unlock != nil:
		return ctxUnlock
	case m.picker != nil:
		return ctxPicker
	case m.next != nil:
		return ctxNext
	case m.help:
		return ctxHelp
	}
	switch m.screen {
	case scImport:
		if m.imp != nil {
			switch m.imp.stage {
			case stFolders:
				return ctxImportFolders
			case stSelect:
				return ctxImportSelect
			}
		}
		return ctxImportSummary
	case scForm:
		return ctxForm
	case scRun:
		switch r := m.run; {
		case r == nil, r.done:
			return ctxDone
		case r.prompt != nil:
			return ctxPrompt
		}
		return ctxRunning
	case scInbox:
		return ctxInbox
	case scOutbox:
		return ctxOutbox
	case scPeers:
		return ctxPeers
	case scActivity:
		if m.desk.prompt() != nil {
			return ctxActivityPrompt
		}
		return ctxActivity
	case scThread:
		return ctxThread
	}
	if m.filtering {
		return ctxPalette
	}
	return ctxMenu
}

// keyLine is the line of keys: the screen's note, then its hints.
func (m *model) keyLine(c keyCtx, ks keys) string {
	hints := ks.hints
	if hints == nil {
		hints = m.shortHelp(c)
	}
	return ui.KeyHelp(m.th, ks.note, hints, ui.ContentWidth(m.w))
}

// header names the workspace, its network and mode, and how it is open. When
// that does not fit, the path of the workspace is shortened from the left: how
// it is open (read-only, open for writing) matters more than where it is.
//
// spec: SPO-Xmail-IF-047, SPO-Xmail-SEC-702
func (m *model) header() string {
	s, t := m.status, m.th
	var rest []string
	if s.Network != "" {
		rest = append(rest, ui.NetworkBadge(t, CleanLine(s.Network)))
	}
	if s.Mode != "" {
		rest = append(rest, t.Muted.Render("mode "+CleanLine(s.Mode)))
	}
	switch {
	case m.desk.have && m.desk.view.State != "":
		rest = append(rest, t.Text.Render(CleanLine(m.desk.view.State)))
	case s.State != "":
		rest = append(rest, t.Text.Render(CleanLine(s.State)))
	}
	sep := t.Faint.Render(t.Glyphs.Sep)
	// shortest is what is kept of a path: its last part, mostly
	const shortest = 12
	brand := t.Brand.Render("spo")
	line := func(path string, facts ...string) string {
		parts := []string{brand}
		if path != "" {
			parts = append(parts, t.Muted.Render(path))
		}
		return strings.Join(append(parts, facts...), sep)
	}
	path, width := CleanLine(s.Workspace), ui.ContentWidth(m.w)
	if over := ui.Width(line(path, rest...)) - width; over > 0 {
		have := ui.Width(path)
		if keep := max(have-over, shortest); keep < have {
			path = ui.TruncateLeft(t, path, keep)
		}
	}
	full := line(path, rest...)
	if ui.Width(full) > width && len(rest) > 0 {
		// still too long: how it is open goes first, and the rest is cut
		full = strings.Join(append([]string{brand, rest[len(rest)-1], t.Muted.Render(path)}, rest[:len(rest)-1]...), sep)
	}
	return ui.Truncate(t, full, width)
}

// tabOf is the tab of a screen.
func (m *model) tabOf(s screen) string {
	switch s {
	case scInbox:
		return "2"
	case scOutbox:
		return "3"
	case scPeers:
		return "4"
	case scActivity:
		return "5"
	case scRun:
		return "6"
	case scThread:
		if t := m.desk.thread; t != nil && t.back != scThread {
			return m.tabOf(t.back)
		}
		return "4"
	case scForm, scImport:
		if m.from != s && m.from != scForm && m.from != scImport {
			return m.tabOf(m.from)
		}
	}
	return "1"
}

// tabBar is the places, with what waits in them.
//
// spec: SPO-Xmail-IF-701
func (m *model) tabBar() string {
	t := m.th
	active := m.tabOf(m.screen)
	tabs := []ui.Tab{{Key: "1", Label: "Commands"}}
	d := &m.desk
	if m.opts.Desk != nil {
		inbox, outbox, peers, act := ui.Tab{Key: "2", Label: "Inbox"}, ui.Tab{Key: "3", Label: "Outbox"}, ui.Tab{Key: "4", Label: "Peers"}, ui.Tab{Key: "5", Label: "Activity"}
		if d.have {
			online, unread, decide, waiting := d.view.Counts()
			if decide > 0 {
				inbox.Counts = append(inbox.Counts, ui.Count{Text: fmt.Sprintf("!%d", decide), Tone: toneWarn})
			}
			if unread > 0 {
				inbox.Counts = append(inbox.Counts, ui.Count{Text: fmt.Sprintf("*%d", unread), Tone: toneInfo})
			}
			if waiting > 0 {
				outbox.Counts = append(outbox.Counts, ui.Count{Text: fmt.Sprint(waiting), Tone: toneNeutral})
			}
			if len(d.view.Peers) > 0 {
				peers.Counts = append(peers.Counts, ui.Count{Text: fmt.Sprintf("%d/%d", online, len(d.view.Peers)), Tone: toneNeutral})
			}
		}
		if d.prompt() != nil {
			act.Counts = append(act.Counts, ui.Count{Text: "asks", Tone: toneWarn})
		}
		tabs = append(tabs, inbox, outbox, peers, act)
	}
	if r := m.run; r != nil {
		run := ui.Tab{Key: "6", Label: "Run"}
		switch {
		case r.prompt != nil:
			run.Counts = []ui.Count{{Text: "asks", Tone: toneWarn}}
		case !r.done:
			run.Mark = m.busyMark()
		case r.err != nil:
			run.Counts = []ui.Count{{Text: "failed", Tone: toneDanger}}
		default:
			run.Counts = []ui.Count{{Text: "done", Tone: toneOK}}
		}
		tabs = append(tabs, run)
	}
	for i := range tabs {
		tabs[i].Active = tabs[i].Key == active
	}
	return ui.Tabs(t, tabs, ui.ContentWidth(m.w))
}

// menuEntryRows lays the entries out as rows of a list w columns wide, with the
// headings of the welcome; at is the row of each entry.
func (m *model) menuRows(es []entry, cur, w int) (rows []string, at []int) {
	t := m.th
	width := 0
	for _, e := range es {
		if e.home == nil {
			width = max(width, ui.Width(CleanLine(e.label)))
		}
	}
	width = min(width, 34, max(w/2, 8))
	welcome := len(m.group) == 0 && !m.filtering && m.status.Empty
	badge := m.badgeWidth(es)
	for i, e := range es {
		if e.home != nil { // the block of the home (home.go): its heading, its rows, a gap
			if i == 0 || es[i-1].home == nil {
				rows = append(rows, t.Title.Render(m.homeHeading()))
			}
			at = append(at, len(rows))
			rows = append(rows, m.row(m.homeRow(e.home, badge), i == cur, w))
			if i == len(es)-1 || es[i+1].home == nil {
				rows = append(rows, "")
			}
			continue
		}
		if welcome && i == 0 && e.n != nil && e.n.cmd.Annotations[uihint.Welcome] != "" {
			rows = append(rows, t.Title.Render("Start here"))
		}
		if welcome && i > 0 && es[i-1].n != nil && es[i-1].n.cmd.Annotations[uihint.Welcome] != "" && (e.n == nil || e.n.cmd.Annotations[uihint.Welcome] == "") {
			rows = append(rows, "", t.Title.Render("Every command"))
		}
		label := CleanLine(e.label)
		if g, ok := strings.CutSuffix(label, " >"); ok && len(m.group) >= 0 {
			label = g + " " + t.Glyphs.Group
		}
		label = fit(label, width)
		padding := strings.Repeat(" ", max(width-ui.Width(label), 0))
		at = append(at, len(rows))
		rows = append(rows, m.row(label+padding+"  "+CleanLine(e.short), i == cur, w))
	}
	return rows, at
}

// row is a line of a list: the one the cursor is on has a mark as well as being
// drawn in the selection style, which a terminal without attributes does not show.
func (m *model) row(s string, selected bool, w int) string { return ui.ListRow(m.th, s, selected, w) }

// menuView is the tree of commands: where it is (a breadcrumb), the entries,
// and on a wide terminal what the entry under the cursor is.
//
// spec: SPO-Xmail-IF-704
func (m *model) menuView() ([]string, keys) {
	t := m.th
	es := m.menuEntries()
	key := m.current().pathString()
	cur := min(max(m.cursors[key], 0), max(len(es)-1, 0))
	if !m.filtering {
		es, cur = m.entries(), m.cursor()
	}
	w := ui.ContentWidth(m.w)
	crumbs := []string{"commands"}
	for _, g := range m.group {
		crumbs = append(crumbs, CleanLine(g.name()))
	}
	lines := []string{ui.Breadcrumb(t, crumbs, w)}
	h := m.bodyHeight() - 1
	if len(m.group) == 0 && !m.filtering && m.status.Empty {
		intro := "Welcome. There is no workspace in this directory yet. A workspace is one sealed file with your pool's keys and records; start with one of these."
		for _, l := range ui.Wrap(intro, w) {
			lines = append(lines, t.Muted.Render(l))
			h--
		}
		lines = append(lines, "")
		h--
	}
	if m.notice != "" {
		for _, l := range ui.Banner(t, toneWarn, CleanLine(m.notice), w) {
			lines = append(lines, l)
			h--
		}
	}
	listW, detailW := w, 0
	if m.w >= ui.WideWidth && len(es) > 0 {
		listW = w * 11 / 20
		detailW = w - listW - 2
	}
	rows, at := m.menuRows(es, cur, listW)
	if len(es) == 0 {
		rows = []string{t.Muted.Render("  nothing matches")}
		at = []int{0}
	}
	h = max(h, 1)
	start := 0
	if c := at[min(cur, len(at)-1)]; c >= h {
		start = c - h + 1
	}
	shown := rows[start:min(start+h, len(rows))]
	if detailW == 0 {
		return append(lines, shown...), keys{}
	}
	title, detail := m.detail(es[cur], detailW-4)
	panel := ui.Panel(t, title, padTo(detail, h-2), detailW)
	for i := range h {
		left := ""
		if i < len(shown) {
			left = shown[i]
		}
		right := ""
		if i < len(panel) {
			right = panel[i]
		}
		lines = append(lines, ui.Pad(ui.Truncate(t, left, listW), listW)+"  "+right)
	}
	return lines, keys{}
}

func padTo(lines []string, n int) []string {
	if len(lines) > n {
		return lines[:max(n, 0)]
	}
	for len(lines) < n {
		lines = append(lines, "")
	}
	return lines
}

// detail is what the detail pane says of an entry, from the command's own
// metadata (its usage line, Short, Long and flags), cleaned. The TUI keeps no
// copy of what a command says of itself.
func (m *model) detail(e entry, w int) (string, []string) {
	t := m.th
	para := func(s string, style func(...string) string) []string {
		var out []string
		for _, p := range strings.Split(strings.TrimSpace(s), "\n\n") {
			if out != nil {
				out = append(out, "")
			}
			for _, l := range ui.Wrap(CleanLine(p), w) {
				out = append(out, style(l))
			}
		}
		return out
	}
	if e.home != nil {
		return m.homeDetail(e.home, w)
	}
	if e.n == nil {
		return CleanLine(e.label), para(e.short, t.Text.Render)
	}
	c := e.n.cmd
	title := "spo " + CleanLine(e.n.pathString())
	var out []string
	if len(e.n.children) > 0 && !e.run {
		out = append(out, para(c.Short, t.Text.Render)...)
		out = append(out, "", t.Title.Render("Commands"))
		var kv []ui.KV
		for _, ch := range e.n.children {
			if len(ch.children) == 0 && !ch.runnable() {
				continue
			}
			kv = append(kv, ui.KV{Key: CleanLine(ch.name()), Value: CleanLine(ch.cmd.Short)})
		}
		return title, append(out, ui.KeyValue(t, kv, w)...)
	}
	out = append(out, ui.KeyValue(t, []ui.KV{{Key: "Usage", Value: CleanLine(c.UseLine())}}, w)...)
	out = append(out, "")
	out = append(out, para(c.Short, t.Title.Render)...)
	if c.Long != "" {
		out = append(out, "")
		out = append(out, para(c.Long, t.Muted.Render)...)
	}
	// the flags a run needs first, then the rest, in the order of the command
	var need, rest []ui.KV
	c.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if f.Hidden || f.Name == "help" || isGlobal(f) || secretKind(f) == uihint.SecretOut {
			return
		}
		name := "--" + f.Name
		if tp := f.Value.Type(); tp != "bool" {
			name += " " + tp
		}
		kv := ui.KV{Key: CleanLine(name), Value: CleanLine(f.Usage)}
		if req := f.Annotations[cobra.BashCompOneRequiredFlag]; len(req) > 0 && req[0] == "true" {
			need = append(need, kv)
			return
		}
		rest = append(rest, kv)
	})
	if len(need) > 0 {
		out = append(out, "", t.Title.Render("Required flags"))
		out = append(out, ui.KeyValue(t, need, w)...)
	}
	if len(rest) > 0 {
		heading := "Flags"
		if len(need) > 0 {
			heading = "Other flags"
		}
		out = append(out, "", t.Title.Render(heading))
		out = append(out, ui.KeyValue(t, rest, w)...)
	}
	return title, out
}

// helpBox is the help (?): the keys of this screen first, then those of every
// screen, as a dialog of w columns and h rows that scrolls.
//
// spec: SPO-Xmail-IF-702
func (m *model) helpBox(w, h int) []string {
	t := m.th
	inner := max(w-4, 10)
	here := m.helpContext
	order := []keyCtx{here}
	if here != ctxGlobal {
		order = append(order, ctxGlobal)
	}
	for _, kh := range keyHelps {
		if kh.ctx != here && kh.ctx != ctxGlobal && kh.ctx != ctxHelp {
			order = append(order, kh.ctx)
		}
	}
	var all []string
	for i, c := range order {
		kh := helpOf(c)
		title := kh.title
		if i == 0 {
			title = "This screen: " + title
		}
		if i > 0 {
			all = append(all, "")
		}
		all = append(all, t.Title.Render(ui.Truncate(t, title, inner)))
		if kh.note != "" {
			for _, l := range ui.Wrap(kh.note, inner) {
				all = append(all, t.Faint.Render(l))
			}
		}
		kw := 14
		for _, it := range kh.items {
			if it.when != nil && !it.when(m) {
				continue
			}
			hn := it.hint()
			for j, l := range ui.Wrap(hn.Desc, max(inner-kw-2, 8)) {
				k := ""
				if j == 0 {
					k = hn.Key
				}
				all = append(all, "  "+t.Key.Render(ui.Pad(ui.Truncate(t, k, kw), kw))+t.Text.Render(l))
			}
		}
	}
	rows := max(h-3, 1)
	m.helpTop = min(max(m.helpTop, 0), max(len(all)-rows, 0))
	shown := all[m.helpTop:min(m.helpTop+rows, len(all))]
	foot := ui.Position(m.helpTop, len(shown), len(all)) + "  (up/down, pgup/pgdn; any other key goes back)"
	body := append(append([]string(nil), shown...), t.Faint.Render(ui.Truncate(t, foot, inner)))
	return ui.Panel(t, "Keys", body, w)
}

func (m *model) formView() ([]string, keys) {
	t := m.th
	fm := m.form
	c := fm.node.cmd
	// The head stays; the fields scroll so that the one with the cursor is seen.
	head := []string{t.Title.Render(fit("spo "+CleanLine(fm.node.pathString()), m.w-1))}
	if c.Short != "" {
		head = append(head, fit(CleanLine(c.Short), m.w-1))
	}
	if m.notice != "" {
		for _, l := range wrapWords(CleanLine(m.notice), m.w-1) {
			head = append(head, t.Notice.Render(l))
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
			val = t.Faint.Render("(not with " + CleanLine(by) + ")")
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
				val = t.Faint.Render("(empty: the command asks when it needs it)")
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
				val += t.Faint.Render(CleanLine(hint))
				if focus {
					val = "_ " + t.Faint.Render(CleanLine(hint))
				}
			}
		}
		if need := fm.neededWith(f); need != "" && !focus {
			val += " " + t.Faint.Render("(needed with "+CleanLine(need)+")")
		}
		line := mark + fmt.Sprintf("%-22s", fit(CleanLine(f.label), 22)) + " " + val
		if focus {
			line = t.Title.Render(line)
			from = len(lines)
		}
		lines = append(lines, line)
		if focus {
			for _, g := range fm.groupsOf(f) {
				lines = append(lines, "      "+t.Faint.Render(fit(CleanLine(g), m.w-8)))
			}
			if f.hint != nil && f.hint.Kind != uihint.KindName {
				lines = append(lines, "      "+t.Faint.Render("ctrl+o picks a "+map[uihint.Kind]string{uihint.KindFile: "file", uihint.KindNewFile: "file", uihint.KindDir: "directory"}[f.hint.Kind]))
			}
			if nl := m.nameLine(f); nl != "" {
				lines = append(lines, "      "+t.Faint.Render(fit(nl, m.w-8)))
			}
		}
		if focus && f.usage != "" && f.kind != kindPositional {
			for _, u := range wrap(CleanLine(f.usage), m.w-8) {
				lines = append(lines, "      "+t.Faint.Render(u))
			}
		}
		if focus {
			to = len(lines)
		}
	}
	run := "  [ Run ]"
	if fm.cursor == len(fm.fields) {
		run = t.Selected.Render("> [ Run ]")
	}
	lines = append(lines, "", run, "", t.Faint.Render(fit("$ "+fm.preview(), m.w-1)))
	if fm.cursor == len(fm.fields) {
		from, to = len(lines)-3, len(lines)
	}
	if p := fm.groupProblem(); p != "" && m.notice == "" {
		lines = append(lines, t.Faint.Render(fit(CleanLine(p), m.w-1)))
	}
	if h := max(m.bodyHeight()-len(head), 3); len(lines) > h {
		top := max(min(from-1, len(lines)-h), to-h, 0)
		top = min(top, from)
		view := append([]string(nil), lines[top:top+h]...)
		if top > 0 {
			view[0] = t.Faint.Render(fmt.Sprintf("  ... %d rows above (up)", top+1))
		}
		if rest := len(lines) - top - h; rest > 0 {
			view[h-1] = t.Faint.Render(fmt.Sprintf("  ... %d rows below (down)", rest+1))
		}
		lines = view
	}
	return append(head, lines...), keys{}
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

func (m *model) runView() ([]string, keys) {
	t := m.th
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
			modal = append(modal, t.Prompt.Render(l))
		}
		modal = append(modal, "> "+ans+"_", t.Faint.Render("("+kind+")"))
		if m.notice != "" {
			for _, l := range wrapWords(CleanLine(m.notice), m.w-1) {
				modal = append(modal, t.Notice.Render(l))
			}
		}
	}
	var end []string // how it ended, whole
	if r.done {
		switch {
		case r.err == nil:
			end = append(end, t.OK.Render(t.Glyphs.OK+" done"))
		default:
			status := "spo: "
			if errors.Is(r.err, context.Canceled) {
				status = "cancelled: "
			}
			for _, l := range wrapError(status+r.err.Error(), m.w-1) {
				end = append(end, t.Danger.Render(l))
			}
			end = end[:min(len(end), max(m.bodyHeight()-4, 1))]
		}
		if m.notice != "" {
			end = append(end, t.Notice.Render(fit(CleanLine(m.notice), m.w-1)))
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
	if !r.done {
		title = m.busyMark() + " " + title
	}
	lines := []string{t.Title.Render(fit(title, m.w-1))}
	lines = append(lines, all[r.scroll:shown]...)
	for len(lines) < h+1 {
		lines = append(lines, "")
	}
	lines = append(lines, modal...)
	var ks keys
	switch {
	case r.prompt != nil:
	case !r.done && r.cancelling:
		ks.note = "cancelling… ctrl+c again quits"
		ks.hints = []ui.Hint{}
	case !r.done:
		ks.note = "running"
	default:
		lines = append(lines, end...)
		if r.sensitive {
			ks.note = "this output is cleared when you leave"
		}
	}
	return lines, ks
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
func (m *model) unlockView() ([]string, keys) {
	t := m.th
	u := m.unlock
	lines := []string{t.Title.Render(fit("spo "+CleanLine(m.form.node.pathString()), m.w-1)), ""}
	for _, l := range wrap(CleanLine(u.text), m.w-1) {
		lines = append(lines, t.Prompt.Render(l))
	}
	lines = append(lines, "> "+u.mask.view()+"_", t.Faint.Render("(hidden: nothing you type is shown or kept)"))
	return lines, keys{}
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
