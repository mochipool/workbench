package tui

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
)

// The peer session inside the TUI, and the live lists of the workspace it holds
// open. The session is the tree's own command (`spo session`), run in the
// background; the lists come from uidesk.Source; everything done to a line is a
// command of the tree, run in the foreground as from its form. This file starts,
// stops, shows and routes, and decides nothing.
//
// What a session or a peer causes can change the lists, the status line and the
// activity log. It never changes the screen, the question that is open, or what a
// run on the screen is about.
//
// spec: SPO-Xmail-IF-030, SPO-Xmail-SEC-012

var anyDigits = regexp.MustCompile(`[0-9]+`)

const (
	deskEvery  = 5 * time.Second // how often the lists are read again with no event
	maxLog     = 500             // lines of the activity log
	maxLogLine = 400             // characters of one of them
	closeWait  = 20 * time.Second
)

type (
	viewMsg struct {
		view uidesk.View
		err  error
	}
	tickMsg struct{ run int }
)

// deskState is the session, its lists and its log.
type deskState struct {
	nodes map[string]*node // the commands that hold the workspace open, by kind

	run  *runState // the running one, nil when there is none
	kind string
	// next is what to start when run has ended ("" for nothing).
	next  string
	last  error // how the last one ended
	stuck error // a tunnel that did not stop: nothing may be started any more

	view    uidesk.View
	have    bool
	problem string // why the lists could not be read
	loading bool
	again   bool

	log    []string
	part   string // an unfinished line of output
	scroll int    // lines back from the end of the log

	thread *thread
	// swallow: the session or the lists failed while they started; what is still
	// typed for their question must not act as keys.
	swallow bool
	had     bool // the one that ended had shown its lists
	// deaf: the session says it cannot listen (the relay is not reached).
	deaf      bool
	complaint string // the last line, digits aside
	repeats   int

	sel map[screen]string // the selected line, by its id
	idx map[screen]int    // where it was, for when it is gone
}

func (d *deskState) init(root *cobra.Command) {
	d.nodes, d.sel, d.idx = map[string]*node{}, map[screen]string{}, map[screen]int{}
	for _, c := range root.Commands() { // a hidden one too: the menu does not list it
		if k := c.Annotations[uihint.Desk]; k != "" {
			d.nodes[k] = &node{cmd: c, path: []string{c.Name()}}
		}
	}
}

func (d *deskState) on() bool { return d.run != nil }

// linked reports that a session of this program is connected.
func (d *deskState) linked() bool { return d.on() && d.have && d.view.Linked }

func (d *deskState) prompt() *promptState {
	if d.run == nil {
		return nil
	}
	return d.run.prompt
}

func (d *deskState) wipe() {
	if d.run != nil {
		if d.run.prompt != nil {
			d.run.prompt.mask.clear()
		}
		d.run.cancel()
	}
	d.view, d.have, d.next, d.thread = uidesk.View{}, false, "", nil
}

func (p *promptState) insert(s string) {
	if p.secret {
		p.mask.insert(s)
	} else {
		p.line.insert(s)
	}
}

// answer takes what was typed.
func (p *promptState) answer() (r promptReply, shown string) {
	if !p.secret {
		r.line = strings.TrimSpace(p.line.String())
		return r, r.line
	}
	if r.buf = p.mask.take(); r.buf == nil {
		r.buf = secret.Take([]byte{})
	}
	return r, "(hidden)"
}

// ---- the session ---------------------------------------------------------------

// startDesk runs the session, or only the lists, in the background and shows the
// activity screen, where its questions are answered.
func (m *model) startDesk(kind string, args []string, fds []int) {
	d := &m.desk
	n := d.nodes[kind]
	closeUnused := func() { m.closeFDs(&runState{fds: fds}) }
	switch {
	case n == nil || m.opts.Desk == nil:
		closeUnused()
		return
	case d.stuck != nil:
		closeUnused()
		m.notice = "a tunnel did not stop: quit and start spo again before a new session"
		return
	case d.on():
		closeUnused()
		m.notice = "a session runs already; s stops it"
		return
	case m.status.Empty:
		closeUnused()
		m.notice = "there is no workspace here yet, so there is nothing to open"
		return
	}
	if args == nil {
		args = append(append([]string(nil), m.opts.Globals...), n.path...)
	}
	m.runSeq++
	ctx, cancel := context.WithCancel(context.Background())
	d.had = false
	d.run, d.kind, d.last, d.problem, d.part = &runState{id: m.runSeq, node: n, cancel: cancel, fds: fds}, kind, nil, "", ""
	if kind == uihint.DeskSession {
		m.logLine("Starting the session.")
	} else {
		m.logLine("Opening the lists.")
	}
	m.screen, d.scroll, d.swallow, d.deaf = scActivity, 0, false, false
	m.running.Add(1)
	go m.execute(ctx, d.run.id, args)
	m.nextTick()
}

// stopDesk ends the session or the lists. What was queued stays queued.
func (m *model) stopDesk() {
	if r := m.desk.run; r != nil && !r.cancelling {
		r.cancelling = true
		if p := r.prompt; p != nil {
			r.prompt = nil
			p.mask.clear()
			p.reply <- promptReply{err: context.Canceled}
		}
		r.cancel()
		m.logLine("Stopping.")
	}
}

// toggleSession is the key s: it starts a session, or asks and stops it.
func (m *model) toggleSession() {
	d := &m.desk
	switch {
	case !d.on():
		m.startDesk(uihint.DeskSession, nil, nil)
	case d.run.cancelling:
		m.notice = "the session is stopping; it waits for the command that uses the workspace, if one does"
	case d.kind == uihint.DeskLists, d.have && !d.view.Linked:
		d.next = uihint.DeskSession // the lists give way to a session
		m.stopDesk()
		m.screen, d.scroll = scActivity, 0
	default:
		m.ask = &question{text: "Stop the session? Your peers can no longer reach this device; what waits in the outbox goes in the next session.", yes: func(m *model) tea.Cmd {
			m.stopDesk()
			return nil
		}}
	}
}

// toggleLists is the key o: the lists without a connection.
func (m *model) toggleLists() {
	d := &m.desk
	switch {
	case !d.on():
		m.startDesk(uihint.DeskLists, nil, nil)
	case d.linked():
		m.notice = "the session has the lists open"
	default:
		m.stopDesk()
	}
}

func (m *model) logLine(s string) {
	r := []rune(CleanLine(s))
	if len(r) > maxLogLine {
		r = append(r[:maxLogLine], '…')
	}
	d := &m.desk
	line := string(r)
	// the same complaint every few seconds is kept once, with a count
	if strings.HasPrefix(line, "note: ") && d.complaint == anyDigits.ReplaceAllString(line, "#") && len(d.log) > 0 {
		d.repeats++
		d.log[len(d.log)-1] = fmt.Sprintf("(%d times) %s", d.repeats+1, line)
		return
	}
	d.complaint, d.repeats = anyDigits.ReplaceAllString(line, "#"), 0
	if strings.HasPrefix(line, "note: listening for peers") {
		d.deaf = true
	} else if strings.HasSuffix(line, " is online") {
		d.deaf = false
	}
	d.log = append(d.log, line)
	if len(d.log) > maxLog {
		d.log = append([]string(nil), d.log[len(d.log)-maxLog:]...)
	}
	if d.scroll > 0 { // reading further up: stay there
		d.scroll = min(d.scroll+1, len(d.log))
	}
}

// deskOut, deskPrompt and deskDone take what belongs to the background command.
func (m *model) deskOut(msg outMsg) bool {
	d := &m.desk
	if d.run == nil || d.run.id != msg.run {
		return false
	}
	text := d.part + string(msg.data)
	d.part = ""
	for {
		line, rest, whole := strings.Cut(text, "\n")
		if !whole {
			if len(line) > 4*maxLogLine {
				m.logLine(line)
				line = ""
			}
			d.part = line
			break
		}
		m.logLine(line)
		text = rest
	}
	m.reload()
	return true
}

func (m *model) deskPrompt(msg promptMsg) bool {
	d := &m.desk
	if d.run == nil || d.run.id != msg.run {
		return false
	}
	if !d.run.cancelling {
		d.run.prompt = msg.state // shown on the activity screen only
	}
	return true
}

func (m *model) deskDone(msg doneMsg) bool {
	d := &m.desk
	if d.run == nil || d.run.id != msg.run {
		return false
	}
	m.closeFDs(d.run)
	d.run.cancel()
	cancelled := d.run.cancelling
	d.had = d.have
	next := d.next
	d.run, d.next, d.view, d.have, d.problem = nil, "", uidesk.View{}, false, ""
	m.names.reset()
	switch {
	case errors.Is(msg.err, uidesk.ErrStuck):
		d.stuck = msg.err
		m.logLine("spo: " + msg.err.Error())
		m.logLine("Quit and start spo again before you start another session.")
	case msg.err != nil && !(cancelled && errors.Is(msg.err, context.Canceled)):
		d.last = msg.err
		d.swallow = !d.had
		m.logLine("spo: " + msg.err.Error())
		if d.kind == uihint.DeskSession {
			m.logLine("There is no session now. o opens the inbox, the outbox and the peers without one; the command session in the menu takes options.")
		}
	}
	m.refreshStatus()
	if next != "" && d.stuck == nil {
		back := m.screen // the operator may be elsewhere by now: the screen is theirs
		m.startDesk(next, nil, nil)
		m.screen = back
	}
	return true
}

func (m *model) nextTick() {
	id, send := m.desk.run.id, m.send
	time.AfterFunc(deskEvery, func() { send(tickMsg{id}) })
}

func (m *model) tick(msg tickMsg) {
	if r := m.desk.run; r != nil && r.id == msg.run {
		m.reload()
		m.nextTick()
	}
}

// reload reads the lists again, off the goroutine that draws, one reading at a time.
func (m *model) reload() {
	d := &m.desk
	if m.opts.Desk == nil || !d.on() || m.lock.on {
		return
	}
	if d.loading {
		d.again = true
		return
	}
	d.loading = true
	src, send := m.opts.Desk, m.send
	go func() {
		v, err := src.View(context.Background())
		send(viewMsg{v, err})
	}()
}

func (m *model) viewDone(msg viewMsg) {
	d := &m.desk
	d.loading = false
	switch {
	case m.lock.on:
		return
	case !d.on() || errors.Is(msg.err, uidesk.ErrClosed):
		d.view, d.have = uidesk.View{}, false
	case msg.err != nil:
		d.problem = "the lists could not be read: " + msg.err.Error()
	default:
		d.view, d.have, d.problem = msg.view, true, ""
	}
	if d.again {
		d.again = false
		m.reload()
	}
}

// ---- a question of the TUI's own -------------------------------------------------

// question is a yes or no asked because of a key the operator pressed. What yes does is
// fixed when it opens.
type question struct {
	text string
	yes  func(*model) tea.Cmd
}

func (m *model) askKey(k keyInput) (tea.Model, tea.Cmd) {
	q := m.ask
	switch {
	case k.text == "y" || k.text == "Y":
		m.ask = nil
		return m, q.yes(m)
	case k.text == "n" || k.text == "N" || k.name == "esc" || k.name == "ctrl+c":
		m.ask = nil
	}
	return m, nil
}

func (m *model) askView() ([]string, string) {
	lines := []string{""}
	for _, l := range wrapWords(CleanLine(m.ask.text), m.w-1) {
		lines = append(lines, promptStyle.Render(l))
	}
	return lines, "y yes · n or esc no"
}

// askQuit quits, after a question when that ends a session.
func (m *model) askQuit() (tea.Model, tea.Cmd) {
	running := m.run != nil && !m.run.done && m.screen != scRun
	if !m.desk.linked() && !running {
		return m.quit()
	}
	text := "Quit? The session ends with it: your peers can no longer reach this device."
	if running {
		text = "Quit? The command that is still running is cancelled."
	}
	m.ask = &question{text: text, yes: func(m *model) tea.Cmd {
		_, cmd := m.quit()
		return cmd
	}}
	return m, nil
}

// ---- keys ----------------------------------------------------------------------

// deskKey takes the keys that work on the menu and on every list.
func (m *model) deskKey(k keyInput) bool {
	if m.opts.Desk == nil {
		return false
	}
	m.desk.swallow = false
	switch k.text {
	case "6":
		if m.run == nil {
			return false
		}
		m.screen, m.notice = scRun, ""
	case "1":
		m.show(scMenu)
	case "2":
		m.show(scInbox)
	case "3":
		m.show(scOutbox)
	case "4":
		m.show(scPeers)
	case "5":
		m.show(scActivity)
	case "s":
		m.notice = ""
		m.toggleSession()
	case "o":
		m.notice = ""
		m.toggleLists()
	default:
		return false
	}
	return true
}

func (m *model) show(s screen) {
	m.notice = ""
	m.screen = s
	m.desk.scroll = 0
	m.reload()
}

// places are the entries that lead to the session and its lists.
func (m *model) places() []entry {
	if m.opts.Desk == nil || m.status.Empty {
		return nil
	}
	start := entry{label: "Start the session (s)", short: "Meet your peers; everything else keeps working beside it", act: (*model).toggleSession}
	if m.desk.on() {
		start.label, start.short = "Stop the session (s)", "Peers can no longer reach this device; what waits stays queued"
		if m.desk.kind == uihint.DeskLists || m.desk.have && !m.desk.view.Linked {
			start.label, start.short = "Start the session (s)", "The lists are open without one"
		}
	}
	to := func(s screen) func(*model) { return func(m *model) { m.show(s) } }
	first := []entry{start}
	if m.run != nil {
		first = []entry{{label: "Running command (6)", short: m.run.cmdline, act: func(m *model) { m.screen = scRun }}, start}
	}
	return append(first, []entry{
		{label: "Inbox (2)", short: "What arrived and what waits for your decision", act: to(scInbox)},
		{label: "Outbox (3)", short: "What you sent, and whether they have it", act: to(scOutbox)},
		{label: "Peers (4)", short: "Who is online, and what is known of their wallets", act: to(scPeers)},
		{label: "Activity (5)", short: "What the session did", act: to(scActivity)}}...)
}

// welcome are the ways to a workspace, where there is none.
func (m *model) welcome() []entry {
	if !m.status.Empty {
		return nil
	}
	var out []entry
	for _, l := range m.top.leaves() {
		if w := l.cmd.Annotations[uihint.Welcome]; w != "" {
			out = append(out, entry{label: w, short: "spo " + l.pathString(), n: l, run: true})
		}
	}
	return out
}

// rows is how many lines the list of the screen has, and the id of line i.
func (m *model) rows() (int, func(int) string) {
	v := &m.desk.view
	switch m.screen {
	case scInbox:
		return len(v.Inbox), func(i int) string { return v.Inbox[i].ID }
	case scOutbox:
		return len(v.Outbox), func(i int) string { return v.Outbox[i].ID }
	case scPeers:
		return len(v.Peers), func(i int) string { return v.Peers[i].ID }
	}
	return 0, nil
}

// selected is the line the cursor is on: the same item wherever it moved to, or the
// place it had when it is gone. It is -1 for an empty list.
func (m *model) selected() int {
	n, id := m.rows()
	if n == 0 {
		return -1
	}
	d := &m.desk
	for i := range n {
		if id(i) == d.sel[m.screen] {
			d.idx[m.screen] = i
			return i
		}
	}
	if d.sel[m.screen] == "" { // nobody chose a line: the first, whatever comes first
		return 0
	}
	i := min(d.idx[m.screen], n-1)
	d.sel[m.screen], d.idx[m.screen] = id(i), i
	return i
}

func (m *model) listKey(k keyInput) (tea.Model, tea.Cmd) {
	m.notice = ""
	n, id := m.rows()
	cur := m.selected()
	move := func(i int) {
		if n > 0 {
			i = max(0, min(i, n-1))
			m.desk.sel[m.screen], m.desk.idx[m.screen] = id(i), i
		}
	}
	switch k.name {
	case "ctrl+c":
		return m.askQuit()
	case "esc", "left", "backspace":
		m.show(scMenu)
		return m, nil
	case "up":
		move(cur - 1)
	case "down":
		move(cur + 1)
	case "pgup":
		move(cur - max(m.bodyHeight()/2, 1))
	case "pgdown":
		move(cur + max(m.bodyHeight()/2, 1))
	case "home":
		move(0)
	case "end":
		move(n - 1)
	case "enter", "right":
		move(cur) // chosen: what arrives does not move the cursor from it
		m.openLine(cur)
	}
	if m.deskKey(k) {
		return m, nil
	}
	switch k.text {
	case "q":
		return m.askQuit()
	case "?":
		m.help = true
	case "a", "e":
		if m.screen == scPeers {
			path := []string{"party", "enroll"}
			if k.text == "e" {
				path = []string{"party", "card", "export"}
			}
			m.openCommand(uidesk.Command{Path: path})
			return m, nil
		}
		move(cur)
		m.lineKey(cur, k.text)
	case "j":
		move(cur + 1)
	case "k":
		move(cur - 1)
	case "g":
		move(0)
	case "G":
		move(n - 1)
	case "/":
		m.show(scMenu)
		m.filtering = true
		m.filter.reset()
	case "":
	default:
		move(cur)
		m.lineKey(cur, k.text)
	}
	return m, nil
}

// openLine is Enter on a line.
func (m *model) openLine(i int) {
	if i < 0 {
		return
	}
	switch m.screen {
	case scInbox:
		it := m.desk.view.Inbox[i]
		if it.Form {
			m.openCommand(it.Open)
			return
		}
		if it.Kind == uidesk.Note && it.Reply != nil && len(it.Reply.Args) == 1 {
			if p, ok := m.peerNamed(it.Reply.Args[0]); ok {
				m.openThread(p)
				return
			}
		}
		if m.runCommand(it.Open) && it.Kind == uidesk.Request {
			m.run.item = &it
		}
	case scPeers:
		m.openThread(m.desk.view.Peers[i])
	case scOutbox:
		m.notice = "the line below says all that is known of it; t sends it again, d takes it out"
	}
}

// lineKey is a letter on a line.
func (m *model) lineKey(i int, key string) {
	if i < 0 {
		return
	}
	switch m.screen {
	case scInbox:
		it := m.desk.view.Inbox[i]
		switch key {
		case "r":
			if it.Reply == nil {
				m.notice = "only a message can be answered with a message"
				return
			}
			if len(it.Reply.Args) == 1 {
				if p, ok := m.peerNamed(it.Reply.Args[0]); ok {
					m.openThread(p)
					return
				}
			}
			m.openCommand(*it.Reply)
		case "d":
			if it.Delete == nil {
				m.notice = "this waits for your decision: open it with enter"
				return
			}
			m.openCommand(*it.Delete)
		}
	case scOutbox:
		if o := m.desk.view.Outbox[i]; key == "t" && o.Retry != nil {
			m.openCommand(*o.Retry)
		} else if key == "d" && o.Remove != nil {
			m.openCommand(*o.Remove)
		}
	case scPeers:
		p := m.desk.view.Peers[i]
		switch key {
		case "m":
			m.openThread(p)
		case "i":
			m.runOf(p.Show)
		case "c":
			if p.Challenge != nil {
				m.openCommand(*p.Challenge)
			}
		case "x":
			if p.Revoke != nil {
				m.openCommand(*p.Revoke)
			}
		case "h":
			if p.Lookup == nil {
				return
			}
			c := *p.Lookup
			m.ask = &question{text: "Look up the ADA Handle of " + p.Name + "? This asks your chain provider about their address, so the provider learns that you are interested in it.", yes: func(m *model) tea.Cmd {
				m.runCommand(c)
				return nil
			}}
		}
	}
}

func (m *model) runOf(c *uidesk.Command) {
	if c != nil {
		m.runCommand(*c)
	}
}

// openCommand opens the form of c, filled in, with the cursor on the first field that
// is still empty. Nothing runs until the operator runs it.
func (m *model) openCommand(c uidesk.Command) bool {
	n := m.top.find(c.Path)
	if n == nil || !n.runnable() {
		m.notice = "this build has no command " + strings.Join(c.Path, " ")
		return false
	}
	fm := newForm(n)
	args := c.Args
	for _, f := range fm.fields {
		if f.flag != "" || len(args) == 0 {
			continue
		}
		if f.kind == kindList || f.kind == kindArgs {
			break // what an operator adds to it is theirs to type
		}
		if f.text.set(args[0]); f.text.String() != args[0] {
			m.notice = "this line cannot be used: its name holds characters that are not shown"
			return false
		}
		args = args[1:]
	}
	if len(args) > 0 { // a command whose arguments are all one list
		for _, f := range fm.fields {
			if f.flag == "" && f.kind == kindList {
				f.values, args = append([]string(nil), args...), nil
				break
			}
		}
	}
	bad := len(args) > 0
	for _, w := range c.Flags {
		name, value, _ := strings.Cut(strings.TrimPrefix(w, "--"), "=")
		found := false
		for _, f := range fm.fields {
			if f.flag != name {
				continue
			}
			switch f.kind {
			case kindBool:
				f.on = value == "true"
				found = true
			case kindText:
				f.text.set(value)
				found = f.text.String() == value
			}
		}
		bad = bad || !found
	}
	if bad { // never run something else than what the line says
		m.notice = "this line does not fit the command " + strings.Join(c.Path, " ")
		return false
	}
	for i, f := range fm.fields {
		if f.flag == "" && f.text.empty() && len(f.values) == 0 {
			fm.cursor = i
			break
		}
		if fm.cursor = len(fm.fields); f.flag != "" {
			break
		}
	}
	m.from, m.form, m.screen = m.screen, fm, scForm
	if m.from == scRun {
		m.from = scInbox
	}
	m.loadNames()
	return true
}

// runCommand runs c as its form would, and reports whether it runs.
func (m *model) runCommand(c uidesk.Command) bool {
	if !m.openCommand(c) {
		return false
	}
	m.startRun()
	return m.screen == scRun
}

// decideKey is a and r after a review that was opened from the inbox. Both name the
// request the review was about. a runs the approval, which shows the request again
// and asks; r opens the form of the refusal.
func (m *model) decideKey(k keyInput) bool {
	r := m.run
	if r.item == nil || m.form == nil {
		return false
	}
	it := *r.item
	switch {
	case k.text == "a" && it.Approve != nil && r.err == nil:
		m.dropRun()
		m.screen = scInbox
		m.runCommand(*it.Approve)
	case k.text == "r" && it.Refuse != nil:
		m.dropRun()
		m.screen = scInbox
		m.openCommand(*it.Refuse)
	default:
		return false
	}
	return true
}

func (r *runState) decideHelp() string {
	switch {
	case r.item == nil:
		return ""
	case r.err == nil:
		return "a approve (asks first) · r refuse · "
	}
	return "r refuse · "
}

func (m *model) activityKey(k keyInput) (tea.Model, tea.Cmd) {
	d := &m.desk
	if p := d.prompt(); p != nil {
		switch k.name {
		case "esc": // the question stays open; what was typed does not
			p.mask.clear()
			p.line.reset()
			m.show(scMenu)
		case "ctrl+c":
			m.stopDesk()
		case "enter":
			d.run.prompt = nil
			r, shown := p.answer()
			p.reply <- r
			m.logLine(p.text + shown)
		default:
			if p.secret {
				p.mask.handle(k)
			} else {
				p.line.handle(k)
			}
		}
		return m, nil
	}
	if d.swallow {
		switch {
		case k.name == "esc" || k.name == "enter":
			d.swallow = false
			m.notice = ""
			return m, nil
		case k.text != "" || k.name == "space" || k.name == "backspace":
			m.notice = "it did not start, and nothing typed was taken: press enter to go on"
			return m, nil
		}
	}
	if d.on() && !d.have && !d.run.cancelling {
		// It starts, and will ask for the passphrase. What is typed before the
		// question is there must not act as a key.
		switch {
		case k.name == "ctrl+c":
			m.stopDesk()
			return m, nil
		case k.text != "":
			return m, nil
		}
	}
	m.notice = ""
	back := func(n int) { d.scroll = max(0, min(d.scroll+n, max(len(d.log)-1, 0))) }
	switch k.name {
	case "ctrl+c":
		return m.askQuit()
	case "esc", "left", "backspace":
		m.show(scMenu)
	case "up":
		back(1)
	case "down":
		back(-1)
	case "pgup":
		back(m.bodyHeight() - 2)
	case "pgdown":
		back(2 - m.bodyHeight())
	case "end":
		d.scroll = 0
	case "home":
		back(len(d.log))
	}
	if m.deskKey(k) {
		return m, nil
	}
	switch k.text {
	case "q":
		return m.askQuit()
	case "n":
		m.offerNext(strings.Join(d.log, "\n"))
	case "?":
		m.help = true
	}
	return m, nil
}

// ---- views ---------------------------------------------------------------------

// statusLine is on every screen: the session, who is online, what waits and the last event.
//
// spec: SPO-Xmail-OUT-011
func (m *model) statusLine() string {
	if m.opts.Desk == nil {
		return ""
	}
	if m.notice != "" && m.screen >= scInbox {
		return errStyle.Render(fit(CleanLine(m.notice), m.w-1))
	}
	d := &m.desk
	var parts []string
	switch {
	case d.stuck != nil:
		parts = append(parts, "SESSION STUCK: quit and start spo again")
	case d.prompt() != nil:
		parts = append(parts, "SESSION WAITS FOR AN ANSWER: 5 activity")
	case !d.on() && d.last != nil:
		parts = append(parts, "session off: it failed, see 5 activity")
	case !d.on():
		parts = append(parts, "session off")
	case d.run.cancelling:
		parts = append(parts, "session stopping")
	case !d.have:
		parts = append(parts, "session starting")
	case d.view.Linked:
		parts = append(parts, "session ON")
	case d.kind == uihint.DeskSession:
		parts = append(parts, "session runs in another program, lists only")
	default:
		parts = append(parts, "session off, lists open")
	}
	if d.deaf && d.on() {
		parts = append(parts, "RELAY NOT REACHED (5)")
	}
	if r := m.run; r != nil && m.screen != scRun {
		switch {
		case r.prompt != nil:
			parts = append(parts, "COMMAND WAITS FOR AN ANSWER: 6")
		case r.done:
			parts = append(parts, "command finished: 6")
		default:
			parts = append(parts, "command running: 6")
		}
	}
	if d.have {
		online, unread, decide, waiting := d.view.Counts()
		// what waits for the operator first: the end of the line is cut first
		if decide > 0 {
			parts = append(parts, fmt.Sprintf("%d TO DECIDE", decide))
		}
		parts = append(parts, fmt.Sprintf("%d unread", unread), fmt.Sprintf("%d/%d peers online", online, len(d.view.Peers)))
		if waiting > 0 {
			parts = append(parts, fmt.Sprintf("%d waiting to go", waiting))
		}
	}
	if d.on() && len(d.log) > 0 {
		parts = append(parts, d.log[len(d.log)-1])
	}
	return fit(strings.Join(parts, " · "), m.w-1)
}

func when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04")
}

// left is the time from now until t, in the two largest units.
func left(t, now time.Time) string {
	d := t.Sub(now)
	switch {
	case d <= 0:
		return "over"
	case d < time.Hour:
		return fmt.Sprintf("%d min left", int(d.Minutes())+1)
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h left", int(d.Hours()))
	}
	return fmt.Sprintf("%d days left", int(d.Hours()/24))
}

// slotText is the slot that ends a request, the one that is signed.
func slotText(slot uint64) string {
	if slot == 0 {
		return ""
	}
	return fmt.Sprintf(", slot %d", slot)
}

func pad(s string, w int) string {
	s = fit(CleanLine(s), w)
	return s + strings.Repeat(" ", max(w-ansi.StringWidth(s), 0))
}

func (m *model) listView() ([]string, string) {
	d := &m.desk
	v := &d.view
	var title, empty, help string
	var rows, detail []string
	cur := m.selected()
	add := func(label, text string) {
		if text != "" {
			detail = append(detail, wrapUnder(CleanLine(label+text), m.w-1)...)
		}
	}
	switch m.screen {
	case scInbox:
		title, empty = "Inbox", "Nothing has arrived, and nothing waits for a decision of yours."
		help = "enter open · ? help · r reply · d delete · 1,3-5 screens · s session"
		for _, it := range v.Inbox {
			mark, t := " ", when(it.At)
			switch {
			case it.NeedsAction():
				mark, t = "!", "to decide"
				if !it.Until.IsZero() {
					t = left(it.Until, v.At)
				}
			case it.Unread:
				mark = "*"
			}
			if m.w < 70 { // the title is what is read
				rows = append(rows, mark+" "+pad(it.Peer, 8)+" "+CleanLine(it.Title))
				continue
			}
			rows = append(rows, mark+" "+pad(t, 16)+"  "+pad(it.Peer, 14)+"  "+CleanLine(it.Title))
		}
		if cur >= 0 {
			it := v.Inbox[cur]
			add("From "+it.Peer+": ", it.Title)
			if !it.Until.IsZero() {
				add("Until ", when(it.Until)+" UTC ("+left(it.Until, v.At)+")"+slotText(it.Slot))
			}
			switch {
			case it.Kind == uidesk.Request:
				add("", "enter shows what would be signed; you approve or refuse from there. Nothing is signed before you confirm it.")
			case it.Form:
				add("", "enter opens the form that answers it. Nothing happens before you run it.")
			}
		}
	case scOutbox:
		title, empty = "Outbox", "The outbox is empty."
		help = "t send again · d take out · ? help · 1,2,4,5 screens · s session"
		for _, o := range v.Outbox {
			t := ""
			if o.Waiting {
				t = left(o.Until, v.At)
			}
			if m.w < 70 {
				rows = append(rows, pad(o.Peer, 8)+" "+CleanLine(o.Status))
				continue
			}
			rows = append(rows, pad(o.Peer, 14)+"  "+pad(o.What, 18)+"  "+pad(t, 13)+"  "+CleanLine(o.Status))
		}
		if cur >= 0 {
			o := v.Outbox[cur]
			add("", o.Status)
			if o.Waiting {
				add("Expires ", when(o.Until)+" UTC ("+left(o.Until, v.At)+")"+slotText(o.Slot))
			}
			if !o.At.IsZero() {
				add("Queued ", when(o.At)+" UTC, id "+fmt.Sprintf("%.8s", o.ID))
			}
		}
	case scPeers:
		title, empty = "Peers", "No peer yet. e writes your link card for them; a enrolls them from theirs. (party init first, once.)"
		help = "enter talk · ? help · i details · c proof · e my card · a add · x revoke"
		for _, p := range v.Peers {
			state, seen := "offline", "never online"
			if p.Online {
				state, seen = "ONLINE", ""
			} else if !p.LastSeen.IsZero() {
				seen = "seen " + when(p.LastSeen)
			}
			rows = append(rows, pad(p.Name, 14)+"  "+pad(state, 7)+"  "+pad(seen, 21)+"  "+CleanLine(p.Proof))
		}
		if cur >= 0 {
			p := v.Peers[cur]
			add("Wallet: ", p.Proof+"; "+p.Wallet)
			if p.Handle != "" {
				add("ADA Handle: ", p.Handle)
			}
			if p.Reach == "" {
				add("Link: ", "ready: you can reach each other when both are in a session")
			}
			add("Link: ", p.Reach)
			add("Fingerprint ", p.Fingerprint)
		}
	}
	if m.w < 70 { // the keys that matter most on a narrow screen
		help = "enter open · ? help · 1-5 screens · q quit"
	}
	more := 0
	switch m.screen {
	case scInbox:
		more = v.InboxMore
	case scOutbox:
		more = v.OutboxMore
	}
	if n, _ := m.rows(); n > 0 {
		title += fmt.Sprintf("  %d of %d", cur+1, n)
		if more > 0 {
			title += fmt.Sprintf(" (%d more not listed: the command %s shows all)", more, strings.ToLower(strings.Fields(title)[0]))
		}
	}
	lines := []string{titleStyle.Render(fit(title, m.w-1))}
	switch {
	case d.problem != "":
		lines = append(lines, errStyle.Render(fit(CleanLine(d.problem), m.w-1)))
	case !d.on():
		for _, l := range wrapWords("The workspace is sealed, so there is nothing to show yet. s starts the session with your peers and opens it; o opens it to read these lists only, with no connection.", m.w-1) {
			lines = append(lines, dimStyle.Render(l))
		}
		return lines, help
	case !d.have:
		return append(lines, dimStyle.Render("opening...")), help
	}
	if len(rows) == 0 {
		return append(lines, dimStyle.Render("  "+empty)), help
	}
	h := m.bodyHeight() - len(lines)
	if len(detail) > h/2 {
		detail = detail[:max(h/2, 1)]
	}
	h = max(h-len(detail)-1, 1)
	start := max(cur-h+1, 0)
	for i := start; i < len(rows) && i < start+h; i++ {
		lines = append(lines, row(rows[i], i == cur, m.w-1))
	}
	for len(lines) < m.bodyHeight()-len(detail) {
		lines = append(lines, "")
	}
	return append(lines, detail...), help
}

func (m *model) activityView() ([]string, string) {
	d := &m.desk
	lines := []string{titleStyle.Render("Activity (times are UTC)")}
	help := "up/down scroll · n next step · 1-4 screens · s session · ? help · q quit"
	var modal []string
	if p := d.prompt(); p != nil {
		for _, l := range wrap(CleanLine(p.text), m.w-1) {
			modal = append(modal, promptStyle.Render(l))
		}
		ans, kind := p.line.view(), "typed text"
		if p.secret {
			ans, kind = p.mask.view(), "hidden: nothing you type is shown or kept"
		}
		modal = append(modal, "> "+ans+"_", dimStyle.Render("("+kind+")"))
		help = "enter answer · esc answer it later · ctrl+c do not start"
	}
	var all []string
	for _, l := range d.log {
		all = append(all, wrapUnder(l, m.w-1)...)
	}
	if len(all) == 0 {
		all = wrapWords("Nothing yet. s starts a session with your peers: the commands stay usable while it runs.", m.w-1)
	}
	h := max(m.bodyHeight()-1-len(modal), 1)
	end := max(len(all)-d.scroll, min(h, len(all)))
	lines = append(lines, all[max(end-h, 0):end]...)
	if len(modal) > 0 {
		for len(lines) < h+1 {
			lines = append(lines, "")
		}
	}
	return append(lines, modal...), help
}
