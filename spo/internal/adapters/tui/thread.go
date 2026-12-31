package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
)

// The conversation with one peer: what went both ways, oldest first, each thing
// this device sent with how far it got, and a line to write on. Sending is the
// tree's command `message`, run without leaving the screen. What arrives is added
// at the end: it moves no cursor and takes nothing out of the line being written.
//
// spec: SPO-Xmail-IF-048, SPO-Xmail-SEC-012

// thread is the conversation that is open.
type thread struct {
	peer string // uidesk.Peer.ID
	name string
	back screen
	line lineInput
	// top is the first row shown while the operator reads further up; follow
	// keeps the newest in sight.
	top    int
	follow bool
	// sending is the text on its way into the outbox, "" when none is.
	sending string
}

// openThread shows the conversation with a peer and marks what it holds unread
// as read: the one write a key on a list does, and only because it was pressed.
func (m *model) openThread(p uidesk.Peer) {
	t := m.desk.thread
	if t == nil || t.peer != p.ID {
		t = &thread{peer: p.ID}
		m.desk.thread = t
	}
	t.name, t.follow = p.Name, true
	if m.screen != scThread {
		t.back = m.screen
	}
	m.screen, m.notice = scThread, ""
	m.markRead(p.ID)
}

func (m *model) markRead(peer string) {
	var cmds []uidesk.Command
	for _, x := range m.desk.view.Msgs {
		if x.Peer == peer && x.Read != nil {
			cmds = append(cmds, *x.Read)
		}
	}
	var next func()
	next = func() {
		if len(cmds) == 0 {
			return
		}
		c := cmds[0]
		cmds = cmds[1:]
		m.quietly(c.Path, c.Args, func(err error) {
			if err == nil {
				next()
			}
		})
	}
	next()
}

func (m *model) peerNamed(name string) (uidesk.Peer, bool) {
	for _, p := range m.desk.view.Peers {
		if p.Name == name {
			return p, true
		}
	}
	return uidesk.Peer{}, false
}

func (m *model) threadKey(k keyInput) (tea.Model, tea.Cmd) {
	t := m.desk.thread
	m.notice = ""
	page := max(m.bodyHeight()-5, 1)
	scroll := func(n int) { t.follow, t.top = false, max(t.top+n, 0) }
	th := km.Thread
	switch {
	case k.is(th.Interrupt):
		return m.askQuit()
	case k.is(th.Back):
		if t.back == scThread {
			t.back = scPeers
		}
		m.show(t.back)
	case k.is(th.Up):
		scroll(-1)
	case k.is(th.Down):
		scroll(1)
	case k.is(th.PgUp):
		scroll(-page)
	case k.is(th.PgDown):
		scroll(page)
	case k.is(th.End):
		t.follow = true
	case k.is(th.Home):
		t.follow, t.top = false, 0
	case k.is(th.Send):
		m.send1()
	default:
		t.line.handle(k)
		m.extra.wrote = m.now()
	}
	return m, nil
}

// send1 queues the line.
func (m *model) send1() {
	t := m.desk.thread
	text := strings.TrimSpace(t.line.String())
	switch {
	case text == "":
		return
	case t.sending != "":
		m.notice = "the message before this one is still on its way into the outbox"
		return
	case !m.desk.on() || !m.desk.have:
		m.notice = "nothing is open: esc, then s starts a session (or o opens the lists); your line is kept"
		return
	}
	t.sending = text
	t.follow = true
	m.quietly([]string{"message"}, []string{t.name, text}, func(err error) {
		sent := t.sending
		t.sending = ""
		if err != nil {
			m.notice = "not sent: " + err.Error()
			return
		}
		if strings.TrimSpace(t.line.String()) == sent {
			t.line.reset()
		}
		m.markRead(t.peer)
	})
}

func (m *model) threadView() ([]string, keys) {
	t := m.desk.thread
	d := &m.desk
	w := m.w - 1
	title := "Conversation with " + t.name
	var p uidesk.Peer
	found := false
	for _, x := range d.view.Peers {
		if x.ID == t.peer {
			p, found = x, true
		}
	}
	switch {
	case found && p.Online:
		title += " · ONLINE"
	case found && !p.LastSeen.IsZero():
		title += " · offline, seen " + when(p.LastSeen)
	case found:
		title += " · offline, never online"
	}
	lines := []string{m.th.Title.Render(fit(CleanLine(title), w))}
	if found && p.Reach != "" {
		for _, l := range wrapWords(CleanLine("Link: "+p.Reach), w) {
			lines = append(lines, m.th.Danger.Render(l))
		}
	}
	rows := m.convRows(t.peer, t.name, w)
	switch {
	case !d.on():
		rows = wrapWords("Nothing is open. esc, then s starts a session with your peers, or o opens the lists.", w)
	case !d.have:
		rows = []string{m.th.Faint.Render("opening...")}
	case len(rows) == 0:
		rows = wrapWords("Nothing has gone either way yet. Write below and press enter.", w)
	}
	var bottom []string
	if m.notice != "" {
		for _, l := range wrapWords(CleanLine(m.notice), w) {
			bottom = append(bottom, m.th.Danger.Render(l))
		}
	}
	typed := t.line.view()
	if t.sending != "" {
		bottom = append(bottom, m.th.Faint.Render("sending..."))
	}
	if x, ok := m.doingOf(t.peer); ok {
		bottom = append(bottom, m.th.Info.Render(fit(CleanLine(t.name), 24)+" says: "+m.says(x)))
	}
	bottom = append(bottom, m.composerRule(t.name, w))
	// the end of a long line stays in sight
	input := wrap("> "+typed+"_", w)
	if len(input) > 3 {
		input = input[len(input)-3:]
	}
	bottom = append(bottom, input...)
	h := max(m.bodyHeight()-len(lines)-len(bottom), 1)
	last := max(len(rows)-h, 0)
	if t.follow || t.top > last {
		t.top, t.follow = last, true
	}
	shown := rows[t.top:min(t.top+h, len(rows))]
	lines = append(lines, shown...)
	for len(lines) < m.bodyHeight()-len(bottom) {
		lines = append(lines, "")
	}
	return append(lines, bottom...), keys{}
}

// ownIndent sets in what this device sent, so that the two sides are told apart
// by where they stand as well as by their label.
const ownIndent = "        "

// convRows are the rows of the conversation with a peer, oldest first, in w
// columns: each thing with a label (the peer's name, or you), its time, whether
// it is new and, for what this device sent, how far it got; its text under it
// behind a bar on every row, so that nothing a peer writes starts a row of its
// own (SEC-013). It reads the view only: nothing is marked read here.
//
// spec: SPO-Xmail-IF-709, SPO-Xmail-SEC-703
func (m *model) convRows(peer, name string, w int) []string {
	th := m.th
	var rows []string
	for _, x := range m.desk.view.Msgs {
		if x.Peer != peer {
			continue
		}
		lead, who := "  ", fit(CleanLine(name), 24)
		if x.Mine {
			lead, who = ownIndent, "you"
		}
		head := th.Title.Render(who)
		if at := when(x.At); at != "" {
			head += th.Faint.Render(th.Glyphs.Sep + at)
		}
		if x.Unread {
			head += " " + ui.Pill(th, "NEW", toneInfo)
		}
		if x.Mine && x.State != "" {
			head += " " + th.Tone(stateTone(x.State)).Render("["+CleanLine(x.State)+"]")
		}
		if len(rows) > 0 {
			rows = append(rows, "")
		}
		rows = append(rows, ui.Truncate(th, lead+head, w))
		inner := max(w-len(lead)-2, 4)
		text := th.Peer
		if x.Mine {
			text = th.Text
		}
		if x.Text != "" {
			for _, para := range strings.Split(x.Text, "\n") {
				for _, l := range wrap(CleanLine(para), inner) {
					rows = append(rows, lead+th.Muted.Render("|")+" "+text.Render(l))
				}
			}
		} else {
			for i, l := range outputRows(CleanLine(x.Title), inner) {
				mark := "  "
				if i == 0 {
					mark = "- "
				}
				rows = append(rows, lead+mark+l)
			}
		}
		if x.Mine && x.State != uidesk.StateDelivered && x.Status != "" {
			for _, l := range wrap(CleanLine(x.Status), inner) {
				rows = append(rows, lead+"  "+th.Faint.Render(l))
			}
		}
	}
	return rows
}

// composerRule is the rule over the line being written: who it goes to and the
// keys that send it and leave it.
func (m *model) composerRule(name string, w int) string {
	th := m.th
	label := " write to " + fit(CleanLine(name), 24) + th.Glyphs.Sep + km.Thread.Send.Help().Key + " sends" + th.Glyphs.Sep + km.Thread.Back.Help().Key + " keeps the line "
	label = ui.Truncate(th, label, max(w-2, 1))
	return th.Border.Render(strings.Repeat(th.Glyphs.Rule, 2)) + th.Faint.Render(label) + th.Border.Render(strings.Repeat(th.Glyphs.Rule, max(w-2-ui.Width(label), 0)))
}
