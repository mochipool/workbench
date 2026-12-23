package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"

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
	var rows []string
	for _, x := range d.view.Msgs {
		if x.Peer != t.peer {
			continue
		}
		who := t.name
		if x.Mine {
			who = "you"
		}
		head := when(x.At) + "  " + who
		if x.Unread {
			head += "  * new"
		}
		if x.Mine {
			head += "  [" + x.State + "]"
		}
		rows = append(rows, m.th.Title.Render(fit(CleanLine(head), w)))
		if x.Text != "" {
			// every row of a text behind a bar: nothing a peer writes starts
			// a row of its own
			for _, para := range strings.Split(x.Text, "\n") {
				for _, l := range wrap(CleanLine(para), w-4) {
					rows = append(rows, "  "+m.th.Muted.Render("|")+" "+m.th.Peer.Render(l))
				}
			}
		} else {
			for i, l := range outputRows(CleanLine(x.Title), w-4) {
				lead := "    "
				if i == 0 {
					lead = "  - "
				}
				rows = append(rows, lead+l)
			}
		}
		if x.Mine && x.State != uidesk.StateDelivered && x.Status != "" {
			for _, l := range wrap(CleanLine(x.Status), w-4) {
				rows = append(rows, m.th.Faint.Render("    "+l))
			}
		}
	}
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
