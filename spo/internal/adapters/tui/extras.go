package tui

import (
	"image"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
)

// The extras of [tui], each off until config.toml turns it on: what the peers of the
// session are doing (activity), their cards as pictures (cards) and the cat
// (companion). None of them runs a command, writes to the workspace or to a log, or
// decides anything.
//
// spec: SPO-Xmail-IF-730

const (
	liveSlow = time.Second            // between two looks at the peers while nothing moves
	liveFast = 250 * time.Millisecond // a frame of what moves
	// how long after the last key an operator still writes, and still reads
	writesFor = 5 * time.Second
	readsFor  = 2 * time.Minute
	sayEvery  = 5 * time.Second // said again while it lasts; a peer forgets it after 12
	pawFor    = 200 * time.Millisecond
	catSleeps = time.Minute
)

type liveMsg struct{ gen int }

type extras struct {
	gen   int // the tick that counts: an older one is dropped
	frame int
	said  []uidesk.Doing // what the peers say
	mine  uidesk.Doing   // what was last said here, and when
	at    time.Time
	wrote time.Time // the last key in a conversation
	paw   time.Time // the cat's last own key
	left  bool

	card *cardView
	// what the terminal draws pictures with, once it was asked and said so
	pictures *tea.ImageSupportMsg
}

func (m *model) liveDesk() (uidesk.Live, bool) {
	l, ok := m.opts.Desk.(uidesk.Live)
	return l, ok && m.opts.Activity
}

func (m *model) liveTick(d time.Duration) tea.Cmd {
	if _, ok := m.liveDesk(); !ok && !m.opts.Companion {
		return nil
	}
	m.extra.gen++
	gen := m.extra.gen
	return tea.Tick(d, func(time.Time) tea.Msg { return liveMsg{gen} })
}

// live is one look: say what this operator does, and read what the peers say.
func (m *model) live(msg liveMsg) tea.Cmd {
	x := &m.extra
	if msg.gen != x.gen || m.quitted {
		return nil
	}
	if l, ok := m.liveDesk(); ok {
		m.say(l)
		x.said = nil
		if m.desk.linked() && !m.lock.on {
			x.said = l.Doing()
		}
	}
	x.frame++
	if m.th.Motion && !m.lock.on && len(x.said) > 0 {
		return m.liveTick(liveFast)
	}
	return m.liveTick(liveSlow)
}

// say passes on what this operator does when it changed, and again while it lasts.
func (m *model) say(l uidesk.Live) {
	x := &m.extra
	now, d := m.now(), m.doing()
	if d == x.mine && (d.What == uidesk.DoingNothing || now.Sub(x.at) < sayEvery) {
		return
	}
	if old := x.mine; old.What != uidesk.DoingNothing && old.Peer+old.Request != d.Peer+d.Request {
		old.What = uidesk.DoingNothing
		l.Tell(old)
	}
	if d.What == uidesk.DoingNothing { // the same one hears that it ended
		d.Peer, d.Request = "", ""
	}
	x.mine, x.at = d, now
	if d.What != uidesk.DoingNothing {
		l.Tell(d)
	}
}

// doing is what this operator does for a peer of the session, from what is on the
// screen: a line that is being written to one, a request of theirs that is on the
// screen, an approval that was answered with yes. Everything else is nothing, and a
// locked screen is nothing: no key, no word and no command is in it.
//
// spec: SPO-Xmail-SEC-724
func (m *model) doing() uidesk.Doing {
	if m.lock.on || !m.desk.linked() {
		return uidesk.Doing{}
	}
	now := m.now()
	if r := m.run; r != nil && r.request != "" {
		switch {
		case r.yes && !r.done:
			return uidesk.Doing{What: uidesk.DoingSigning, Request: r.request}
		case !r.yes && r.err == nil && m.screen == scRun && now.Sub(m.last) < readsFor:
			return uidesk.Doing{What: uidesk.DoingReading, Request: r.request}
		}
	}
	if t := m.desk.thread; t != nil && m.context() == ctxThread && !t.line.empty() && now.Sub(m.extra.wrote) < writesFor {
		return uidesk.Doing{What: uidesk.DoingWriting, Peer: t.peer}
	}
	return uidesk.Doing{}
}

// requestOf is the signing request that a run is about, "" for every other run.
func requestOf(n *node, args []string) string {
	if !reviewRun(n) || len(args) == 0 {
		return ""
	}
	return args[len(args)-1]
}

// ---- what the peers do ------------------------------------------------------------

// moves are the frames beside a word: dots of a writer, an eye along a line, a pen.
var moves = map[string][]string{
	uidesk.DoingWriting: {".  ", ".. ", "...", "   "},
	uidesk.DoingReading: {"[-   ]", "[ -  ]", "[  - ]", "[   -]"},
	uidesk.DoingSigning: {"x_____", "x~____", "x~~___", "x~~~__", "x~~~~_", "x~~~~~"},
}

func (m *model) move(what string) string {
	if fs := moves[what]; m.th.Motion && len(fs) > 0 {
		return " " + fs[m.extra.frame%len(fs)]
	}
	return ""
}

func (m *model) doingOf(peer string) (uidesk.Doing, bool) {
	for _, d := range m.extra.said {
		if d.Peer == peer && d.What != uidesk.DoingNothing {
			return d, true
		}
	}
	return uidesk.Doing{}, false
}

func (m *model) doingTo(request string) (uidesk.Doing, bool) {
	for _, d := range m.extra.said {
		if d.Request != "" && d.Request == request {
			return d, true
		}
	}
	return uidesk.Doing{}, false
}

// says is what a peer's program says, in words.
func (m *model) says(d uidesk.Doing) string {
	return map[string]string{uidesk.DoingWriting: "writing to you", uidesk.DoingReading: "reading your request",
		uidesk.DoingSigning: "signing your request"}[d.What] + m.move(d.What)
}

// outStatus is the status of a line of the outbox, after what its peer does with it.
func (m *model) outStatus(o uidesk.Out) string {
	if d, ok := m.doingTo(o.ID); ok {
		return "they say: " + d.What + " it" + m.move(d.What) + "; " + o.Status
	}
	return o.Status
}

// livePills are the peers at work, for the status bar.
func (m *model) livePills() (out []string) {
	for _, p := range m.desk.view.Peers {
		if d, ok := m.doingOf(p.ID); ok {
			out = append(out, m.th.Info.Render(fit(CleanLine(p.Name), 16)+" says: "+m.says(d)))
		}
	}
	if len(out) > 3 {
		out = append(out[:3], m.th.Info.Render("and others"))
	}
	return out
}

// ---- the card of a peer -----------------------------------------------------------

// cardView is a peer's card on the screen.
type cardView struct {
	peer uidesk.Peer
	img  image.Image
	err  error
}

type cardMsg struct {
	view *cardView
	img  image.Image
	err  error
}

// openCard shows the card of a peer. It is drawn from what this workspace holds of
// them: nobody is asked.
//
// spec: SPO-Xmail-IF-731
func (m *model) openCard(p uidesk.Peer) {
	switch {
	case !m.opts.Cards:
		m.notice = "the cards are off: cards = \"on\" under [tui] in config.toml shows them"
		return
	case p.Card == nil:
		m.notice = "there is no card to show for " + p.Name
		return
	}
	v := &cardView{peer: p}
	m.extra.card, m.notice = v, ""
	draw, send := p.Card, m.send
	go func() {
		img, err := draw(900)
		send(cardMsg{v, img, err})
	}()
}

func (m *model) cardKey(k keyInput) (tea.Model, tea.Cmd) {
	switch {
	case k.is(km.Card.Interrupt):
		return m.askQuit()
	case k.is(km.Card.Close):
		m.extra.card = nil
	}
	return m, nil
}

const cardShape = 53.98 / 85.60

// cardBox is where the card stands in the body, in cells.
func (m *model) cardBox() (w, h int) {
	cw, ch := 10, 20
	if s := m.extra.pictures; s != nil && s.CellWidth > 0 && s.CellHeight > 0 {
		cw, ch = s.CellWidth, s.CellHeight
	}
	h = max(m.bodyHeight()-1, 1)
	per := cardShape * float64(ch) / float64(cw)
	if w = int(float64(h)*per + .5); w > ui.ContentWidth(m.w)/2 {
		w = ui.ContentWidth(m.w) / 2
		h = max(int(float64(w)/per+.5), 1)
	}
	return max(w, 1), h
}

// picturesText says whether this terminal draws pictures, and how.
func (m *model) picturesText() string {
	switch s := m.extra.pictures; {
	case s == nil:
		return "The terminal has not said yet how it draws pictures."
	case s.Protocol == tea.ImageProtocolKitty:
		return "Kitty graphics: available. The card is drawn as a picture."
	case s.Protocol == tea.ImageProtocolHalfBlocks:
		return "Kitty graphics: not available here, so the card is drawn in coloured blocks. In kitty or Ghostty it is sharp; a multiplexer between them and spo may hide the protocol."
	default:
		return "Kitty graphics: not available here. The card is drawn as a picture with " + s.Protocol.String() + "."
	}
}

func (m *model) cardView() ([]string, keys) {
	v, t := m.extra.card, m.th
	cw, _ := m.cardBox()
	tw := max(ui.ContentWidth(m.w)-cw-5, 8)
	text := []string{t.Title.Render(fit(CleanLine(v.peer.Name), tw)), ""}
	add := func(s string) {
		for _, l := range ui.Wrap(CleanLine(s), tw) {
			text = append(text, t.Muted.Render(l))
		}
		text = append(text, "")
	}
	switch {
	case v.err != nil:
		add("The card could not be drawn: " + v.err.Error())
	case v.img == nil:
		add("drawing...")
	}
	add("The colours, the foil and the face come from the fingerprint of " + v.peer.Name + ", so they are those of the card they print. There is no QR code on it: only they can give you that.")
	add("It proves nothing. Who they are is the fingerprint, which you heard from them: " + v.peer.Fingerprint)
	add(m.picturesText())
	pad := strings.Repeat(" ", cw+4)
	var rows []string
	for _, l := range text {
		rows = append(rows, pad+l)
	}
	return padTo(rows, m.bodyHeight()), keys{}
}

// cardImages is the picture on the screen, when the card is what is shown.
func (m *model) cardImages() []tea.Image {
	v := m.extra.card
	if v == nil || v.img == nil || m.lock.on || m.context() != ctxCard || m.w < minCols || m.h < minRows {
		return nil
	}
	top := 2
	if m.h >= ui.RoomyHeight {
		top++
	}
	w, h := m.cardBox()
	return []tea.Image{{Image: v.img, X: 2, Y: top, Width: w, Height: h}}
}

// ---- the cat ------------------------------------------------------------------------

const catWidth = 11

// cat is the companion: a paw comes down for each key pressed where it sits, and for
// a peer at work.
func (m *model) cat() []string {
	x, now := &m.extra, m.now()
	left, right, eyes := false, false, "o.o"
	if m.th.Motion {
		switch {
		case now.Sub(x.paw) < pawFor:
			left, right, eyes = x.left, !x.left, "^.^"
		case len(x.said) > 0:
			left, right = x.frame%2 == 0, x.frame%2 == 1
		case now.Sub(m.last) > catSleeps:
			eyes = "-.-"
		}
	}
	a, b := `\`, `/`
	if left {
		a = "_"
	}
	if right {
		b = "_"
	}
	return []string{`   /\_/\   `, `  ( ` + eyes + ` )  `, ` ` + a + `(     )` + b + ` `, ` [==] [==] `}
}

// catHere: the cat sits on the lists, the commands and a conversation only. It is
// not there, and moves for no key, while a command runs or asks, on a review, a form or
// a lock, so it says nothing about a secret that is typed.
//
// spec: SPO-Xmail-IF-732
func (m *model) catHere() bool {
	if !m.opts.Companion || m.lock.on {
		return false
	}
	switch m.context() {
	case ctxMenu, ctxInbox, ctxOutbox, ctxPeers, ctxThread:
		return true
	}
	return false
}

// withCat puts the cat where the body is blank, as low and as far right as it goes,
// and leaves it out when there is no such place.
func (m *model) withCat(body []string, w int) []string {
	cat := m.cat()
	h := min(m.bodyHeight(), max(len(body), m.bodyHeight()))
	body = padTo(append([]string(nil), body...), h)
	plain := make([]string, h)
	for i, l := range body {
		plain[i] = ui.Pad(ansi.Strip(l), w)
	}
	blank := func(x, y int) bool {
		for i := range cat {
			if strings.TrimSpace(ansi.Cut(plain[y+i], x, x+catWidth)) != "" {
				return false
			}
		}
		return true
	}
	for x := w - catWidth; x >= w/2; x-- {
		y := h - len(cat)
		if y < 0 || !blank(x, y) {
			// one row up: the last row of a pane is its border
			if y--; y < 0 || !blank(x, y) {
				continue
			}
		}
		for i, l := range cat {
			row := ui.Pad(body[y+i], w)
			body[y+i] = ansi.Cut(row, 0, x) + m.th.Accent.Render(l) + ansi.Cut(row, x+catWidth, w)
		}
		return body
	}
	return body
}
