package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
)

// Terminal is what a command asks the operator for. It has the method set of
// the CLI's terminal port, so the composition root passes the TUI's to the
// command tree without this package importing the CLI.
type Terminal interface {
	ReadSecret(ctx context.Context, prompt string) (*secret.Buffer, error)
	ReadLine(ctx context.Context, prompt string) (string, error)
}

// Factory builds the command tree with the given terminal and output
// writers. The TUI calls it once to learn the tree, and once per command it
// runs, so each run has its own state.
type Factory func(t Terminal, out, errw io.Writer) (*cobra.Command, error)

// Status is the workspace header. It is read without opening the workspace.
type Status struct {
	Workspace string
	Network   string
	Mode      string
	State     string // "sealed", "upstream layout", "no workspace"...
	// Empty: there is no workspace here yet, so the menu starts with how to get one.
	Empty bool
	// NoCredential: nothing opens this workspace (the upstream layout), so the
	// screen cannot be locked.
	NoCredential bool
}

// Options configure Run.
type Options struct {
	Factory Factory
	// Globals are the session-wide flags (-C DIR...), put before the path of
	// every command the TUI runs.
	Globals []string
	// Status reads the header; nil shows none.
	Status func() Status
	// Names lists the names of the workspace's objects for completion in the
	// form; nil turns completion off. See NameLister.
	Names NameLister
	// Desk reads the lists of the workspace a session holds open; nil leaves the
	// session, the inbox, the outbox and the peers out.
	Desk uidesk.Source
	// StartDir is where the file picker starts: the workspace directory.
	StartDir string
	// Lock is the screen lock; nil is none.
	Lock *LockOptions
	// Theme, Glyphs and Motion are the [tui] settings of the look: auto, dark,
	// light or mono; auto, unicode or ascii; on or off. When all three are empty
	// the look is mono with Unicode glyphs and no motion, and the terminal is
	// asked nothing (tests). Getenv reads NO_COLOR and the locale (os.Getenv when
	// nil).
	Theme, Glyphs, Motion string
	Getenv                func(string) string
	// Cards, Activity and Companion turn the extras on (extras.go).
	Cards, Activity, Companion bool
	// Input and Output replace the terminal (tests).
	Input  io.Reader
	Output io.Writer
}

type screen int

const (
	scMenu screen = iota
	scForm
	scRun
	scImport
	scInbox
	scOutbox
	scPeers
	scActivity
	scThread
	scFlow
)

type segKind int

const (
	segOut segKind = iota
	segErr
	segPrompt
)

type seg struct {
	kind segKind
	data []byte
}

type promptReply struct {
	buf  *secret.Buffer
	line string
	err  error
}

type promptState struct {
	text   string
	secret bool
	line   lineInput
	mask   maskedInput
	reply  chan promptReply
}

type runState struct {
	id         int
	node       *node
	cmdline    string
	segs       []seg
	prompt     *promptState
	cancel     context.CancelFunc
	cancelling bool
	done       bool
	err        error
	scroll     int
	follow     bool
	sensitive  bool
	// frames: the output is pictures, each in the place of the one before.
	frames bool
	fds    []int
	// quiet hides the output while the run is going (the guided import reads
	// it as data); onDone runs when the command returns; onLeave replaces
	// "back to the menu" when the operator leaves the finished run.
	quiet   bool
	onDone  func(*model, *runState)
	onLeave func(*model)
	// item is the signing request this run reviews. It is fixed when the run starts:
	// what arrives later cannot change what the run's keys approve or refuse.
	item *uidesk.Item
	// review: the run shows a signing request (review.go). seen and total are
	// rows of its output, at width; page is how many fit.
	review bool
	// request is what a review or an approval is about, yes that it was answered with yes.
	request            string
	yes                bool
	ahead              bool // keys are typed for a question that is not there
	seen, total, width int
	page               int
}

type (
	outMsg struct {
		run  int
		kind segKind
		data []byte
	}
	promptMsg struct {
		run   int
		state *promptState
	}
	doneMsg struct {
		run int
		err error
	}
)

type model struct {
	opts   Options
	send   func(tea.Msg)
	top    *node
	status Status

	screen  screen
	group   []*node // the groups entered, below the root
	ctx     string  // the context entered (flow.go), "" at the root
	flow    *flow   // the workflow under way
	cursors map[string]int

	filter    lineInput
	filtering bool

	form   *form
	notice string

	names  nameState
	unlock *promptState // the passphrase modal that lets the names be listed
	picker *picker      // the file picker, when open
	imp    *importFlow  // the guided import, when open

	run    *runState
	runSeq int
	quiet  map[int]*quietRun
	next   *nextList // the next steps a text names, when listed
	help   bool

	// from is the screen a form was opened from, and where its run goes back to.
	from screen
	desk deskState
	ask  *question

	// running counts the commands' goroutines, so that the program can wait for the
	// session and the workspace to be closed before it ends.
	running sync.WaitGroup
	// stuck is a tunnel that did not stop, kept outside the messages: a program that
	// is quitting handles none, and must still end with the failure.
	stuck atomic.Pointer[error]

	w, h int
	// winSize is w and h as the commands' goroutines may read them
	// (w<<32 | h): a Terminal reports it, and the model alone writes it.
	winSize atomic.Uint64

	quitted bool // the program was asked to end

	// lock is the screen lock (lock.go); last is the last key press.
	lock lockState
	last time.Time
	now  func() time.Time

	// th is the look (theme.go): what look was chosen, and the colours the
	// terminal can show. spin turns while something works in the background,
	// and only then (spinning).
	th       theme.Theme
	look     theme.Choice
	profile  colorprofile.Profile
	spin     spinner.Model
	spinning bool
	// helpContext is the screen the help (?) was opened on, helpTop how far it
	// is scrolled.
	helpContext keyCtx
	helpTop     int

	extra extras // extras.go
}

// setLook builds the theme from the choice and what the terminal can show.
//
// spec: SPO-Xmail-IF-700
func (m *model) setLook() {
	m.th = theme.New(m.look.Theme, m.profile, m.look.ASCII, m.look.Motion)
	frames := m.th.Glyphs.Spinner
	if len(frames) == 0 {
		frames = []string{m.th.Glyphs.Busy}
	}
	m.spin.Spinner = spinner.Spinner{Frames: frames, FPS: time.Second / 10}
	m.spin.Style = m.th.Accent
}

// busy reports that something works in the background: a command, or a session
// that starts.
func (m *model) busy() bool {
	if m.lock.on {
		return false
	}
	if r := m.run; r != nil && !r.done && r.prompt == nil {
		return true
	}
	d := &m.desk
	return d.on() && (!d.have || d.run.cancelling) && d.prompt() == nil
}

// busyMark is the spinner, or its still glyph when motion is off.
func (m *model) busyMark() string {
	if m.th.Motion && len(m.th.Glyphs.Spinner) > 0 {
		return m.spin.View()
	}
	return m.th.Accent.Render(m.th.Glyphs.Busy)
}

func newModel(o Options, send func(tea.Msg)) (*model, error) {
	root, err := o.Factory(nopTerminal{}, io.Discard, io.Discard)
	if err != nil {
		return nil, err
	}
	m := &model{opts: o, send: send, top: buildTree(root), cursors: map[string]int{}, w: 80, h: 24}
	m.desk.init(root)
	m.refreshStatus()
	m.now = wallNow
	m.last = m.now()
	if o.Lock != nil {
		m.notice = o.Lock.Notice
	}
	m.profile = colorprofile.TrueColor
	m.look = theme.Choice{Theme: theme.Mono}
	if o.Theme != "" || o.Glyphs != "" || o.Motion != "" {
		getenv := o.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		m.look = theme.Resolve(theme.Settings{Theme: o.Theme, Glyphs: o.Glyphs, Motion: o.Motion}, getenv)
	}
	m.spin = spinner.New()
	m.setLook()
	return m, nil
}

func (m *model) refreshStatus() {
	if m.opts.Status != nil {
		m.status = m.opts.Status()
	}
}

// nopTerminal is the terminal of the tree used only to read metadata.
type nopTerminal struct{}

var errNoPrompt = errors.New("no prompt while the menu is built")

func (nopTerminal) ReadSecret(context.Context, string) (*secret.Buffer, error) {
	return nil, errNoPrompt
}
func (nopTerminal) ReadLine(context.Context, string) (string, error) { return "", errNoPrompt }

// Init starts the idle lock and, for the theme auto, asks the terminal its
// background colour: once, here, when the TUI starts, and never for another
// command. With no answer the theme stays dark.
//
// spec: SPO-Xmail-SEC-700
func (m *model) Init() tea.Cmd {
	cmds := []tea.Cmd{m.lockTick(), m.liveTick(liveSlow)}
	if m.look.Ask {
		cmds = append(cmds, tea.RequestBackgroundColor)
	}
	if m.opts.Cards {
		cmds = append(cmds, tea.RequestImageSupport)
	}
	return tea.Batch(cmds...)
}

// Update is update, with the spinner turned only while something is busy.
func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.BackgroundColorMsg:
		if m.look.Ask {
			m.look.Ask, m.look.Theme = false, theme.ForBackground(msg.IsDark())
			m.setLook()
		}
		return m, nil
	case tea.ImageSupportMsg:
		m.extra.pictures = &msg
		return m, nil
	case liveMsg:
		return m, m.live(msg)
	case tea.ColorProfileMsg:
		m.profile = msg.Profile
		m.setLook()
		return m, nil
	case spinner.TickMsg:
		if !m.busy() || !m.th.Motion {
			m.spinning = false
			return m, nil
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	}
	_, pressed := msg.(tea.KeyPressMsg)
	tapped := pressed && m.catHere()
	mod, cmd := m.update(msg)
	if tapped && m.catHere() && m.th.Motion {
		m.extra.paw, m.extra.left = m.now(), !m.extra.left
		cmd = tea.Batch(cmd, m.liveTick(liveFast))
	}
	if !m.spinning && m.th.Motion && len(m.th.Glyphs.Spinner) > 0 && m.busy() && !m.quitted {
		m.spinning = true
		cmd = tea.Batch(cmd, m.spin.Tick)
	}
	return mod, cmd
}

// paste puts pasted text into the focused input, as if typed. Control
// characters, newlines included, are dropped.
func (m *model) paste(s string) {
	switch {
	case m.lock.on:
		if p := m.lock.prompt; p != nil {
			p.insert(s)
		}
	case m.ask != nil:
	case m.unlock != nil:
		m.unlock.mask.insert(s)
	case m.picker != nil:
		if m.picker.typing() {
			m.picker.name.insert(strings.NewReplacer("/", "").Replace(s))
		}
	case m.screen == scImport && m.imp != nil:
		m.imp.paste(s)
	case m.screen == scForm && m.form.cursor < len(m.form.fields):
		f := m.form.fields[m.form.cursor]
		if m.form.blockedBy(f) != "" {
			return
		}
		f.cyc = nil
		switch f.kind {
		case kindSecret:
			f.secret.insert(s)
		case kindBool:
		default:
			f.text.insert(s)
		}
	case m.screen == scRun && m.run != nil && m.run.prompt != nil:
		m.run.prompt.insert(s)
	case m.screen == scActivity && m.desk.prompt() != nil:
		m.desk.prompt().insert(s)
	case m.screen == scFlow && m.desk.prompt() != nil:
		m.desk.prompt().insert(s)
	case m.screen == scThread && m.desk.thread != nil:
		m.desk.thread.line.insert(strings.ReplaceAll(s, "\n", " "))
	case m.screen == scMenu && m.filtering:
		m.filter.insert(s)
	}
}

// current is the group whose entries the menu shows.
func (m *model) current() *node {
	if len(m.group) == 0 {
		return m.top
	}
	return m.group[len(m.group)-1]
}

type entry struct {
	label string
	short string
	n     *node
	run   bool          // run n itself (a command that also has subcommands)
	act   func(*model)  // what an entry that is no command does (n is nil)
	match *paletteMatch // how it matched the search (palette.go)
	home  *attention    // a row of the home's block (home.go)
	more  []string      // what the pane lists of it: the workflows of a context, the steps of one
}

// entries are what the menu lists: the results of the search when one is typed,
// else the entries of the group.
func (m *model) entries() []entry {
	switch {
	case m.filtering && !m.filter.empty():
		return m.searchEntries()
	case m.filtering:
		return m.groupEntries(m.top)
	}
	return m.menuEntries()
}

// menuEntries are the entries of the group the menu is in.
func (m *model) menuEntries() []entry {
	if len(m.group) > 0 || !m.guided() {
		return m.groupEntries(m.current())
	}
	switch {
	case m.status.Empty:
		return m.welcome()
	case m.ctx != "":
		return m.contextEntries()
	}
	return append(m.homeEntries(), m.contextEntries()...)
}

// groupEntries are the commands of a group.
func (m *model) groupEntries(cur *node) []entry {
	var out []entry
	if cur == m.top && !m.guided() {
		out = m.welcome()
	}
	if cur != m.top && cur.runnable() {
		out = append(out, entry{label: "(run " + cur.pathString() + ")", short: cur.cmd.Short, n: cur, run: true})
	}
	for _, c := range cur.children {
		if len(c.children) == 0 && !c.runnable() {
			continue
		}
		label := c.name()
		if len(c.children) > 0 {
			label += " >"
		}
		out = append(out, entry{label: label, short: c.cmd.Short, n: c, run: len(c.children) == 0})
	}
	return out
}

func (m *model) cursorKey() string {
	if m.filtering {
		return "\x00filter"
	}
	return m.placeKey()
}

// placeKey names where the menu is: a group, a context or the root.
func (m *model) placeKey() string {
	if len(m.group) == 0 && m.ctx != "" {
		return "\x00context " + m.ctx
	}
	return m.current().pathString()
}

func (m *model) cursor() int {
	es := m.entries()
	c := m.cursors[m.cursorKey()]
	if c >= len(es) {
		c = len(es) - 1
	}
	if c < 0 {
		c = 0
	}
	return c
}

func (m *model) update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.lockMsg(msg) || m.quietMsg(msg) {
		return m, nil
	}
	switch msg := msg.(type) {
	case lockTickMsg:
		if m.idleExpired() {
			m.engage()
		}
		return m, m.lockTick()
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		m.winSize.Store(uint64(uint32(msg.Width))<<32 | uint64(uint32(msg.Height)))
	case viewMsg:
		m.viewDone(msg)
	case tickMsg:
		m.tick(msg)
	case outMsg:
		if m.deskOut(msg) {
			return m, nil
		}
		if r := m.run; r != nil && r.id == msg.run {
			if r.frames && bytes.HasPrefix(msg.data, []byte(uihint.FrameStart)) { // the next picture takes the place of the last
				for _, s := range r.segs {
					wipe(s.data)
				}
				r.segs = nil
			}
			r.segs = append(r.segs, seg{msg.kind, msg.data})
			r.follow = !r.review // a review stays at its warnings
		} else {
			wipe(msg.data)
		}
	case promptMsg:
		if m.deskPrompt(msg) {
			return m, nil
		}
		if r := m.run; r != nil && r.id == msg.run && !r.cancelling {
			r.prompt = msg.state
			r.segs = append(r.segs, seg{segPrompt, []byte(msg.state.text)})
			r.follow = r.follow || !r.review || msg.state.secret
		}
	case doneMsg:
		if m.deskDone(msg) {
			return m, nil
		}
		if r := m.run; r != nil && r.id == msg.run {
			r.done, r.err, r.prompt = true, msg.err, nil
			r.cancel()
			r.follow = !r.review || r.seen >= r.total
			if r.readsFromTop() {
				r.follow, r.scroll = false, 0
			}
			m.closeFDs(r)
			if r.onDone != nil {
				r.onDone(m, r)
			}
			m.refreshStatus()
			m.reload()
		}
	case cardMsg:
		if msg.view == m.extra.card {
			msg.view.img, msg.view.err = msg.img, msg.err
		}
	case namesMsg:
		m.namesDone(msg)
	case tea.KeyPressMsg:
		// a key that comes after the idle time (a computer that slept) locks
		// and does nothing else
		if m.idleExpired() {
			m.engage()
			return m, nil
		}
		m.last = m.now()
		return m.key(keyOf(msg))
	case tea.PasteMsg:
		if m.idleExpired() {
			m.engage()
			return m, nil
		}
		m.last = m.now()
		m.paste(msg.Content)
	}
	return m, nil
}

// quit ends the program.
func (m *model) quit() (tea.Model, tea.Cmd) {
	m.quitted = true
	m.Wipe()
	return m, tea.Quit
}

// Wipe clears everything secret the model holds: typed secrets, the output
// of the run and any prompt. It runs when the program ends.
func (m *model) Wipe() {
	if m.lock.cancel != nil {
		m.lock.cancel()
	}
	if p := m.lock.prompt; p != nil {
		p.mask.clear()
		m.lock.prompt = nil
	}
	if m.unlock != nil {
		m.unlock.mask.clear()
		m.unlock = nil
	}
	m.ask, m.next, m.help = nil, nil, false
	m.extra.card, m.extra.said = nil, nil
	for _, q := range m.quiet {
		q.cancel()
	}
	m.desk.wipe()
	m.names.reset()
	m.picker = nil
	m.imp = nil
	if m.form != nil {
		m.form.wipe()
	}
	if r := m.run; r != nil {
		if r.cancel != nil {
			r.cancel()
		}
		m.dropRun()
	}
}

func (m *model) key(k keyInput) (tea.Model, tea.Cmd) {
	switch {
	case m.lock.on:
		return m.lockKey(k)
	case k.is(km.Global.Lock) && m.opts.Lock != nil:
		if m.canLock() {
			m.engage()
		} else {
			m.notice = "there is no credential to unlock with here, so the screen is not locked"
		}
		return m, nil
	case m.ask != nil:
		return m.askKey(k)
	case m.unlock != nil:
		m.unlockKey(k)
		return m, nil
	case m.picker != nil:
		m.pickerKey(k)
		return m, nil
	case m.next != nil:
		return m.nextKey(k)
	case m.help:
		return m.helpKey(k)
	case m.extra.card != nil:
		return m.cardKey(k)
	}
	switch m.screen {
	case scForm:
		return m.formKey(k)
	case scImport:
		return m.importKey(k)
	case scRun:
		return m.runKey(k)
	case scInbox, scOutbox, scPeers:
		return m.listKey(k)
	case scActivity:
		return m.activityKey(k)
	case scThread:
		return m.threadKey(k)
	case scFlow:
		return m.flowKey(k)
	}
	return m.menuKey(k)
}

func (m *model) menuKey(k keyInput) (tea.Model, tea.Cmd) {
	if m.filtering {
		return m.paletteKey(k)
	}
	es := m.entries()
	cur := m.cursor()
	set := func(c int) {
		if c >= 0 && c < len(es) {
			m.cursors[m.cursorKey()] = c
		}
	}
	mn := km.Menu
	switch {
	case k.is(mn.Interrupt):
		return m.askQuit()
	case k.isAny(mn.Up, mn.VimUp):
		set(cur - 1)
	case k.isAny(mn.Down, mn.VimDown):
		set(cur + 1)
	case k.is(mn.PgUp):
		set(max(cur-10, 0))
	case k.is(mn.PgDown):
		set(min(cur+10, len(es)-1))
	case k.isAny(mn.Home, mn.VimTop):
		set(0)
	case k.isAny(mn.End, mn.VimEnd):
		set(len(es) - 1)
	case k.isAny(mn.Back, mn.Left, mn.Backspace, mn.VimBack):
		m.up()
	case k.isAny(mn.Open, mn.VimOpen):
		if len(es) > 0 {
			return m, m.open(es[cur])
		}
	case k.isAny(mn.Search, mn.Palette):
		m.openPalette()
	case m.deskKey(k):
	case k.is(mn.Quit):
		return m.askQuit()
	case k.is(mn.Help):
		m.openHelp()
	}
	return m, nil
}

// openPalette opens the search.
func (m *model) openPalette() {
	m.screen = scMenu
	m.filtering = true
	m.filter.reset()
	m.cursors[m.cursorKey()] = 0
}

// openHelp opens the help (?) of the screen.
func (m *model) openHelp() {
	m.helpContext, m.helpTop = m.context(), 0
	m.help = true
}

// helpKey scrolls the help; any other key closes it.
func (m *model) helpKey(k keyInput) (tea.Model, tea.Cmd) {
	hv := km.HelpView
	page := max(m.bodyHeight()-5, 1)
	switch {
	case k.is(hv.Interrupt):
		return m.askQuit()
	case k.is(hv.Up):
		m.helpTop = max(m.helpTop-1, 0)
	case k.is(hv.Down):
		m.helpTop++
	case k.is(hv.PgUp):
		m.helpTop = max(m.helpTop-page, 0)
	case k.is(hv.PgDown):
		m.helpTop += page
	default:
		m.help = false
	}
	return m, nil
}

func (m *model) up() {
	if len(m.group) > 0 {
		m.group = m.group[:len(m.group)-1]
		return
	}
	m.ctx = ""
}

func (m *model) open(e entry) tea.Cmd {
	m.notice = ""
	if e.act != nil {
		e.act(m)
		return nil
	}
	m.from = scMenu
	if !e.run {
		if m.filtering {
			m.group = nil // the search starts from the top
		}
		m.group = append(m.group, e.n)
		m.filtering = false
		m.filter.reset()
		return nil
	}
	m.form = newForm(e.n)
	m.screen = scForm
	m.filtering = false // what is typed next must not land in the search
	m.filter.reset()
	m.loadNames()
	return nil
}

func (m *model) formKey(k keyInput) (tea.Model, tea.Cmd) {
	fm := m.form
	last := len(fm.fields) // the Run row
	f := km.Form
	switch {
	case k.is(f.Back):
		fm.wipe()
		m.form = nil
		m.screen = m.from
		m.notice = ""
		if fm.ask != nil && m.flow != nil && m.flow.run.At() == 0 && !m.flow.going {
			m.leaveFlow() // nothing was done yet
		}
		return m, nil
	case k.is(f.Tab):
		if fm.cursor < last && m.complete(fm.fields[fm.cursor]) {
			return m, nil
		}
		fm.cursor = (fm.cursor + 1) % (last + 1)
		return m, nil
	case k.is(f.Down):
		fm.cursor = (fm.cursor + 1) % (last + 1)
		return m, nil
	case k.is(f.Names):
		m.askUnlock()
		return m, nil
	case k.is(f.Pick):
		if fm.cursor < last {
			if f := fm.fields[fm.cursor]; f.hint != nil && f.hint.Kind != uihint.KindName && fm.blockedBy(f) == "" {
				m.picker = newPicker(f, typedDir(f.text.String(), m.opts.StartDir))
			}
		}
		return m, nil
	case k.is(f.Prev):
		fm.cursor = (fm.cursor + last) % (last + 1)
		return m, nil
	case k.is(f.Run):
		return m.startRun()
	case k.is(f.Guided):
		if m.guidedForm() {
			m.openImport(fm.node)
		}
		return m, nil
	case k.is(f.Enter):
		if fm.cursor == last {
			return m.startRun()
		}
		f := fm.fields[fm.cursor]
		if f.kind == kindList && !f.text.empty() {
			f.handleKey(k)
			return m, nil
		}
		fm.cursor++
		return m, nil
	}
	if fm.cursor < last {
		f := fm.fields[fm.cursor]
		if by := fm.blockedBy(f); by != "" {
			m.notice = f.label + " cannot be used with " + by
			return m, nil
		}
		m.notice = ""
		f.cyc = nil
		f.handleKey(k)
	}
	return m, nil
}

// startRun runs the form's command.
func (m *model) startRun() (tea.Model, tea.Cmd) {
	fm := m.form
	if fm.ask != nil {
		m.flowAnswered()
		return m, nil
	}
	if p := fm.problem(); p != "" {
		m.notice = p
		return m, nil
	}
	if r := m.run; r != nil && !r.done && fm.node.cmd.Annotations[uihint.Desk] == "" {
		m.notice = "another command is still running: 6 goes back to it"
		return m, nil
	}
	m.names.reset() // the command may change the workspace's names
	flags, pos, secrets := fm.build()
	var fds []int
	closeAll := func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	}
	for _, name := range secrets {
		var f *field
		for _, x := range fm.fields {
			if x.kind == kindSecret && x.flag == name {
				f = x
			}
		}
		fd, err := feedPipe(f.secret.take())
		if err != nil {
			closeAll()
			fm.wipe()
			m.notice = err.Error()
			return m, nil
		}
		fds = append(fds, fd)
		flags = append(flags, "--"+name+"="+strconv.Itoa(fd))
	}
	// The secrets now live only in the pipes.
	fm.wipe()
	cmdline := fm.preview()
	args := append(append(append([]string(nil), m.opts.Globals...), fm.node.path...), flags...)
	if len(pos) > 0 {
		args = append(append(args, "--"), pos...)
	}

	if kind := fm.node.cmd.Annotations[uihint.Desk]; kind != "" && m.opts.Desk != nil {
		m.form = nil
		m.startDesk(kind, args, fds)
		return m, nil
	}
	m.launch(fm.node, cmdline, args, fds)
	return m, nil
}

// launch runs a command of the tree in its own goroutine and shows the run.
func (m *model) launch(n *node, cmdline string, args []string, fds []int) *runState {
	m.dropRun() // a finished one that was never gone back to
	m.runSeq++
	ctx, cancel := context.WithCancel(context.Background())
	r := &runState{review: reviewRun(n), request: requestOf(n, args), id: m.runSeq, node: n, cmdline: cmdline, cancel: cancel, follow: !reviewRun(n), fds: fds,
		sensitive: n.cmd.Annotations[uihint.SensitiveOutput] == "true",
		frames:    n.cmd.Annotations[uihint.Frames] == "true"}
	m.run = r
	m.screen = scRun
	m.notice = ""
	m.running.Add(1)
	go m.execute(ctx, r.id, args, r.review)
	return r
}

// feedPipe makes a pipe holding the secret and a newline, closes the write
// end and returns the read end, to pass as a descriptor flag. The secret is
// destroyed.
func feedPipe(s *secret.Buffer) (int, error) {
	defer s.Destroy()
	var p [2]int
	if err := unix.Pipe(p[:]); err != nil {
		return -1, fmt.Errorf("cannot make a private pipe for the secret: %w", err)
	}
	unix.CloseOnExec(p[0])
	unix.CloseOnExec(p[1])
	defer unix.Close(p[1])
	err := s.Use(func(b []byte) error {
		data := append(b[:len(b):len(b)], '\n') // copies into a new slice, wiped below
		defer wipe(data)
		for len(data) > 0 {
			n, err := unix.Write(p[1], data)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return err
			}
			data = data[n:]
		}
		return nil
	})
	if err != nil {
		unix.Close(p[0])
		return -1, fmt.Errorf("cannot hand the secret over: %w", err)
	}
	return p[0], nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (m *model) closeFDs(r *runState) {
	for _, fd := range r.fds {
		unix.Close(fd)
	}
	r.fds = nil
}

// execute runs the command in its own goroutine. Everything it shows the
// operator goes back to the program as a message.
func (m *model) execute(ctx context.Context, id int, args []string, pages ...bool) {
	var err error
	defer m.running.Done()
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("internal error: %v", p)
		}
		if errors.Is(err, uidesk.ErrStuck) {
			m.stuck.Store(&err)
		}
		m.send(doneMsg{run: id, err: err})
	}()
	g := &guiTerminal{send: m.send, run: id, size: m.outputArea, pages: len(pages) > 0 && pages[0]}
	root, ferr := m.opts.Factory(g, writer{m.send, id, segOut}, writer{m.send, id, segErr})
	if ferr != nil {
		err = ferr
		return
	}
	root.SetArgs(args)
	err = root.ExecuteContext(ctx)
}

type writer struct {
	send func(tea.Msg)
	run  int
	kind segKind
}

func (w writer) Write(p []byte) (int, error) {
	w.send(outMsg{run: w.run, kind: w.kind, data: append([]byte(nil), p...)})
	return len(p), nil
}

// guiTerminal turns a command's prompts into modals. Every prompt carries
// the command's own text, verbatim.
type guiTerminal struct {
	pages bool // see Pages
	send  func(tea.Msg)
	run   int
	size  func() (cols, rows int, ok bool)
}

// Size is the area a command's output and its question are drawn in, which
// is what a command that lays its output out for a terminal needs to know:
// the width the transcript wraps at and the rows between the header and the
// help line. The question takes its wrapped height plus two rows (the answer
// line and the hint) of those, so a command that lays a block out for this
// size keeps it to the rows minus that: the question it is about to ask,
// wrapped at the reported width (a wide rune counts two), is the command's to
// measure, and the pane above the question is drawn with exactly that many
// rows less. The pane also scrolls (page up, page down) while the question is
// open. It reports nothing before the first window size.
func (t *guiTerminal) Size() (int, int, bool) {
	if t.size == nil {
		return 0, 0, false
	}
	return t.size()
}

// outputArea is the size a command's terminal reports (see guiTerminal.Size):
// the width of the output (the content less its scroll bar, outputCols), and
// the rows of the frame's body less the head of the run.
func (m *model) outputArea() (int, int, bool) {
	v := m.winSize.Load()
	w, h := int(v>>32), int(uint32(v))
	if w < 2 || h < 1 {
		return 0, 0, false
	}
	return outputCols(w), ui.BodyRows(h) - 1, true
}

func (t *guiTerminal) ask(ctx context.Context, prompt string, secretIn bool) (promptReply, error) {
	if err := ctx.Err(); err != nil {
		return promptReply{}, err
	}
	reply := make(chan promptReply, 1)
	t.send(promptMsg{run: t.run, state: &promptState{text: prompt, secret: secretIn, reply: reply}})
	select {
	case r := <-reply:
		return r, r.err
	case <-ctx.Done():
		select {
		case r := <-reply:
			r.buf.Destroy()
		default:
		}
		return promptReply{}, ctx.Err()
	}
}

func (t *guiTerminal) ReadSecret(ctx context.Context, prompt string) (*secret.Buffer, error) {
	r, err := t.ask(ctx, prompt, true)
	return r.buf, err
}

func (t *guiTerminal) ReadLine(ctx context.Context, prompt string) (string, error) {
	r, err := t.ask(ctx, prompt, false)
	return r.line, err
}

func (m *model) runKey(k keyInput) (tea.Model, tea.Cmd) {
	r := m.run
	if r.prompt != nil {
		return m.promptKey(k)
	}
	g, d := km.Global, km.Done
	lists := []key.Binding{g.Commands, g.Inbox, g.Outbox, g.Peers, g.Activity}
	if !r.done {
		switch {
		case k.is(km.Running.Cancel):
			if r.cancelling {
				return m.quit()
			}
			r.cancelling = true
			r.cancel()
			return m, nil
		case m.opts.Desk != nil && k.isAny(lists...):
			m.deskKey(k) // the lists stay in reach; the command goes on
			return m, nil
		}
		m.scrollKey(k)
		return m, nil
	}
	switch {
	case k.is(d.Interrupt):
		return m.askQuit()
	case k.is(d.Leave):
		m.notice = ""
		if m.inFlow() && !k.is(km.Flow.Go) {
			m.flow.hold = true // back to the workflow, and not on to its next step
		}
		m.leaveRun(false)
		return m, nil
	}
	// A command that failed may have been about to ask: what is typed for that
	// question must act as nothing. The first key that means nothing here shows
	// that somebody is typing, and from then on only enter and esc are keys.
	means := append([]key.Binding{d.Quit, d.Next, d.Edit, d.VimLeave, g.Lists, d.Refuse, d.Help}, lists...)
	if r.err != nil && k.text != "" && (r.ahead || !k.isAny(means...)) {
		r.ahead, m.notice = true, "the command failed, and nothing typed was taken: press enter to go on"
		return m, nil
	}
	if m.decideKey(k) {
		return m, nil
	}
	switch {
	case k.is(d.Quit):
		return m.askQuit()
	case k.is(d.Help):
		m.openHelp()
	case k.is(d.Next) && !m.inFlow():
		m.offerNext(m.run.text())
	case k.isAny(append(lists, g.Lists)...): // not s: it would end the session
		if m.opts.Desk != nil {
			if m.flow != nil {
				m.flow.hold = true
			}
			m.leaveRun(false)
			m.deskKey(k)
		}
	case k.is(d.Edit) && !m.inFlow():
		m.leaveRun(true)
	case k.is(d.VimLeave):
		m.leaveRun(false)
	default:
		m.scrollKey(k)
	}
	return m, nil
}

// leaveRun returns to the menu (or the form to edit it again), and drops the
// output, wiping it first; for a command marked sensitive that is the point.
func (m *model) leaveRun(toForm bool) {
	if r := m.run; r != nil && r.onLeave != nil && (!toForm || m.form == nil) {
		back := r.onLeave
		m.dropRun()
		back(m)
		return
	}
	m.dropRun()
	m.screen = m.from
	if toForm {
		m.screen = scForm
		return
	}
	m.form = nil
}

func (m *model) dropRun() {
	r := m.run
	if r == nil {
		return
	}
	for _, s := range r.segs {
		wipe(s.data)
	}
	m.closeFDs(r)
	if r.prompt != nil {
		r.prompt.mask.clear()
	}
	m.run = nil
}

// readsFromTop reports that a finished run is to be read from its first line: it
// is one of the commands whose output is a list of instructions (spo lost), and
// it succeeded. Every other output ends with what came of it, and stays at the end.
//
// spec: SPO-Xmail-OUT-882
func (r *runState) readsFromTop() bool {
	return r.err == nil && r.node != nil && r.node.pathString() == "lost"
}

func (m *model) scrollKey(k keyInput) {
	r := m.run
	r.follow = false
	s := km.Scroll
	switch {
	case k.isAny(s.Up, s.VimUp):
		r.scroll--
	case k.isAny(s.Down, s.VimDown):
		r.scroll++
	case k.is(s.PgUp):
		r.scroll -= max(r.page-1, 1)
	case k.is(s.PgDown):
		r.scroll += max(r.page-1, 1)
	case k.isAny(s.Home, s.VimTop):
		r.scroll = 0
	case k.isAny(s.End, s.VimEnd):
		r.follow = !r.review || r.unread() == 0
	}
}

func (m *model) promptKey(k keyInput) (tea.Model, tea.Cmd) {
	r := m.run
	p := r.prompt
	switch {
	case k.is(km.Prompt.Scroll):
		// The pane above the question scrolls while it is open, so that a
		// block taller than what is left of the pane can still be read whole.
		m.scrollKey(k)
		return m, nil
	case k.is(km.Prompt.Cancel):
		// Cancelling a prompt cancels the command: its context ends, the
		// prompt returns the error, and the command leaves what the same
		// cancel leaves in the CLI.
		r.prompt = nil
		r.cancelling = true
		p.mask.clear()
		r.cancel()
		p.reply <- promptReply{err: context.Canceled}
		return m, nil
	case k.is(km.Prompt.Answer):
		if why, no := r.refusesYes(p); no {
			m.notice = why
			return m, nil
		}
		m.notice = ""
		if r.review && !p.secret {
			// the question is answered: from here the end is what matters
			r.follow, r.review = true, false
		}
		r.prompt = nil
		switch ans := strings.ToLower(strings.TrimSpace(p.line.String())); {
		case p.secret:
		case ans == "y", ans == "yes":
			r.yes = r.request != ""
		}
		ans, shown := p.answer()
		p.reply <- ans
		r.segs = append(r.segs, seg{segPrompt, []byte(shown + "\n")})
		return m, nil
	}
	if p.secret {
		p.mask.handle(k)
	} else {
		p.line.handle(k)
	}
	return m, nil
}

// outText returns what the command wrote to its standard output, exactly.
func (r *runState) outText() string {
	var b strings.Builder
	for _, s := range r.segs {
		if s.kind == segOut {
			b.Write(s.data)
		}
	}
	return b.String()
}

// text is all the run printed, its errors included.
func (r *runState) text() string {
	var b strings.Builder
	for _, s := range r.segs {
		b.Write(s.data)
	}
	if r.err != nil {
		b.WriteString("\n" + r.err.Error())
	}
	return b.String()
}
