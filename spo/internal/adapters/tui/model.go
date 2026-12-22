package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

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
	fds        []int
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
	review             bool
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

func (m *model) Init() tea.Cmd { return m.lockTick() }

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
	run   bool         // run n itself (a command that also has subcommands)
	act   func(*model) // what an entry that is no command does (n is nil)
}

func (m *model) entries() []entry {
	var out []entry
	if m.filtering && !m.filter.empty() {
		q := strings.ToLower(m.filter.String())
		for _, l := range m.top.leaves() {
			if strings.Contains(strings.ToLower(l.pathString()+" "+l.cmd.Short), q) {
				out = append(out, entry{label: l.pathString(), short: l.cmd.Short, n: l, run: true})
			}
		}
		// a command that is called what was typed comes before those that mention it
		sort.SliceStable(out, func(i, j int) bool { return rank(out[i].label, q) < rank(out[j].label, q) })
		for _, e := range m.places() {
			if strings.Contains(strings.ToLower(e.label+" "+e.short), q) {
				out = append(out, e)
			}
		}
		return out
	}
	cur := m.current()
	if len(m.group) == 0 {
		out = append(append(out, m.welcome()...), m.places()...)
	}
	if len(m.group) > 0 && cur.runnable() {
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

func rank(path, q string) int {
	switch {
	case path == q:
		return 0
	case strings.HasPrefix(path, q):
		return 1
	}
	return 2
}

func (m *model) cursorKey() string {
	if m.filtering {
		return "\x00filter"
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

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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
	case k.name == lockKeyName && m.opts.Lock != nil:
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
		if k.name == "ctrl+c" {
			return m.askQuit()
		}
		m.help = false
		return m, nil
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
	}
	return m.menuKey(k)
}

func (m *model) menuKey(k keyInput) (tea.Model, tea.Cmd) {
	es := m.entries()
	cur := m.cursor()
	set := func(c int) {
		if c >= 0 && c < len(es) {
			m.cursors[m.cursorKey()] = c
		}
	}
	switch k.name {
	case "ctrl+c":
		return m.askQuit()
	case "up":
		set(cur - 1)
		return m, nil
	case "down":
		set(cur + 1)
		return m, nil
	case "pgup":
		set(max(cur-10, 0))
		return m, nil
	case "pgdown":
		set(min(cur+10, len(es)-1))
		return m, nil
	case "home":
		set(0)
		return m, nil
	case "end":
		set(len(es) - 1)
		return m, nil
	case "esc":
		if m.filtering {
			m.filtering = false
			m.filter.reset()
		} else {
			m.up()
		}
		return m, nil
	case "left":
		if !m.filtering {
			m.up()
		}
		return m, nil
	case "enter", "right":
		if k.name == "right" && m.filtering {
			return m, nil
		}
		if len(es) > 0 {
			return m, m.open(es[cur])
		}
		return m, nil
	case "backspace":
		if m.filtering {
			if m.filter.empty() {
				m.filtering = false
			} else {
				m.filter.handle(k)
			}
		} else {
			m.up()
		}
		return m, nil
	}
	if m.filtering {
		m.filter.handle(k)
		m.cursors[m.cursorKey()] = 0
		return m, nil
	}
	if m.deskKey(k) {
		return m, nil
	}
	switch k.text {
	case "q":
		return m.askQuit()
	case "?":
		m.help = true
	case "j":
		set(cur + 1)
	case "k":
		set(cur - 1)
	case "h":
		m.up()
	case "l":
		if len(es) > 0 {
			return m, m.open(es[cur])
		}
	case "g":
		set(0)
	case "G":
		set(len(es) - 1)
	case "/":
		m.filtering = true
		m.filter.reset()
		m.cursors[m.cursorKey()] = 0
	}
	return m, nil
}

func (m *model) up() {
	if len(m.group) > 0 {
		m.group = m.group[:len(m.group)-1]
	}
}

func (m *model) open(e entry) tea.Cmd {
	m.notice = ""
	if e.act != nil {
		e.act(m)
		return nil
	}
	m.from = scMenu
	if !e.run {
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
	switch k.name {
	case "ctrl+c", "esc":
		fm.wipe()
		m.form = nil
		m.screen = m.from
		m.notice = ""
		return m, nil
	case "tab":
		if fm.cursor < last && m.complete(fm.fields[fm.cursor]) {
			return m, nil
		}
		fm.cursor = (fm.cursor + 1) % (last + 1)
		return m, nil
	case "down":
		fm.cursor = (fm.cursor + 1) % (last + 1)
		return m, nil
	case "ctrl+n":
		m.askUnlock()
		return m, nil
	case "ctrl+o":
		if fm.cursor < last {
			if f := fm.fields[fm.cursor]; f.hint != nil && f.hint.Kind != uihint.KindName && fm.blockedBy(f) == "" {
				m.picker = newPicker(f, typedDir(f.text.String(), m.opts.StartDir))
			}
		}
		return m, nil
	case "shift+tab", "up":
		fm.cursor = (fm.cursor + last) % (last + 1)
		return m, nil
	case "ctrl+r":
		return m.startRun()
	case "ctrl+g":
		if fm.node.cmd.Annotations[uihint.Guided] == uihint.GuidedImport {
			m.openImport(fm.node)
		}
		return m, nil
	case "enter":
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
	r := &runState{review: reviewRun(n), id: m.runSeq, node: n, cmdline: cmdline, cancel: cancel, follow: !reviewRun(n), fds: fds,
		sensitive: n.cmd.Annotations[uihint.SensitiveOutput] == "true"}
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

// outputArea is the size a command's terminal reports (see guiTerminal.Size).
func (m *model) outputArea() (int, int, bool) {
	v := m.winSize.Load()
	w, h := int(v>>32), int(uint32(v))
	if w < 2 || h < 1 {
		return 0, 0, false
	}
	body := h - 4
	if body < 3 {
		body = 3
	}
	return w - 1, body - 1, true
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
	if !r.done {
		switch k.name {
		case "ctrl+c", "esc":
			if r.cancelling {
				return m.quit()
			}
			r.cancelling = true
			r.cancel()
			return m, nil
		}
		if m.opts.Desk != nil && len(k.text) == 1 && strings.Contains("12345", k.text) {
			m.deskKey(k) // the lists stay in reach; the command goes on
			return m, nil
		}
		m.scrollKey(k)
		return m, nil
	}
	switch k.name {
	case "ctrl+c":
		return m.askQuit()
	case "esc", "enter", "backspace", "left":
		m.notice = ""
		m.leaveRun(false)
		return m, nil
	}
	// A command that failed may have been about to ask: what is typed for that
	// question must act as nothing. The first key that means nothing here shows
	// that somebody is typing, and from then on only enter and esc are keys.
	if r.err != nil && k.text != "" && (r.ahead || !strings.Contains("qnehor?12345", k.text)) {
		r.ahead, m.notice = true, "the command failed, and nothing typed was taken: press enter to go on"
		return m, nil
	}
	if m.decideKey(k) {
		return m, nil
	}
	switch k.text {
	case "q":
		return m.askQuit()
	case "?":
		m.help = true
		return m, nil
	case "n":
		m.offerNext(m.run.text())
		return m, nil
	case "1", "2", "3", "4", "5", "o": // not s: it would end the session
		if m.opts.Desk != nil {
			m.leaveRun(false)
			m.deskKey(k)
		}
		return m, nil
	case "e":
		m.leaveRun(true)
		return m, nil
	case "h":
		m.leaveRun(false)
		return m, nil
	}
	m.scrollKey(k)
	return m, nil
}

// leaveRun returns to the menu (or the form to edit it again), and drops the
// output, wiping it first; for a command marked sensitive that is the point.
func (m *model) leaveRun(toForm bool) {
	if r := m.run; r != nil && r.onLeave != nil && !toForm {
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
// succeeded and asked nothing after it began to print, so what it says is one
// text (the steps of spo lost) and its end is not where to start. Where a
// question followed output, or it failed, the end stays on the screen.
//
// spec: SPO-Xmail-OUT-882
func (r *runState) readsFromTop() bool {
	if r.err != nil || r.review {
		return false
	}
	printed := false
	for _, s := range r.segs {
		if s.kind == segPrompt {
			if printed {
				return false
			}
			continue
		}
		printed = printed || len(s.data) > 0
	}
	return true
}

func (m *model) scrollKey(k keyInput) {
	r := m.run
	r.follow = false
	switch k.name {
	case "up":
		r.scroll--
	case "down":
		r.scroll++
	case "pgup":
		r.scroll -= max(r.page-1, 1)
	case "pgdown", "space":
		r.scroll += max(r.page-1, 1)
	case "home":
		r.scroll = 0
	case "end":
		r.follow = !r.review || r.unread() == 0
	default:
		switch k.text {
		case "k":
			r.scroll--
		case "j":
			r.scroll++
		case "g":
			r.scroll = 0
		case "G":
			r.follow = !r.review || r.unread() == 0
		}
	}
}

func (m *model) promptKey(k keyInput) (tea.Model, tea.Cmd) {
	r := m.run
	p := r.prompt
	switch k.name {
	case "pgup", "pgdown":
		// The pane above the question scrolls while it is open, so that a
		// block taller than what is left of the pane can still be read whole.
		m.scrollKey(k)
		return m, nil
	case "ctrl+c", "esc":
		// Cancelling a prompt cancels the command: its context ends, the
		// prompt returns the error, and the command leaves what the same
		// cancel leaves in the CLI.
		r.prompt = nil
		r.cancelling = true
		p.mask.clear()
		r.cancel()
		p.reply <- promptReply{err: context.Canceled}
		return m, nil
	case "enter":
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
