package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
)

// The screen lock. After Lock.After without a key press, or on ctrl+l, the TUI
// draws nothing of the workspace and takes no key but those of unlocking and of
// quitting, until the command of Lock.Command, which asks the workspace's
// credential, succeeds. With Lock.StopSession the session and the lists are
// ended first, so that nothing is open behind the lock.
//
// What the lock does not do: it is a screen lock, not a sealed process. Output
// and a question of a running command are kept, hidden, until the unlock.
//
// spec: SPO-Xmail-IF-046, SPO-Xmail-SEC-014

// LockOptions configure the screen lock.
type LockOptions struct {
	// After is how long without a key press the screen locks; 0 locks only by hand.
	After time.Duration
	// StopSession ends the session and the lists when the screen locks.
	StopSession bool
	// Command is the path of the command that asks for the workspace credential
	// and fails when it is wrong.
	Command []string
	// Notice is shown on the menu from the start (the warning that the idle lock
	// is off).
	Notice string
}

// lockKeyName locks at once.
const lockKeyName = "ctrl+l"

type lockTickMsg struct{}

// lockState is the locked screen and the attempt to open it.
type lockState struct {
	on     bool
	run    int // the running attempt, 0 for none
	cancel context.CancelFunc
	prompt *promptState
	text   string // why the last attempt failed
	fails  int
	until  time.Time // no new attempt before
	// stopped: locking ended a session or the lists.
	stopped bool
	quit    bool // q was pressed once while a session runs
}

// wallNow is the clock of the idle time. Round strips the monotonic reading, so
// that the time a computer slept counts.
func wallNow() time.Time { return time.Now().Round(0) }

func (m *model) canLock() bool {
	return m.opts.Lock != nil && len(m.opts.Lock.Command) > 0 && !m.status.Empty && !m.status.NoCredential
}

// idleExpired reports that the screen should have locked by now.
func (m *model) idleExpired() bool {
	return !m.lock.on && m.canLock() && m.opts.Lock.After > 0 && m.now().Sub(m.last) >= m.opts.Lock.After
}

func (m *model) lockTick() tea.Cmd {
	l := m.opts.Lock
	if l == nil || l.After <= 0 {
		return nil
	}
	every := min(max(l.After/20, time.Second), 15*time.Second)
	return tea.Tick(every, func(time.Time) tea.Msg { return lockTickMsg{} })
}

// engage locks the screen. Everything typed and not yet given to a command is
// dropped, and so is what was read of the workspace for the lists.
func (m *model) engage() {
	if m.lock.on {
		return
	}
	m.lock = lockState{on: true, fails: m.lock.fails, until: m.lock.until}
	m.ask, m.next, m.help = nil, nil, false
	if m.unlock != nil {
		m.unlock.mask.clear()
		m.unlock = nil
	}
	m.picker = nil
	m.names.reset()
	if m.form != nil {
		for _, f := range m.form.fields {
			if f.kind == kindSecret {
				f.secret.clear()
			}
		}
	}
	if r := m.run; r != nil && r.prompt != nil {
		r.prompt.mask.clear()
		r.prompt.line.reset()
	}
	d := &m.desk
	if p := d.prompt(); p != nil {
		p.mask.clear()
		p.line.reset()
	}
	d.view, d.have, d.next = uidesk.View{}, false, ""
	if m.opts.Lock.StopSession && d.on() {
		m.lock.stopped = true
		m.stopDesk()
	}
}

func (m *model) attempt() {
	now := m.now()
	if m.lock.run != 0 {
		return
	}
	if wait := m.lock.until.Sub(now); wait > 0 {
		m.lock.text = fmt.Sprintf("Wait %d seconds before the next attempt.", int(wait/time.Second)+1)
		return
	}
	m.runSeq++
	ctx, cancel := context.WithCancel(context.Background())
	m.lock.run, m.lock.cancel, m.lock.text = m.runSeq, cancel, ""
	args := append(append([]string(nil), m.opts.Globals...), m.opts.Lock.Command...)
	m.running.Add(1)
	go m.execute(ctx, m.lock.run, args)
}

// lockMsg takes what belongs to the attempt to unlock.
func (m *model) lockMsg(msg tea.Msg) bool {
	switch msg := msg.(type) {
	case outMsg:
		if m.lock.run == 0 || msg.run != m.lock.run {
			return false
		}
		wipe(msg.data) // the check says nothing that is to be shown
	case promptMsg:
		if m.lock.run == 0 || msg.run != m.lock.run {
			return false
		}
		m.lock.prompt = msg.state
	case doneMsg:
		if m.lock.run == 0 || msg.run != m.lock.run {
			return false
		}
		m.lock.cancel()
		m.lock.run, m.lock.prompt = 0, nil
		switch {
		case msg.err == nil:
			m.opened()
		case errors.Is(msg.err, context.Canceled):
		default:
			m.lock.fails++
			m.lock.until = m.now().Add(time.Duration(min(m.lock.fails, 5)) * time.Second)
			m.lock.text = "Not unlocked: " + msg.err.Error()
		}
	default:
		return false
	}
	return true
}

func (m *model) opened() {
	stopped := m.lock.stopped
	m.lock = lockState{}
	m.last = m.now()
	m.refreshStatus()
	if stopped {
		m.notice = "the session was stopped when the screen locked: s starts it again"
	}
	m.reload()
}

func (m *model) lockKey(k keyInput) (tea.Model, tea.Cmd) {
	l := &m.lock
	if p := l.prompt; p != nil {
		switch k.name {
		case "ctrl+c", "esc":
			l.prompt = nil
			p.mask.clear()
			l.cancel()
			p.reply <- promptReply{err: context.Canceled}
		case "enter":
			l.prompt = nil
			ans, _ := p.answer()
			p.reply <- ans
		default:
			if p.secret {
				p.mask.handle(k)
			} else {
				p.line.handle(k)
			}
		}
		return m, nil
	}
	quit := k.name == "ctrl+c" || k.text == "q"
	switch {
	case quit && m.desk.on() && !l.quit:
		l.quit = true
		l.text = "A session is running: press q again to quit and end it."
		return m, nil
	case quit:
		if l.cancel != nil {
			l.cancel()
		}
		return m.quit()
	case k.name == "enter":
		l.quit = false
		m.attempt()
	}
	return m, nil
}

func (m *model) lockView() string {
	l := &m.lock
	w := max(m.w-1, 4)
	var lines []string
	add := func(s string) { lines = append(lines, wrapWords(CleanLine(s), w)...) }
	lines = append(lines, titleStyle.Render(fit("spo · locked", w)), "")
	add("Nothing can be read, sent or refused until you unlock with the workspace's credential.")
	switch {
	case m.desk.on() && !m.desk.run.cancelling:
		add("The session keeps running: it receives, and delivers what was queued before.")
	case l.stopped:
		add("The session was stopped. What your peers send waits with them for the next one.")
	}
	lines = append(lines, "")
	help := "enter unlock · q quit"
	switch p := l.prompt; {
	case p != nil:
		add(p.text)
		typed := p.line.String()
		if p.secret {
			typed = p.mask.view()
		}
		lines = append(lines, fit("> "+typed, w))
		help = "enter answer · esc cancel"
	case l.run != 0:
		add("Checking...")
		help = "please wait"
	}
	if l.text != "" {
		add(l.text)
	}
	for len(lines) < m.h-1 {
		lines = append(lines, "")
	}
	lines = lines[:max(m.h-1, 1)]
	return strings.Join(append(lines, dimStyle.Render(fit(help, w))), "\n")
}
