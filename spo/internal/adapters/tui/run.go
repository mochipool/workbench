// Package tui is the terminal UI: a second driver of the same command tree
// the CLI builds (ADR 0009). It generates menus and forms from the tree,
// runs a command's own RunE in-process, and implements the terminal and
// output the command talks to. It has no behaviour of its own: a command
// that exists in the tree appears here, and every refusal, confirmation and
// audit record is the command's.
package tui

import (
	"context"
	"errors"
	"fmt"
	"time"

	tea "charm.land/bubbletea/v2"
)

// ErrNoFactory is returned when Run has no way to build the command tree.
var ErrNoFactory = errors.New("tui: no command tree factory")

// wait gives the commands that were cancelled the time to close what they hold: the
// session its link, and whoever has the workspace the workspace.
func (m *model) wait(d time.Duration) bool {
	done := make(chan struct{})
	go func() { m.running.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// Run shows the TUI until the operator quits. It uses the alternate screen,
// enables neither mouse reporting nor a debug log, and restores the terminal
// on every way out, a panic included (bubbletea recovers, restores, and
// re-raises as an error); everything secret the model holds is wiped.
func Run(ctx context.Context, o Options) (err error) {
	if o.Factory == nil {
		return ErrNoFactory
	}
	var prog *tea.Program
	send := func(msg tea.Msg) {
		if prog != nil {
			prog.Send(msg)
		}
	}
	m, err := newModel(o, send)
	if err != nil {
		return err
	}
	defer m.Wipe()
	opts := []tea.ProgramOption{tea.WithContext(ctx)}
	if o.Input != nil {
		opts = append(opts, tea.WithInput(o.Input))
	}
	if o.Output != nil {
		opts = append(opts, tea.WithOutput(o.Output))
	}
	prog = tea.NewProgram(m, opts...)
	defer func() {
		if p := recover(); p != nil {
			prog.Kill()
			m.Wipe()
			err = fmt.Errorf("tui: %v", p)
		}
	}()
	_, perr := prog.Run()
	m.Wipe()
	if !m.wait(closeWait) {
		return errors.New("a command did not stop in time: the workspace, or the session, may not have been closed in order. The program ends now")
	}
	if e := m.stuck.Load(); e != nil {
		return *e
	}
	if perr != nil && !errors.Is(perr, tea.ErrProgramKilled) && !errors.Is(perr, context.Canceled) {
		return perr
	}
	return nil
}
