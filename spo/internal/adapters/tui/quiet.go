package tui

import (
	"context"
	"errors"
)

// A quiet run is a command of the tree that a screen runs for the operator
// without leaving: sending the line of a conversation, marking what was opened
// as read. It answers no question: a command that asks one is cancelled, so
// nothing is ever confirmed or unlocked this way.
type quietRun struct {
	cancel context.CancelFunc
	done   func(error)
	asked  string
}

func (m *model) quietly(path, args []string, done func(error)) {
	m.runSeq++
	id := m.runSeq
	ctx, cancel := context.WithCancel(context.Background())
	if m.quiet == nil {
		m.quiet = map[int]*quietRun{}
	}
	m.quiet[id] = &quietRun{cancel: cancel, done: done}
	all := append(append([]string(nil), m.opts.Globals...), path...)
	if len(args) > 0 {
		all = append(append(all, "--"), args...)
	}
	m.running.Add(1)
	go m.execute(ctx, id, all)
}

// quietMsg takes what belongs to a quiet run.
func (m *model) quietMsg(msg any) bool {
	switch msg := msg.(type) {
	case outMsg:
		if m.quiet[msg.run] == nil {
			return false
		}
		wipe(msg.data)
	case promptMsg:
		q := m.quiet[msg.run]
		if q == nil {
			return false
		}
		q.asked = msg.state.text
		q.cancel()
		msg.state.reply <- promptReply{err: context.Canceled}
	case doneMsg:
		q := m.quiet[msg.run]
		if q == nil {
			return false
		}
		delete(m.quiet, msg.run)
		q.cancel()
		err := msg.err
		if q.asked != "" {
			err = errors.New("the command has a question (" + CleanLine(q.asked) + "): use its form in the menu")
		}
		q.done(err)
		m.reload()
	default:
		return false
	}
	return true
}
