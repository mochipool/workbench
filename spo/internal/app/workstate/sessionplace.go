package workstate

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports/leaseport"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// ErrSessionElsewhere: the one session of the workspace runs somewhere else.
var ErrSessionElsewhere = errors.New("a session of this workspace is already running")

// SessionPlace is the place of the one session a workspace has: the process that
// runs this identity's link to its peers, on whichever computer. Two of them would
// make the identity unreachable. It is a lease beside the writer's, held for as
// long as the session runs, and gives no right to change anything.
//
// spec: SPO-Xstate-INV-012
type SessionPlace struct {
	c  Config
	ws string

	cancel context.CancelFunc
	done   chan struct{}
	lost   chan struct{}
	mu     sync.Mutex
	lease  stateport.WriterLease
	err    error
}

// TakeSession takes the place. A holder that shows a sign of life is not waited
// for: it is ErrSessionElsewhere at once, with its name. One that shows none is
// waited out as a crashed writer is.
func TakeSession(ctx context.Context, c Config) (*SessionPlace, error) {
	c.defaults()
	st, _, err := c.Place.Load(ctx)
	if err != nil {
		return nil, err
	}
	if st.Status != wsstate.Live {
		return nil, wsstate.ErrRetired
	}
	p := &SessionPlace{c: c, ws: st.Workspace, done: make(chan struct{}), lost: make(chan struct{})}
	l, err := p.take(ctx, true)
	if err != nil {
		return nil, err
	}
	p.lease = l
	kctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	go p.keep(kctx, l)
	return p, nil
}

func (p *SessionPlace) take(ctx context.Context, tell bool) (stateport.WriterLease, error) {
	ctx, cancel := context.WithTimeout(ctx, p.c.Wait)
	defer cancel()
	l, err := p.c.Place.SessionLease(ctx, p.ws, p.c.Device)
	if err != nil {
		return nil, fmt.Errorf("the place of the session cannot be taken: %w", err)
	}
	got := make(chan error, 1)
	go func() { got <- l.Acquire(ctx) }()
	look := p.c.Timers.NewTicker(max(leaseport.TermOf(l)/16, 20*time.Millisecond))
	defer look.Stop()
	first, seen, _ := p.c.Place.PeekSession(ctx, p.ws)
	id, _ := l.Writer()
	told := false
	for {
		select {
		case err := <-got:
			if err == nil {
				return l, nil
			}
			return nil, fmt.Errorf("the place of the session cannot be taken: %w", err)
		case <-look.C():
		}
		h, found, err := p.c.Place.PeekSession(ctx, p.ws)
		if err != nil || !found || !h.Held || h.ID == id {
			continue
		}
		if seen && first.Held && h.ID == first.ID && h.Beat == first.Beat {
			if tell && !told {
				told = true
				p.c.Note(fmt.Sprintf("a session of this workspace was open at %s; seeing whether it still runs (%s)", Who(h), lapse))
			}
			continue
		}
		if !seen || !first.Held || h.ID != first.ID {
			first, seen = h, true // a new one: its next sign of life decides
			continue
		}
		cancel()
		if err := <-got; err == nil { // it ended in this very moment
			return l, nil
		}
		return nil, fmt.Errorf("%w at %s. One session or service serves a workspace, on one computer at a time: stop that one first. Every other command works beside it, here too", ErrSessionElsewhere, Who(h))
	}
}

// keep renews the place. When the location could not be reached for so long that
// it was lost, it is taken again unless another session has it by now.
func (p *SessionPlace) keep(ctx context.Context, l stateport.WriterLease) {
	defer close(p.done)
	for {
		stop, done := renew(p.c.Timers, l)
		select {
		case <-ctx.Done():
			stop()
			<-done
			return
		case <-done:
			stop()
		}
		for {
			n, err := p.take(ctx, false)
			if err == nil {
				l = n
				p.mu.Lock()
				p.lease = l
				p.mu.Unlock()
				break
			}
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, ErrSessionElsewhere) {
				p.mu.Lock()
				p.lease, p.err = nil, err
				p.mu.Unlock()
				close(p.lost)
				return
			}
			again := p.c.Timers.NewTimer(max(leaseport.TermOf(l)/4, 20*time.Millisecond))
			select {
			case <-ctx.Done():
				again.Stop()
				return
			case <-again.C():
			}
		}
	}
}

// Lost is closed when another session has the place; Err says which.
func (p *SessionPlace) Lost() <-chan struct{} { return p.lost }

// Err is why the place was lost, nil while it is not.
func (p *SessionPlace) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// Close gives the place back.
func (p *SessionPlace) Close(ctx context.Context) error {
	p.cancel()
	<-p.done
	p.mu.Lock()
	l := p.lease
	p.mu.Unlock()
	if l == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, requestMax)
	defer cancel()
	return l.Release(ctx)
}
