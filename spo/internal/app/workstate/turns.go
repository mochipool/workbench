package workstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

var (
	// ErrStale: it is not known whether the state this process holds is still the
	// current one, so nothing is built on it now.
	ErrStale = errors.New("the location of the workspace does not answer, so it is not known whether its state changed")
	// ErrKeysChanged: another writer changed the keys of the workspace.
	ErrKeysChanged = errors.New("the keys of the workspace were changed by another command (a rotation, or a new passphrase), so it has to be opened again: start the session again")
	// ErrEnded: the process ends and starts no new turn.
	ErrEnded = errors.New("the session is ending; nothing was changed")
)

// Handle is the open sealed store of a process that works in turns.
type Handle interface {
	// Adopt makes the store work on the verified copy at path. ErrKeysChanged: it
	// cannot, for good. On any error the store is as it was.
	Adopt(ctx context.Context, path string) error
	// Copy writes a sealed copy of the store and returns its head.
	Copy(ctx context.Context, dest string) (stateport.Head, error)
	Head() stateport.Head
	// Suspend makes the store refuse everything until the next Adopt.
	Suspend(why error)
}

// TurnTimes are the times of Turns.
type TurnTimes struct {
	// A batch ends when nobody has written for Quiet, Batch after it began, or
	// with Most changes. It is one upload.
	Quiet, Batch time.Duration
	Most         int
	// Streak is how long this process is the writer without a break of Rest, in
	// which any other writer that waits gets its turn.
	Streak, Rest time.Duration
	// Poll is how often the state is looked at while nothing is written; Fresh is
	// how long the last look counts.
	Poll, Fresh time.Duration
	// Try is how often the place's conditional writes are tried again.
	Try time.Duration
}

// DefaultTurnTimes: Rest is longer than the interval at which a waiting writer
// reads the lease (5 s).
func DefaultTurnTimes() TurnTimes {
	return TurnTimes{Quiet: 150 * time.Millisecond, Batch: time.Second, Most: 64, Streak: 15 * time.Second, Rest: 6 * time.Second,
		Poll: 4 * time.Second, Fresh: time.Minute, Try: time.Hour}
}

// Turns lets a process that stays open share a workspace with every other writer.
// It is a writer, with the lease and a claim as any other, only while it has
// something to write: it takes a turn, makes its working copy current, lets the
// waiting writes of this process change it, publishes them as one new sealed copy,
// and gives the lease back. A write is reported as made only after that. When the
// copy cannot be published, every write of the batch fails, the working copy is
// thrown away and the current state is fetched again.
//
// Between turns it looks at the state and takes over what others changed.
//
// One goroutine takes the turns and changes the working copy; the others only
// ask it.
//
// spec: SPO-Xstate-INV-010, SPO-Xstate-INV-011
type Turns struct {
	c     Config
	ws    string
	h     Handle
	times TurnTimes

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	lost   chan struct{}
	wake   chan struct{}

	// used by the one goroutine only
	copies int
	blob   string // the sealed copy the store is at
	broken bool   // the store holds what is not part of the workspace
	tried  time.Time
	noted  time.Time // when look last reported an error
	begun  time.Time // since when this process is the writer, breaks shorter than Rest left out
	ended  time.Time // when the last turn ended

	mu      sync.Mutex
	at      string // the working copy in the scratch space
	waiting []*asking
	batch   *batch // nil between turns
	open    bool   // batch takes writers
	users   int
	last    time.Time // the last time a user came or went
	checked time.Time // when the state was last known to be current
	failed  bool      // a batch failed, and the stored state was not taken over since
	ending  bool
	dead    error
}

// batch is what one upload publishes.
type batch struct {
	began   time.Time
	changes int
	poison  error // a write of unknown outcome
	done    chan struct{}
	err     error // valid once done is closed
}

type asking struct {
	ready chan struct{}
	b     *batch // granted
	err   error
}

// Share turns the open writer s, whose store is h, into a process that takes
// turns. The caller makes h ask the result for every write and then calls start,
// which gives the lease of s back; s is not used again, not even closed.
func Share(ctx context.Context, s *Session, h Handle, times TurnTimes) (_ *Turns, start func() error) {
	c := s.c
	c.AcceptRollback = false // it was the operator's word for the state that was opened
	st := s.State()
	t := &Turns{c: c, ws: st.Workspace, h: h, times: times, done: make(chan struct{}), lost: make(chan struct{}), wake: make(chan struct{}, 1),
		blob: st.Blob.Name, at: s.file, copies: 1, tried: c.Timers.Mono(), checked: c.Timers.Mono()}
	t.ctx, t.cancel = context.WithCancel(context.WithoutCancel(ctx))
	return t, func() error {
		err := s.Close(ctx)
		go t.run()
		return err
	}
}

// since is how long ago a reading of this process's clock was.
func (t *Turns) since(at time.Time) time.Duration { return t.c.Timers.Mono().Sub(at) }

// ---- the side of whoever writes ----

func (t *Turns) signal() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// enter waits until this process is the writer and its copy is current.
func (t *Turns) enter(ctx context.Context) (*batch, error) {
	t.mu.Lock()
	switch {
	case t.dead != nil:
		defer t.mu.Unlock()
		return nil, t.dead
	case t.ending:
		t.mu.Unlock()
		return nil, ErrEnded
	case t.open && t.batch.changes < t.times.Most:
		defer t.mu.Unlock()
		t.users++
		t.last = t.c.Timers.Mono()
		return t.batch, nil
	}
	a := &asking{ready: make(chan struct{})}
	t.waiting = append(t.waiting, a)
	t.mu.Unlock()
	t.signal()
	select {
	case <-a.ready:
		return a.b, a.err
	case <-ctx.Done():
	}
	t.mu.Lock()
	for i, x := range t.waiting {
		if x == a {
			t.waiting = append(t.waiting[:i], t.waiting[i+1:]...)
			break
		}
	}
	granted := a.b
	t.mu.Unlock()
	t.signal()
	if granted != nil {
		t.leave(granted, false, nil)
	}
	return nil, fmt.Errorf("the workspace was not free for a change; nothing was changed: %w", ctx.Err())
}

// note records what a write did. Called with mu held.
func (b *batch) note(committed bool, err error) {
	if committed {
		b.changes++
	}
	if errors.Is(err, stateport.ErrOutcomeUnknown) {
		b.poison = err
	}
}

func (t *Turns) leave(b *batch, committed bool, err error) {
	t.mu.Lock()
	b.note(committed, err)
	t.users--
	t.last = t.c.Timers.Mono()
	t.mu.Unlock()
	t.signal()
}

// wait is the outcome of the batch a commit is part of. It is not cut short: a
// commit was made, and only the batch says whether it is part of the workspace.
func (b *batch) wait() error {
	<-b.done
	return b.err
}

type holdKey struct{}

// hold is a turn that spans several operations.
type hold struct {
	t    *Turns
	b    *batch
	mu   sync.Mutex
	over bool
}

// Begin gives the right to change the store. end is called once, with whether
// something was committed: it returns the write's error, or that of the batch the
// commit is part of. A write marked ports.Soon does not wait for its batch.
func (t *Turns) Begin(ctx context.Context) (end func(committed bool, err error) error, err error) {
	if h, _ := ctx.Value(holdKey{}).(*hold); h != nil && h.t == t {
		h.mu.Lock()
		over := h.over
		h.mu.Unlock()
		if over {
			return nil, ErrEnded
		}
		return func(committed bool, err error) error {
			t.mu.Lock()
			h.b.note(committed, err)
			t.mu.Unlock()
			return err // the end of the hold waits
		}, nil
	}
	b, err := t.enter(ctx)
	if err != nil {
		return nil, err
	}
	return func(committed bool, err error) error {
		t.leave(b, committed, err)
		if err != nil || !committed || ports.IsSoon(ctx) {
			return err
		}
		return b.wait()
	}, nil
}

// Hold is one turn for everything done with the context it returns: what is read
// and what is written, so that a decision is made on the current state. end
// returns when what was committed is part of the workspace, or with the error
// because of which it is not. One that committed nothing waits too when somebody
// before it in the same batch did: it may have decided on that. (An envelope that
// comes again is acknowledged because the first one was handled, and that may not be
// stored yet.)
func (t *Turns) Hold(ctx context.Context) (context.Context, func() error, error) {
	b, err := t.enter(ctx)
	if err != nil {
		return nil, nil, err
	}
	h := &hold{t: t, b: b}
	return context.WithValue(ctx, holdKey{}, h), func() error {
		h.mu.Lock()
		h.over = true
		h.mu.Unlock()
		t.leave(b, false, nil)
		t.mu.Lock()
		// a user that is still there may have committed what it did not report yet
		saw := b.changes > 0 || b.poison != nil || t.users > 0
		t.mu.Unlock()
		if !saw {
			return nil
		}
		return b.wait()
	}, nil
}

// Settled returns when what this process shows is part of the workspace: nothing it
// committed is still on its way, and the state was seen to be current not long
// ago. After a batch that failed it is ErrStale until the stored state was taken
// over: what was read from that batch is not part of the workspace. Nothing leaves
// for a peer before.
func (t *Turns) Settled(ctx context.Context) error {
	t.mu.Lock()
	b, dead := t.batch, t.dead
	pending := b != nil && (b.changes > 0 || b.poison != nil || t.users > 0)
	stale := t.failed || b == nil && t.since(t.checked) > t.times.Fresh
	t.mu.Unlock()
	switch {
	case dead != nil:
		return dead
	case stale:
		return ErrStale
	case !pending:
		return nil
	}
	select {
	case <-b.done:
		return b.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Lost is closed when this process cannot go on; Err says why.
func (t *Turns) Lost() <-chan struct{} { return t.lost }

// Err is why Lost is closed.
func (t *Turns) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dead
}

// Close publishes what is on its way and ends. After it the store is not written.
// It is cut short when ctx ends.
func (t *Turns) Close(ctx context.Context) {
	t.mu.Lock()
	t.ending = true
	t.mu.Unlock()
	t.signal()
	select {
	case <-t.done:
	case <-ctx.Done():
	}
	t.cancel()
	<-t.done
}

// ---- the one goroutine ----

func (t *Turns) run() {
	defer func() {
		t.mu.Lock()
		if t.dead == nil {
			t.dead = ErrEnded
		}
		t.mu.Unlock()
		t.fail(t.Err())
		close(t.done)
	}()
	tick := t.c.Timers.NewTicker(t.times.Poll)
	defer tick.Stop()
	for t.ctx.Err() == nil {
		t.mu.Lock()
		asked, ending, dead := len(t.waiting) > 0, t.ending, t.dead != nil
		t.mu.Unlock()
		switch {
		case dead:
			return
		case asked:
			if err := t.turn(tick.C()); err != nil {
				t.fail(err)
			}
			continue
		case ending:
			return
		}
		select {
		case <-t.wake:
		case <-tick.C():
			t.look()
		case <-t.ctx.Done():
		}
	}
}

// fail answers everybody who waits.
func (t *Turns) fail(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, a := range t.waiting {
		a.err = err
		close(a.ready)
	}
	t.waiting = nil
}

func (t *Turns) die(err error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dead == nil {
		t.dead = err
		close(t.lost)
	}
	return err
}

func (t *Turns) nobody() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.waiting) == 0
}

// turn is one time as the writer: a batch, and more of them while there is
// something to write and no other writer was kept waiting for long. An error is
// for everybody who still waits.
func (t *Turns) turn(tick <-chan time.Time) error {
	if t.since(t.ended) >= t.times.Rest {
		t.begun = t.c.Timers.Mono()
	} else if t.since(t.begun) >= t.times.Streak { // let others in
		rest := t.c.Timers.NewTimer(t.times.Rest - t.since(t.ended))
		defer rest.Stop()
		select {
		case <-rest.C():
		case <-t.ctx.Done():
			return ErrEnded
		}
		t.begun = t.c.Timers.Mono()
	}
	s, err := t.claim(tick)
	if err != nil || s == nil {
		return err
	}
	defer func() {
		// a lease that could not be given back lapses
		_ = s.Close(context.WithoutCancel(t.ctx))
		t.ended = t.c.Timers.Mono()
	}()
	for {
		b := t.admit()
		t.gather(b)
		err := b.poison
		if err == nil && b.changes > 0 {
			err = t.publish(s)
		}
		if err != nil {
			t.h.Suspend(err)
			t.broken = true
		}
		t.mu.Lock()
		t.batch, b.err = nil, err
		if err == nil {
			t.checked = t.c.Timers.Mono()
		} else {
			t.failed = true
		}
		more := err == nil && len(t.waiting) > 0 && t.since(t.begun) < t.times.Streak
		t.mu.Unlock()
		close(b.done)
		if !more {
			return nil
		}
	}
}

// claim makes this process the writer and its copy the current state. Nil without
// an error: nobody waits any more.
func (t *Turns) claim(tick <-chan time.Time) (_ *Session, err error) {
	l, err := t.c.Place.Lease(t.ws, t.c.Device)
	if err != nil {
		return nil, err
	}
	actx, cancel := context.WithTimeout(t.ctx, t.c.Wait)
	defer cancel()
	got := make(chan error, 1)
	go func() { got <- l.Acquire(actx) }()
	asked, told, left := t.c.Timers.Mono(), false, false
	for waiting := true; waiting; {
		select {
		case err = <-got:
			waiting = false
		case <-t.wake:
			if t.nobody() {
				left = true
				cancel()
			}
		case <-tick:
			t.look()
			if h, found, perr := t.c.Place.Peek(actx, t.ws); !told && t.since(asked) > 2*t.times.Poll && perr == nil && found && h.Held {
				told = true
				t.c.Note(fmt.Sprintf("the workspace is in use from %s; what arrives or was done here waits for it, and a peer's device keeps what it sends until then (%s)", Who(h), lapse))
			}
		}
	}
	if err != nil {
		switch {
		case left, t.ctx.Err() != nil:
			return nil, nil
		case errors.Is(err, context.DeadlineExceeded):
			return nil, busy(t.ctx, t.c, t.ws, err)
		}
		return nil, err
	}
	s := &Session{c: t.c, writer: true, lease: l, file: t.nextFile(), untried: t.since(t.tried) < t.times.Try}
	s.keep()
	defer func() {
		if err != nil {
			s.Close(context.WithoutCancel(t.ctx))
		}
	}()
	if err := s.take(t.ctx, t.ws); err != nil {
		if errors.Is(err, wsstate.ErrRetired) || errors.Is(err, wsstate.ErrForeign) || errors.Is(err, stateport.ErrUnconditional) {
			return nil, t.die(err)
		}
		return nil, err
	}
	if !s.untried {
		t.tried = t.c.Timers.Mono()
	}
	if s.state.Blob.Name != t.blob || t.broken {
		if err := t.adopt(t.ctx, s); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (t *Turns) nextFile() string {
	t.copies++
	return fmt.Sprintf("workspace-%d.spo", t.copies)
}

// admit begins a batch with everybody who waits.
func (t *Turns) admit() *batch {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := &batch{began: t.c.Timers.Mono(), done: make(chan struct{})}
	t.batch, t.open, t.last = b, true, b.began
	for _, a := range t.waiting {
		a.b = b
		t.users++
		close(a.ready)
	}
	t.waiting = nil
	return b
}

// gather returns when the batch is complete and nobody writes any more.
func (t *Turns) gather(b *batch) {
	step := t.c.Timers.NewTicker(max(t.times.Quiet/4, time.Millisecond))
	defer step.Stop()
	for {
		t.mu.Lock()
		now := t.c.Timers.Mono()
		if t.users == 0 && now.Sub(t.last) >= t.times.Quiet || now.Sub(b.began) >= t.times.Batch || b.changes >= t.times.Most {
			t.open = false
		}
		open, users := t.open, t.users
		t.mu.Unlock()
		switch {
		case open:
			select {
			case <-step.C():
			case <-t.wake:
			}
		case users > 0:
			<-t.wake
		default:
			return
		}
	}
}

// publish makes the batch the workspace's state.
func (t *Turns) publish(s *Session) error {
	head := t.h.Head()
	err := s.Publish(context.WithoutCancel(t.ctx), head, func(ctx context.Context, dest string) error {
		got, err := t.h.Copy(ctx, dest)
		if err == nil && (got.Seq != head.Seq || !bytes.Equal(got.MAC, head.MAC)) {
			err = errors.New("the working copy moved on while it was copied")
		}
		return err
	})
	if err == nil {
		t.blob = s.State().Blob.Name
	}
	return err
}

// adopt fetches the state s knows and makes the store work on it. s needs no
// lease for it.
func (t *Turns) adopt(ctx context.Context, s *Session) error {
	if err := s.fetch(ctx); err != nil {
		return err
	}
	if err := t.h.Adopt(ctx, s.Path()); err != nil {
		t.sweepFiles(t.file())
		if errors.Is(err, ErrKeysChanged) {
			return t.die(err)
		}
		return fmt.Errorf("the state another writer stored cannot be used: %w", err)
	}
	t.mu.Lock()
	t.at, t.failed = s.file, false
	t.mu.Unlock()
	t.sweepFiles(s.file)
	t.blob, t.broken = s.state.Blob.Name, false
	if err := t.c.Memory.Advance(t.ws, t.h.Head()); err != nil {
		return fmt.Errorf("this computer could not record the state it saw: %w", err)
	}
	return nil
}

// sweepFiles removes the working copies the store left (sealed files).
func (t *Turns) sweepFiles(keep string) {
	es, err := t.c.Scratch.Entries()
	if err != nil {
		return
	}
	for _, e := range es {
		if bytes.HasPrefix([]byte(e.Name), []byte("workspace")) && !bytes.HasPrefix([]byte(e.Name), []byte(keep)) {
			_ = t.c.Scratch.Remove(e.Name)
		}
	}
}

// look takes over what another writer changed, while this process is not the
// writer.
func (t *Turns) look() {
	st, tok, err := t.c.Place.Load(t.ctx)
	switch {
	case err != nil:
	case st.Workspace != t.ws:
		err = wsstate.ErrForeign
	case st.Status != wsstate.Live:
		_ = t.die(wsstate.ErrRetired)
		return
	case st.Blob.Name != t.blob || t.broken:
		s := &Session{c: t.c, state: st, token: tok, file: t.nextFile()}
		err = t.adopt(t.ctx, s)
	}
	if err != nil {
		if errors.Is(err, stateport.ErrBlobGone) || t.ctx.Err() != nil { // replaced between the two reads: the next look sees it
			return
		}
		if t.since(t.noted) >= time.Minute {
			t.noted = t.c.Timers.Mono()
			t.c.Note("the workspace's state could not be looked at; if that stays so, nothing is sent until it can be: " + err.Error())
		}
		return
	}
	t.mu.Lock()
	t.checked = t.c.Timers.Mono()
	t.mu.Unlock()
}

func (t *Turns) file() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.at
}

// Path is the working copy the store is at.
func (t *Turns) Path() string { return t.c.Scratch.Path(t.file()) }
