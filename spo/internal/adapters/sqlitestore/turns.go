package sqlitestore

import (
	"context"
	"errors"
	"fmt"
)

// Turns lets a handle that stays open for hours share its workspace with other
// writers. Such a handle works on a copy of a state that others may replace, so
// it writes in turns: Begin makes the copy current and gives the right to change
// it, and the end it returns makes what was committed the workspace's state.
type Turns interface {
	// Begin returns when this handle's file is the current state and nobody else
	// may change it. It is called without the handle's gate. end is called once,
	// without the gate too, with whether something was committed and the error of
	// the write; it returns the write's result: nil after a commit only when the
	// commit is part of the workspace, or when the caller asked not to wait.
	Begin(ctx context.Context) (end func(committed bool, err error) error, err error)
}

// ErrNoTurn: a write that does not take turns was tried on a handle that shares
// its workspace. Nothing was written.
var ErrNoTurn = errors.New("sqlitestore: this change needs the workspace for itself, and it is open to be shared with other writers; nothing was changed")

// TakeTurns makes every later write of this handle a turn of t, and ends
// OpenOptions.Publish: from now on t publishes. Update and the opening of a
// cold-role record take turns; every other write is ErrNoTurn.
func (s *Store) TakeTurns(ctx context.Context, t Turns) error {
	if s.ro || s.legacy || s.legacy2 {
		return errors.New("sqlitestore: a handle that writes nothing takes no turns")
	}
	release, err := s.enter(ctx)
	if err != nil {
		return err
	}
	defer release()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.turns = t
	return nil
}

// sharing is the handle's Turns, nil for a handle with a workspace of its own.
func (s *Store) sharing() Turns {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.turns
}

// inTurn runs write, which takes the gate itself, inside a turn when the handle
// takes turns.
func (s *Store) inTurn(ctx context.Context, write func() (committed bool, err error)) error {
	t := s.sharing()
	if t == nil {
		_, err := write()
		return err
	}
	end, err := t.Begin(ctx)
	if err != nil {
		return err
	}
	s.turn.Add(1)
	committed, err := false, errors.New("sqlitestore: the write did not end") // what a panic leaves
	defer func() {
		if end != nil {
			s.turn.Add(-1)
			_ = end(committed, err)
		}
	}()
	committed, err = write()
	s.turn.Add(-1)
	e := end
	end = nil
	return e(committed, err)
}

// Suspend makes every operation but Adopt and Close fail with why: the copy this
// handle works on holds something that is not part of the workspace.
func (s *Store) Suspend(why error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unpublished = fmt.Errorf("%w: %w", ErrNotPublished, why)
}

// Adopt makes the handle work on another copy of the same workspace, a newer
// state that another writer made. The copy is opened and verified as any open
// does, with the key this handle already holds, and must contain the head
// recorded beside it; only then does the handle change over, between two
// operations. On an error the handle is as it was. ErrStaleHandle: the workspace was
// rekeyed since this handle was opened, so it has to be unlocked again.
//
// spec: SPO-Xstate-INV-010
func (s *Store) Adopt(ctx context.Context, path string) error {
	if s.sharing() == nil {
		return errors.New("sqlitestore: a handle that takes no turns keeps its file")
	}
	// The gate is taken without enter's refusals: a suspended handle is what this
	// repairs.
	select {
	case s.gate <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ErrReentrant, ctx.Err())
	}
	defer func() { <-s.gate }()
	s.mu.Lock()
	dead := s.closed || s.lockLost
	s.mu.Unlock()
	if dead {
		return errors.New("sqlitestore: the handle is closed")
	}
	n, err := open(path, credential{kind: credMaster, buf: s.master}, false, OpenOptions{})
	if errors.Is(err, ErrKeyEpoch) || errors.Is(err, ErrWrongCredential) {
		return fmt.Errorf("%w (%w)", ErrStaleHandle, err)
	}
	if err != nil {
		return err
	}
	if string(n.ws) != string(s.ws) || string(n.epoch) != string(s.epoch) {
		n.Close()
		return ErrOtherWorkspace
	}
	oldDB, oldLock := s.db, s.lock
	s.db, s.lock, s.path, s.schemaV, s.known, s.policy = n.db, n.lock, n.path, n.schemaV, n.known, n.policy
	s.mu.Lock()
	s.head, s.unpublished = n.head, nil
	s.mu.Unlock()
	n.keys.Destroy()
	n.master.Destroy()
	oldDB.Close()
	if oldLock != nil {
		oldLock.Close()
	}
	return nil
}
