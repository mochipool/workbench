package workstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// ErrTwoCopies: a move ended with the workspace usable at both places, or
// without knowing. The operator decides which one stays.
var ErrTwoCopies = errors.New("the workspace may now be at both places")

// Source is where a workspace leaves from. Retire makes sure nobody opens it
// there again, and refuses if it is not in the state f any more.
type Source interface {
	Retire(ctx context.Context, f stateport.Facts) error
}

// Destination is where a workspace arrives. Install stores the sealed copy name
// of the scratch space and reads it back; it never replaces a workspace in use.
// Undo takes back what Install did.
type Destination interface {
	Check(ctx context.Context, f stateport.Facts) error
	Install(ctx context.Context, name string, f stateport.Facts) error
	Undo(ctx context.Context, f stateport.Facts) error
}

// Move takes the verified sealed copy name, whose state is f, to dst and then
// retires src. At every moment at least one complete copy exists, and only one
// is left in use: src is retired only when dst was read back, and dst is taken
// back when src cannot be retired.
func Move(ctx context.Context, name string, f stateport.Facts, src Source, dst Destination) error {
	if err := dst.Install(ctx, name, f); err != nil {
		return err
	}
	err := src.Retire(ctx, f)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, stateport.ErrOutcomeUnknown):
		return fmt.Errorf("%w: %w", ErrTwoCopies, err)
	}
	if uerr := dst.Undo(context.WithoutCancel(ctx), f); uerr != nil {
		return fmt.Errorf("%w: the old place still has it (%w), and the new copy could not be taken back: %v", ErrTwoCopies, err, uerr)
	}
	return fmt.Errorf("the workspace was not moved: %w", err)
}

// Retire implements Source for a writer's session: the state is retired under
// its claim, so a change made meanwhile by another writer prevents it.
type sessionSource struct{ s *Session }

// From is the session as a Source.
func From(s *Session) Source { return sessionSource{s} }

func (x sessionSource) Retire(ctx context.Context, _ stateport.Facts) error { return x.s.Retire(ctx) }

// At is a place as a Destination.
func At(p stateport.Place, sc ports.Scratch) Destination { return &placeDest{p: p, sc: sc} }

type placeDest struct {
	p     stateport.Place
	sc    ports.Scratch
	state wsstate.State
	token stateport.Token
}

// Check refuses, before anything is asked or sent, a workspace the place may
// not hold or a place that is taken.
func (d *placeDest) Check(ctx context.Context, f stateport.Facts) error {
	if f.Policy != "hardware" && f.Policy != "strict" {
		return ErrStandardPolicy
	}
	seen, _, err := d.p.Load(ctx)
	switch {
	case errors.Is(err, stateport.ErrNoWorkspace):
		return nil
	case err != nil:
		return err
	case seen.Workspace != f.Workspace:
		return fmt.Errorf("%w: another one; use another location", stateport.ErrExists)
	}
	_, err = seen.Arrive(seen.Blob)
	return err
}

func (d *placeDest) Install(ctx context.Context, name string, f stateport.Facts) error {
	if err := d.Check(ctx, f); err != nil {
		return err
	}
	if err := d.p.Prepare(ctx, f.Workspace); err != nil {
		return err
	}
	b, err := store(ctx, d.p, d.sc, name, f, wsstate.FirstClaim(f.Workspace))
	if err != nil {
		return err
	}
	if err := d.p.Fetch(ctx, b, io.Discard); err != nil { // compares size and hash
		return fmt.Errorf("the copy at the new location does not read back: %w", err)
	}
	seen, tok, err := d.p.Load(ctx)
	switch {
	case errors.Is(err, stateport.ErrNoWorkspace):
		if d.state, err = wsstate.First(f.Workspace, b); err == nil {
			d.token, err = d.p.Create(ctx, d.state)
		}
	case err == nil && seen.Workspace != f.Workspace:
		err = stateport.ErrExists
	case err == nil:
		if d.state, err = seen.Arrive(b); err == nil {
			if d.token, err = d.p.Replace(ctx, d.state, tok); errors.Is(err, stateport.ErrOutcomeUnknown) {
				if now, t, lerr := d.p.Load(ctx); lerr == nil && now == d.state {
					d.token, err = t, nil
				}
			}
		}
	}
	return err
}

// Undo retires what arrived. It is conditional on the state Install made: if
// somebody claimed it meanwhile, it stays.
func (d *placeDest) Undo(ctx context.Context, f stateport.Facts) error {
	next, err := d.state.Retire(wsstate.Claim{Workspace: d.state.Workspace, Writer: d.state.Writer, Generation: d.state.Generation})
	if err != nil {
		return err
	}
	_, err = d.p.Replace(ctx, next, d.token)
	return err
}

// SameState reports whether two files are at the same state of one workspace.
func SameState(a, b stateport.Facts) bool {
	return a.Workspace == b.Workspace && a.Head.Seq == b.Head.Seq && bytes.Equal(a.Head.MAC, b.Head.MAC)
}
