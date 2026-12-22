package workstate

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// A signed checkpoint beside the state (ADR 0012 stage 5, as ADR 0016 leaves it):
// the workspace's checkpoint key says "this sealed copy, which ends at this head,
// is the workspace". It is kept at the place, and every open, by whichever
// computer, refuses a state that does not contain its head. The model is
// docs/development/models/StateCheckpoints.tla; the invariants named there are
// what this file has to keep.

var (
	// ErrNotContained: the state lacks a head it must contain.
	ErrNotContained = errors.New("the location gave an older state, or one that parted from the one you know")
	// ErrBehindCheckpoint: that head is the one of the signed checkpoint.
	ErrBehindCheckpoint = errors.New("the location gave an older state than the signed checkpoint beside it, or one that parted from it")
	// ErrCheckpointDamaged: what is there is no checkpoint of this workspace.
	ErrCheckpointDamaged = errors.New("the signed checkpoint at the location is damaged or is not of this workspace")
	// ErrPin: the pin asks for a checkpoint the place does not have.
	ErrPin = errors.New("the location has no signed checkpoint that the pin accepts")
)

// Checkpoint is what a checkpoint at the place says.
type Checkpoint struct {
	checkpoint.Statement
	// Bytes is the object.
	Bytes []byte
}

func (c Checkpoint) head() stateport.Head { return stateport.Head{Seq: c.Seq, MAC: c.HeadMAC} }

// readCheckpoint checks an object by itself: canonical, of this workspace, and
// signed by the key it names. Whose key that is, only a pin or the workspace says.
func readCheckpoint(obj []byte, workspace string) (Checkpoint, error) {
	sg, err := checkpoint.ParseObject(obj)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("%w: %w", ErrCheckpointDamaged, err)
	}
	st, err := checkpoint.ParseStatement(sg.Statement)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("%w: %w", ErrCheckpointDamaged, err)
	}
	if _, _, err := sg.Verify(st.KeyHash); err != nil {
		return Checkpoint{}, fmt.Errorf("%w: %w", ErrCheckpointDamaged, err)
	}
	if hex.EncodeToString(st.WorkspaceID) != workspace {
		return Checkpoint{}, fmt.Errorf("%w: it names another workspace", ErrCheckpointDamaged)
	}
	return Checkpoint{Statement: st, Bytes: obj}, nil
}

// PeekCheckpoint reads the checkpoint of the place; nil is none.
func PeekCheckpoint(ctx context.Context, p stateport.Checkpoints, workspace string) (*Checkpoint, error) {
	obj, _, err := p.LoadCheckpoint(ctx)
	if err != nil || obj == nil {
		return nil, err
	}
	c, err := readCheckpoint(obj, workspace)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// compare refuses the working copy at path unless it contains the head the
// operator gave and the one of the checkpoint. That the copy's own audit chain is
// authentic is for the store to verify when it is unlocked: a chain that only
// claims to contain a head does not open.
//
// spec: SPO-Xstate-SEC-004, SPO-Xstate-SEC-005, SPO-Xstate-SEC-006
func (s *Session) compare(ctx context.Context, path string) error {
	if k := s.c.Known; k != nil {
		if ok, err := s.c.Files.Contains(path, *k); err != nil {
			return err
		} else if !ok {
			return fmt.Errorf("%w: it does not contain sequence %d with the MAC given", ErrNotContained, k.Seq)
		}
	}
	obj, tok, err := s.c.Place.LoadCheckpoint(ctx)
	if err != nil {
		return fmt.Errorf("the signed checkpoint at the location cannot be read, so the state cannot be compared with it: %w", err)
	}
	s.ck, s.ckToken, s.ckRefused = nil, tok, false
	if obj == nil {
		if s.c.Pin != nil {
			return fmt.Errorf("%w: there is none at all. If one was never made, make it where the workspace is open already (spo store checkpoint)", ErrPin)
		}
		return nil
	}
	err = s.accept(obj, path)
	if errors.Is(err, ErrBehindCheckpoint) {
		// The checkpoint was read after the pointer, so it may be of a state another
		// computer stored between the two. Only a pointer that names this copy even
		// now, after the checkpoint was read, is behind it. A copy's name is used once.
		now, _, lerr := s.c.Place.Load(ctx)
		if lerr != nil {
			return lerr
		}
		if now.Blob != s.state.Blob {
			return stateport.ErrBlobGone // which is what every caller tries again after
		}
	}
	if err != nil && s.c.AcceptRollback && s.c.Pin == nil {
		s.ck, s.ckRefused = nil, true
		return nil
	}
	return err
}

func (s *Session) accept(obj []byte, path string) error {
	c, err := readCheckpoint(obj, s.state.Workspace)
	if err != nil {
		return err
	}
	if p := s.c.Pin; p != nil {
		switch {
		case !bytes.Equal(p.WorkspaceID, c.WorkspaceID):
			return fmt.Errorf("%w: the pin is of another workspace", ErrPin)
		case !bytes.Equal(p.KeyHash, c.KeyHash):
			return fmt.Errorf("%w: the one there is signed by the key %x", ErrPin, c.KeyHash)
		case p.HasMin && c.Seq < p.MinSeq:
			return fmt.Errorf("%w: the one there is at sequence %d and the pin asks for %d or later", ErrPin, c.Seq, p.MinSeq)
		}
	}
	ok, err := s.c.Files.Contains(path, c.head())
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w (checkpoint at sequence %d, signed %s)", ErrBehindCheckpoint, c.Seq, c.Time.UTC().Format("2006-01-02T15:04:05Z"))
	}
	s.ck = &c
	return nil
}

// Checkpoint is the one this session's state was compared with; nil for none.
func (s *Session) Checkpoint() *Checkpoint { return s.ck }

// StoreCheckpoint puts a signed checkpoint of this session's state in place of the
// one the session was compared with, and of no other: when another computer stored
// one meanwhile, that one stays. It needs no lease, since it names a state that is
// part of the workspace whatever became of the pointer since.
//
// spec: SPO-Xstate-INV-013
func (s *Session) StoreCheckpoint(ctx context.Context, obj []byte) error {
	st := s.State()
	c, err := readCheckpoint(obj, st.Workspace)
	if err != nil {
		return err
	}
	if hex.EncodeToString(c.SHA256) != st.Blob.SHA256 || c.Size != uint64(st.Blob.Size) {
		return errors.New("the checkpoint is not of the sealed copy at the location; nothing was stored")
	}
	tok, err := s.c.Place.StoreCheckpoint(ctx, obj, s.ckToken)
	if errors.Is(err, stateport.ErrSuperseded) || errors.Is(err, stateport.ErrOutcomeUnknown) {
		// an earlier copy of this very request may have been the one that landed
		seen, t, lerr := s.c.Place.LoadCheckpoint(ctx)
		if lerr == nil && bytes.Equal(seen, obj) {
			tok, err = t, nil
		} else if errors.Is(err, stateport.ErrSuperseded) {
			return fmt.Errorf("another computer stored a checkpoint meanwhile, and that one stays; run the command again to sign the state that is there now: %w", err)
		}
	}
	if err != nil {
		return err
	}
	s.ck, s.ckToken = &c, tok
	return nil
}

// dropRefused removes the checkpoint the operator overruled with --accept-rollback:
// the state it names is not part of the workspace any more.
func (s *Session) dropRefused(ctx context.Context) {
	if !s.ckRefused {
		return
	}
	s.ckRefused = false
	if err := s.c.Place.RemoveCheckpoint(ctx); err != nil {
		s.c.Note("the signed checkpoint of the state that was given up could not be removed, so every open refuses until it is: " + err.Error())
		return
	}
	s.ckToken = ""
	s.c.Note("the signed checkpoint at the location was of a state that this one does not contain; as you accepted this state, it was removed. Sign the state again: spo store checkpoint")
}
