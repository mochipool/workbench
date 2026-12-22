package backupsink

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/domain/sshsig"
)

// PairFiles reads a backup file and the checkpoint beside it.
type PairFiles struct {
	// Checkpoint is the checkpoint object, of at most checkpoint.MaxObjectSize bytes.
	Checkpoint func() ([]byte, error)
	// Hash is the SHA-256 and size of the backup file. It parses nothing.
	Hash func() (sum []byte, size uint64, err error)
	// Facts is what the backup file says of itself. It parses the file.
	Facts func() (Facts, error)
}

// VerifyPair verifies a backup file by its checkpoint and a long-lived pin. It needs
// no credential and opens no workspace.
type VerifyPair struct {
	Files PairFiles
	// Backup and Checkpoint are the names of the files in what an error says.
	Backup, Checkpoint string
}

// Run checks in this order: the signature by the pinned key, the workspace and the
// minimum sequence of the pin, the hash and size of the file, and what the file says
// of itself. So nothing of the file is parsed before it is the one the key signed.
//
// spec: SPO-Xbackup-OUT-016
func (uc VerifyPair) Run(pin checkpoint.LongPin) (st checkpoint.Statement, res sshsig.Result, err error) {
	fail := func(err error) (checkpoint.Statement, sshsig.Result, error) {
		return checkpoint.Statement{}, sshsig.Result{}, err
	}
	obj, err := uc.Files.Checkpoint()
	if err != nil {
		return fail(err)
	}
	signed, err := checkpoint.ParseObject(obj)
	if err != nil {
		return fail(fmt.Errorf("%s is not a checkpoint: %w", uc.Checkpoint, err))
	}
	if st, res, err = signed.Verify(pin.KeyHash); err != nil {
		return fail(fmt.Errorf("the checkpoint does not verify against the pinned key: %w", err))
	}
	if !bytes.Equal(st.WorkspaceID, pin.WorkspaceID) {
		return fail(errors.New("the checkpoint names another workspace than the pin"))
	}
	if pin.HasMin && st.Seq < pin.MinSeq {
		return fail(fmt.Errorf("the checkpoint's sequence %d is below the pin's minimum %d", st.Seq, pin.MinSeq))
	}
	sum, size, err := uc.Files.Hash()
	if err != nil {
		return fail(err)
	}
	if !bytes.Equal(sum, st.SHA256) || size != st.Size {
		return fail(fmt.Errorf("%s does not match its checkpoint: the file's SHA-256 is not the one in the checkpoint, or its size is not", uc.Backup))
	}
	facts, err := uc.Files.Facts()
	if err != nil {
		return fail(err)
	}
	facts.SHA256, facts.Size = sum, size
	if err := VerifyFile(st, facts); err != nil {
		return fail(fmt.Errorf("%s does not match its checkpoint: %w", uc.Backup, err))
	}
	return st, res, nil
}

// SignedState is a checkpoint that is kept beside a state.
type SignedState struct {
	Head    Head
	KeyHash []byte
}

// SignState signs the state of a workspace that is kept elsewhere and stores the
// checkpoint beside it.
type SignState struct {
	Signing Signing
	// Last is the checkpoint that is there, nil for none.
	Last *SignedState
	// Facts is what is known of the sealed copy that the state is.
	Facts func() (Facts, error)
	Store func(ctx context.Context, object []byte) error
}

// Run reports already when the checkpoint there is of this head and by this key: then
// nothing is read, signed or stored, and no touch is asked for.
//
// spec: SPO-Xstate-IF-006
func (uc SignState) Run(ctx context.Context, head Head) (already bool, err error) {
	if l := uc.Last; l != nil && l.Head.Seq == head.Seq && bytes.Equal(l.Head.MAC, head.MAC) && bytes.Equal(l.KeyHash, uc.Signing.Record.Hash()) {
		return true, nil
	}
	facts, err := uc.Facts()
	if err != nil {
		return false, err
	}
	signed, err := uc.Signing.SignFacts(ctx, facts)
	if err != nil {
		return false, fmt.Errorf("the checkpoint was not signed, and nothing was stored: %w", err)
	}
	return false, uc.Store(ctx, signed.EncodeObject())
}
