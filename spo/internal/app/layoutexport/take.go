package layoutexport

import (
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/app/backupsink"
	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
	"github.com/mochipool/workbench/spo/internal/ports/layoutport"
)

// ErrCannotTake: the build has no way to take a workspace for an export.
var ErrCannotTake = errors.New("this build cannot write a sealed layout")

// Take unlocks a workspace and makes the material of an export of it: what Input's
// Unlock returns.
type Take struct {
	Workspace layoutport.WorkspaceTaker
	// Sign gives what signs the head with the enrolled checkpoint key. It is asked
	// only when a key is enrolled; nil leaves the head unsigned.
	Sign func(*checkpoint.KeyRecord) (*backupsink.Signing, error)
}

// Run takes the workspace at file with the factors, or with the passphrase when
// factors is nil. The passphrase stays the caller's; the material is the caller's
// too, and on an error nothing of it is left open.
func (t Take) Run(ctx context.Context, file string, passphrase *ports.Secret, factors *custodyport.FactorOpen) (Material, error) {
	if t.Workspace == nil {
		return Material{}, ErrCannotTake
	}
	w, err := t.Workspace.TakeWorkspace(ctx, file, passphrase, factors)
	if err != nil {
		return Material{}, err
	}
	m := Material{Snapshot: w.Snapshot, Refs: w.Refs, Sealer: w.Sealer, Notices: w.Notices, Close: w.Sealer.Close}
	if len(w.CheckpointKey) == 0 {
		return m, nil
	}
	rec, err := checkpoint.ParseKeyRecord(w.CheckpointKey)
	if err != nil {
		m.Close()
		return Material{}, fmt.Errorf("the checkpoint key record of this workspace is damaged: %w", err)
	}
	m.KeyRecord = &rec
	if t.Sign != nil {
		if m.Signing, err = t.Sign(&rec); err != nil {
			m.Close()
			return Material{}, err
		}
	}
	return m, nil
}
