package layoutport

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

// WorkspaceTaker unlocks a workspace file and takes what an export of it needs,
// from one verified private copy of the file and with one presentation of the
// credential: the factors when factors is not nil, else the passphrase, which stays
// the caller's to destroy.
type WorkspaceTaker interface {
	TakeWorkspace(ctx context.Context, file string, passphrase *ports.Secret, factors *custodyport.FactorOpen) (TakenWorkspace, error)
}

// TakenWorkspace is the caller's: Sealer holds keys until it is closed.
type TakenWorkspace struct {
	Snapshot Snapshot
	// Refs has one entry per record of the snapshot, in the same order.
	Refs   []RecordRef
	Sealer ObjectSealer
	// Notices are what verifying the workspace reported.
	Notices []string
	// CheckpointKey is the checkpoint key record as stored, nil when the workspace
	// has none.
	CheckpointKey []byte
}
