// Package stateport is what the use cases ask of the place a workspace's sealed
// state is kept in. No type here names a bucket, a key, a path or an address:
// the place is chosen in the composition root and only there.
package stateport

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports/leaseport"
)

var (
	// ErrNoWorkspace: the place holds no workspace.
	ErrNoWorkspace = errors.New("there is no workspace at this location")
	// ErrExists: the place already holds a workspace.
	ErrExists = errors.New("this location already holds a workspace")
	// ErrSuperseded: the state is no longer the one the change was made to, and
	// nothing was changed.
	ErrSuperseded = errors.New("the workspace changed at its location meanwhile")
	// ErrOutcomeUnknown: a change was sent and nobody knows whether it was made.
	ErrOutcomeUnknown = errors.New("the location did not say whether the change was made")
	// ErrUnconditional: the place made a change whose condition did not hold, so it
	// cannot keep two writers apart.
	ErrUnconditional = errors.New("the location made a change it had to refuse: it does not honour conditional writes, so two writers could overwrite each other. Do not use it for a workspace; move the workspace away with: spo store move")
	// ErrBlobGone: the sealed copy does not exist (any more).
	ErrBlobGone = errors.New("the sealed copy is not at the location")
	// ErrBlobDamaged: the bytes are not the ones the state names.
	ErrBlobDamaged = errors.New("the sealed copy at the location is not the one its pointer names")
)

// Token is what a place gives with a state so that a change can be made to that
// state and no other.
type Token string

// States keeps the one current pointer of a workspace. Every change is
// conditional: nothing overwrites a state the caller was not shown.
type States interface {
	// Load returns the current state, ErrNoWorkspace when there is none.
	Load(ctx context.Context) (wsstate.State, Token, error)
	// Create stores the first state; ErrExists when there is one already.
	Create(ctx context.Context, s wsstate.State) (Token, error)
	// Replace changes the state seen with t to s. ErrSuperseded: the state is
	// another one. ErrOutcomeUnknown: the caller looks with Load.
	Replace(ctx context.Context, s wsstate.State, t Token) (Token, error)
	// Refuses sends the current state s once more under the token of an earlier
	// one. Nil is the refusal a place that keeps the promise above must give;
	// ErrUnconditional: it was made. Any other error decides nothing. The bytes are
	// those that are there, so it is harmless either way.
	Refuses(ctx context.Context, s wsstate.State, stale Token) error
}

// Copy is a sealed copy that is there: its name, and when the place says it was
// stored (zero when it does not say).
type Copy struct {
	Name string
	At   time.Time
}

// Blobs keeps the sealed copies.
type Blobs interface {
	// Put stores a copy under a name that is not taken.
	Put(ctx context.Context, b wsstate.Blob, r io.ReadSeeker) error
	// Fetch writes the copy to w and checks its size and hash against b.
	Fetch(ctx context.Context, b wsstate.Blob, w io.Writer) error
	// Names lists the copies. Remove deletes one; one that is gone is no error.
	Names(ctx context.Context) ([]Copy, error)
	Remove(ctx context.Context, name string) error
}

// Checkpoints keeps the one signed checkpoint beside the state. It is bytes here:
// what it says and who signed it is for the caller to check.
type Checkpoints interface {
	// LoadCheckpoint returns nil bytes when there is none.
	LoadCheckpoint(ctx context.Context) ([]byte, Token, error)
	// StoreCheckpoint replaces the one seen with t, or makes the first when t is "".
	// ErrSuperseded: another one is there. ErrOutcomeUnknown: the caller looks.
	StoreCheckpoint(ctx context.Context, b []byte, t Token) (Token, error)
	RemoveCheckpoint(ctx context.Context) error
}

// WriterLease is the lease of one process on one workspace. Writer is its id and
// the generation of its last confirmed write.
type WriterLease interface {
	leaseport.Lease
	Writer() (id string, generation uint64)
}

// Occupant is who holds the lease, as its record says; Held says whether it
// does. The record of a crashed holder still says held.
type Occupant struct {
	Held       bool
	ID         string
	Device     string // "" when the operator chose no label
	Generation uint64
	// Beat changes with every sign of life of the holder.
	Beat uint64
}

// Leases makes and reads the lease of the place.
type Leases interface {
	Lease(workspace, device string) (WriterLease, error)
	Peek(ctx context.Context, workspace string) (h Occupant, found bool, err error)
	// Prepare checks that the place keeps the promises of States (a conditional
	// change is refused when the condition does not hold), then writes the first,
	// released record when there is none.
	Prepare(ctx context.Context, workspace string) error
	// SessionLease and PeekSession are Lease and Peek for the place of the one
	// session of a workspace: the process that runs this identity's link to its
	// peers. It gives no right to change the state. SessionLease makes the first
	// record when there is none.
	SessionLease(ctx context.Context, workspace, device string) (WriterLease, error)
	PeekSession(ctx context.Context, workspace string) (h Occupant, found bool, err error)
}

// Place is a place that can hold a workspace's state away from this computer.
type Place interface {
	States
	Blobs
	Leases
	Checkpoints
}

// Head is the end of a workspace's audit chain: the authenticated generation
// counter of its state.
type Head struct {
	Seq uint64
	MAC []byte
}

// Facts are what a sealed file says about itself without a key.
type Facts struct {
	Workspace string // 32 lower-case hex
	Policy    string
	Head      Head
}

// Same reports whether two files are at the same state of one workspace.
func (f Facts) Same(g Facts) bool {
	return f.Workspace == g.Workspace && f.Head.Seq == g.Head.Seq && string(f.Head.MAC) == string(g.Head.MAC)
}

// SealedFiles reads and prepares sealed workspace files on this computer.
type SealedFiles interface {
	// Facts reads what the file says about itself. It refuses anything that is
	// not a sealed workspace.
	Facts(path string) (Facts, error)
	// Contains reports whether the audit chain written in the file has the head h.
	// It needs no key and verifies nothing: the store verifies the chain when it
	// opens the file, and refuses one that was made up.
	Contains(path string, h Head) (bool, error)
	// SeedHead records, beside the working copy at path, the head its state must
	// contain; an open refuses a file that does not.
	SeedHead(path, workspace string, h Head) error
}

// HeadMemory is this computer's memory of the newest state it saw at the place.
// It is the only thing that tells an old state from the current one.
type HeadMemory interface {
	Load() (workspace string, h Head, found bool, err error)
	// Advance moves the memory forward; Replace sets it whatever it says.
	Advance(workspace string, h Head) error
	Replace(workspace string, h Head) error
}
