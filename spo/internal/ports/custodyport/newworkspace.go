package custodyport

import "time"

// WorkspaceFile is a file that making a workspace puts into the workspace directory,
// by the name the operator knows it by.
type WorkspaceFile string

const (
	// SealedFile stands for the sealed file and for what the store keeps beside it.
	SealedFile   WorkspaceFile = "workspace.spo"
	SettingsFile WorkspaceFile = "config.toml"
	// InitMarker is there from the first workspace until its rotation to a policy has
	// committed.
	InitMarker WorkspaceFile = "workspace.spo.init-pending"
)

// Unfinished is what the marker says: which workspace is not finished, the policy it was
// to have, and since when. It holds no secret.
type Unfinished struct {
	ID      string // the workspace id, in hex
	Policy  string
	Started time.Time
}

// NewWorkspaceFiles are the files of one workspace directory while a workspace is made in
// it. No method follows a link to remove what it leads to.
type NewWorkspaceFiles interface {
	// MakeDir makes the directory for its owner only; one that is there stays as it is.
	MakeDir() error
	// Has reports whether something has the name, a link that leads nowhere included.
	Has(WorkspaceFile) bool
	// Unfinished reads the id in the marker; "" when it names none or cannot be read.
	Unfinished() (id string)
	// Mark writes the marker and fails when one is there.
	Mark(Unfinished) error
	// Remove removes the files in the order given, and goes on past one that is not
	// there or cannot be removed.
	Remove(...WorkspaceFile)
}
