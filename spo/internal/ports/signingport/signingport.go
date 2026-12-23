// Package signingport is the repository of signing sessions, as a use case sees it. It
// is bound to one store transaction, so that what a session decides and what goes with
// it (a request, an event, a certificate that is used up) are written together.
package signingport

import (
	"errors"

	"github.com/mochipool/workbench/spo/internal/domain/signing"
)

// ErrNone: no session is stored there.
var ErrNone = errors.New("there is no witness collection there")

// Record is a session as it is stored. About is what is kept to send the transaction
// later; a pool's registration has none, because the pool's descriptor holds it.
type Record struct {
	Session signing.Session
	About   *signing.Collected
}

// Reader reads sessions.
type Reader interface {
	// Load reads the session under ref, its body hash computed from the stored body.
	// Without one it is ErrNone.
	Load(ref signing.Ref) (Record, error)
}

// Repository reads and writes them.
type Repository interface {
	Reader
	// Save stores the record in the place of the one whose version is from; 0 opens a
	// new session where there is none. A session that another writer changed, opened or
	// ended since is signing.ErrVersionConflict, also when the one there now has the same
	// version, and nothing is written.
	Save(ref signing.Ref, rec Record, from uint64) error
	// Clear removes the session, which has ended. Without one it does nothing.
	Clear(ref signing.Ref) error
}
