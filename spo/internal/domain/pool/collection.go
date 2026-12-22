package pool

import "github.com/mochipool/workbench/spo/internal/domain/signing"

// The names under which this package held the signing session before it became an
// aggregate of its own (domain/signing). New code uses signing's.
type (
	RegistrationType = signing.Type
	CollectionState  = signing.State
	Collection       = signing.Session
	Slot             = signing.Slot
	Fill             = signing.Fill
	Collected        = signing.Collected
)

// The same, for the values.
const (
	PoolRegistration   = signing.PoolRegistration
	PoolReRegistration = signing.PoolReRegistration
	GenericTransaction = signing.GenericTransaction

	CollectionAbsent         = signing.Absent
	CollectionOpenIncomplete = signing.OpenIncomplete
	CollectionOpenComplete   = signing.OpenComplete
	CollectionExpired        = signing.Expired
	CollectionSubmitted      = signing.Submitted
	CollectionDiscarded      = signing.Discarded
)

// And for the refusals.
var (
	ErrCollectionNotOpen = signing.ErrNotOpen
	ErrUnknownSlot       = signing.ErrUnknownSlot
	ErrSlotFilled        = signing.ErrSlotFilled
	ErrVersionConflict   = signing.ErrVersionConflict
	ErrBadCollection     = signing.ErrMalformed
	ErrByFileOnly        = signing.ErrByFileOnly
)
