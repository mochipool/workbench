// Package mailport is what the Mail context needs of a store beside
// ports.NamedStore: the repository of its aggregate, the outbox.
package mailport

import (
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// Outboxes is the repository of the outbox. Both methods take the reader or writer
// of the caller's transaction: an envelope enters the outbox in the transaction of
// what caused it.
type Outboxes interface {
	// Load returns the whole outbox; an empty one when nothing was ever queued.
	Load(r ports.NamedReader) (*mail.Outbox, error)
	// Save writes it. It does not write what the changes add to the audit log
	// (mail.Outbox.Events): the use case does (app/mail.Outbox).
	Save(w ports.NamedWriter, b *mail.Outbox) error
}
