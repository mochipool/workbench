package mail

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// Inbox is what the operator does with the entries of the inbox. Each is one
// transaction, and an id that fits no entry, or several, changes nothing.
type Inbox struct{ Store ports.NamedStore }

// MarkRead is MarkRead in a transaction of its own.
func (x Inbox) MarkRead(ctx context.Context, prefix string, read bool) (e mail.Entry, err error) {
	err = x.Store.Update(ctx, func(w ports.NamedWriter) (err error) {
		e, err = MarkRead(w, prefix, read)
		return err
	})
	return e, err
}

// Delete removes all of the entries or none. bad is the place in prefixes of the one
// that could not be removed, -1 when the error is of none of them.
func (x Inbox) Delete(ctx context.Context, prefixes []string) (bad int, err error) {
	bad = -1
	err = x.Store.Update(ctx, func(w ports.NamedWriter) error {
		for i, p := range prefixes {
			if _, err := Delete(w, p); err != nil {
				bad = i
				return err
			}
		}
		return nil
	})
	return bad, err
}
