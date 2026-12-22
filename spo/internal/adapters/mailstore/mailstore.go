// Package mailstore implements mailport.Outboxes over a record of the store: one
// JSON list of kind MultisigOutbox and name "all", because the store port has no
// listing and one blob commits atomically with what caused the change. The record has
// the name and the form of the versions that kept the outbox elsewhere, so their
// workspaces load as they are.
package mailstore

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/mailport"
)

var outboxRef = ports.NamedRef{Name: "all", Kind: ports.MultisigOutbox}

// Outboxes is the outbox over the store's record. It has no state of its own.
type Outboxes struct{}

var _ mailport.Outboxes = Outboxes{}

// Load implements mailport.Outboxes.
func (Outboxes) Load(r ports.NamedReader) (*mail.Outbox, error) {
	b, err := r.Get(outboxRef)
	if errors.Is(err, ports.ErrNotFound) {
		return mail.RestoreOutbox(nil), nil
	}
	if err != nil {
		return nil, err
	}
	var items []mail.OutItem
	if err := json.Unmarshal(b, &items); err != nil {
		return nil, fmt.Errorf("the %s record is corrupt: %w", outboxRef.Kind, err)
	}
	return mail.RestoreOutbox(items), nil
}

// Save implements mailport.Outboxes.
func (Outboxes) Save(w ports.NamedWriter, b *mail.Outbox) error {
	raw, err := json.Marshal(b.Items())
	if err != nil {
		return err
	}
	return w.Put(outboxRef, raw)
}
