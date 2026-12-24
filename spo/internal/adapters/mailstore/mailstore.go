// Package mailstore implements mailport.Outboxes over a record of the store: one
// JSON value of kind MultisigOutbox and name "all", because the store port has no
// listing and one blob commits atomically with what caused the change. The record has
// the name of the versions that kept the outbox elsewhere.
//
// Its form has a version of its own. The first was the bare list of the items, which
// named their collection, slot, cold key and rotation (old.go); such a record is read
// as it is and written in the new form at the next save. The second is an object with
// the version and the items. An older program expects a list, so it refuses the object
// as corrupt and never reads an item without the rules of its way.
package mailstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/mailport"
)

var outboxRef = ports.NamedRef{Name: "all", Kind: ports.MultisigOutbox}

// version is the form that is written. It rises with every change that an earlier
// program must not read past: a field that says where an envelope may go, or that it is
// done.
const version = 2

// ErrNewer: the record has a form that this program does not know.
var ErrNewer = errors.New("the outbox of this workspace was written by a newer version of spo: use that version on this computer too")

type record struct {
	Version int            `json:"version"`
	Items   []mail.OutItem `json:"items"`
}

// Outboxes is the outbox over the store's record. It has no state of its own.
type Outboxes struct{}

var _ mailport.Outboxes = Outboxes{}

// Load implements mailport.Outboxes.
//
// spec: SPO-Xmail-INV-870
func (Outboxes) Load(r ports.NamedReader) (*mail.Outbox, error) {
	b, err := r.Get(outboxRef)
	if errors.Is(err, ports.ErrNotFound) {
		return mail.RestoreOutbox(nil), nil
	}
	if err != nil {
		return nil, err
	}
	items, err := decode(b)
	if errors.Is(err, ErrNewer) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("the %s record is corrupt: %w", outboxRef.Kind, err)
	}
	return mail.RestoreOutbox(items), nil
}

func decode(b []byte) ([]mail.OutItem, error) {
	if !bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("{")) {
		return decodeOld(b)
	}
	// The version first: what a newer form means by the rest is not guessed at.
	var v struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	switch {
	case v.Version > version:
		return nil, fmt.Errorf("%w (form %d, this program knows %d)", ErrNewer, v.Version, version)
	case v.Version < version:
		return nil, fmt.Errorf("an object of form %d", v.Version)
	}
	var rec record
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, err
	}
	return rec.Items, nil
}

// Save implements mailport.Outboxes.
func (Outboxes) Save(w ports.NamedWriter, b *mail.Outbox) error {
	raw, err := json.Marshal(record{Version: version, Items: b.Items()})
	if err != nil {
		return err
	}
	return w.Put(outboxRef, raw)
}
