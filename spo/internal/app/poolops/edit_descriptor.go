package poolops

import (
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// ErrDescriptorExists: the pool has a descriptor, which a new one would replace.
var ErrDescriptorExists = errors.New("the pool descriptor already exists; nothing was written")

// FieldEdit is one operator field and its new value as typed.
type FieldEdit struct{ Field, Value string }

// NewDescriptor writes the descriptor of a new pool: the template with the
// operator's values in it.
type NewDescriptor struct{ Store ports.NamedStore }

// Run stores the descriptor and returns it. It never replaces one.
//
// spec: SPO-05a-IF-003
func (uc NewDescriptor) Run(ctx context.Context, name string, edits []FieldEdit) (*pool.Descriptor, error) {
	d := pool.NewDescriptor(name)
	if err := applyEdits(d, edits); err != nil {
		return nil, err
	}
	ref := ports.NamedRef{Name: name, Kind: ports.PoolDescriptor}
	return d, uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		if ok, err := w.Exists(ref); err != nil {
			return err
		} else if ok {
			return fmt.Errorf("%w: %s", ErrDescriptorExists, name)
		}
		return w.Put(ref, d.Render())
	})
}

// EditDescriptor changes operator fields of a pool's descriptor: all of the
// edits or none.
type EditDescriptor struct{ Store ports.NamedStore }

// Run returns the descriptor as stored.
//
// spec: SPO-Xparty-INV-403
func (uc EditDescriptor) Run(ctx context.Context, name string, edits []FieldEdit) (*pool.Descriptor, error) {
	var d *pool.Descriptor
	err := uc.Store.Update(ctx, func(w ports.NamedWriter) (err error) {
		if d, err = readDescriptor(w, name); err != nil {
			return err
		}
		if err := applyEdits(d, edits); err != nil {
			return err
		}
		return w.Put(ports.NamedRef{Name: name, Kind: ports.PoolDescriptor}, d.Render())
	})
	return d, err
}

func applyEdits(d *pool.Descriptor, edits []FieldEdit) error {
	for _, e := range edits {
		if err := d.Edit(e.Field, e.Value); err != nil {
			return err
		}
	}
	return d.CheckEdited()
}
