package checkpointkey

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/ports"
)

var recordRef = ports.NamedRef{Name: "checkpoint", Kind: ports.CheckpointKey}

// StoreRecords keeps the one record in the workspace's store.
type StoreRecords struct{ Store ports.NamedStore }

func read(r ports.NamedReader) (*checkpoint.KeyRecord, error) {
	b, err := r.Get(recordRef)
	if errors.Is(err, ports.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k, err := checkpoint.ParseKeyRecord(b)
	if err != nil {
		return nil, fmt.Errorf("the checkpoint key record of this workspace is damaged: %w", err)
	}
	return &k, nil
}

// Load implements Records.
func (s StoreRecords) Load(ctx context.Context) (rec *checkpoint.KeyRecord, err error) {
	err = s.Store.View(ctx, func(r ports.NamedReader) (err error) { rec, err = read(r); return err })
	return rec, err
}

// Replace implements Records.
func (s StoreRecords) Replace(ctx context.Context, old, next *checkpoint.KeyRecord) error {
	return s.Store.Update(ctx, func(w ports.NamedWriter) error {
		cur, err := read(w)
		if err != nil {
			return err
		}
		if !same(cur, old) {
			return ErrKeyChanged
		}
		if next == nil {
			return w.Delete(recordRef)
		}
		return w.Put(recordRef, next.Encode())
	})
}

func same(a, b *checkpoint.KeyRecord) bool {
	if a == nil || b == nil {
		return a == b
	}
	return bytes.Equal(a.Encode(), b.Encode())
}
