package checkpointkey

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/test/plainstore"
)

// otherWriter is a store that another holder of the workspace writes to right
// before a transaction of this command.
type otherWriter struct {
	ports.NamedStore
	before func()
}

func (s *otherWriter) Update(ctx context.Context, f func(ports.NamedWriter) error) error {
	if g := s.before; g != nil {
		s.before = nil
		g()
	}
	return s.NamedStore.Update(ctx, f)
}

func storeRig(t *testing.T, policy string) (*rig, *otherWriter, StoreRecords) {
	t.Helper()
	st, err := plainstore.OpenTestnet(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r, w := newRig(t, policy), &otherWriter{NamedStore: st}
	r.env.Records = StoreRecords{w}
	return r, w, StoreRecords{st}
}

func (r *rig) must(rec checkpoint.KeyRecord, _ bool, err error) *checkpoint.KeyRecord {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
	return &rec
}

// A key that another writer enrols, replaces or removes between this command's
// look and its write is not overwritten: what was authorised (nothing, for a
// first key; the recovery credential or the old key's signature, for another)
// was for the key that was there before.
//
// spec: SPO-Xbackup-INV-800
func TestAKeyThatChangesBetweenLookAndWriteIsKept(t *testing.T) {
	ctx := context.Background()
	for _, pol := range []string{"standard", "hardware", "strict"} {
		t.Run(pol, func(t *testing.T) {
			// the key the other writer stores
			other := newRig(t, pol)
			theirs := other.must(other.enrol("/dev/c", nil))
			is := func(recs StoreRecords, want *checkpoint.KeyRecord) {
				t.Helper()
				if got, err := recs.Load(ctx); err != nil || !same(got, want) {
					t.Fatalf("the store holds %v (%v), want %v", got, err, want)
				}
			}
			swap := func(recs StoreRecords, old, next *checkpoint.KeyRecord) func() {
				return func() {
					if err := recs.Replace(ctx, old, next); err != nil {
						t.Fatal(err)
					}
				}
			}

			// a first enrolment, which proves nothing, meets a key that is there now
			r, w, recs := storeRig(t, pol)
			w.before = swap(recs, nil, theirs)
			if _, _, err := r.enrol("/dev/b", nil); !errors.Is(err, ErrKeyChanged) || r.recovery != 0 {
				t.Fatalf("a first enrolment: %v", err)
			}
			is(recs, theirs)

			// a replacement and a removal, authorised for a key that is no longer the one
			r, w, recs = storeRig(t, pol)
			mine := r.must(r.enrol("/dev/b", nil))
			w.before = swap(recs, mine, theirs)
			if _, _, err := r.enrol("/dev/c", r.oldKey("/dev/b")); !errors.Is(err, ErrKeyChanged) {
				t.Fatalf("a replacement: %v", err)
			}
			is(recs, theirs)
			swap(recs, theirs, mine)()
			w.before = swap(recs, mine, theirs)
			if err := Remove(ctx, r.env, r.oldKey("/dev/b")); !errors.Is(err, ErrKeyChanged) {
				t.Fatalf("a removal: %v", err)
			}
			is(recs, theirs)

			// the key was removed meanwhile: a replacement does not bring one back
			swap(recs, theirs, mine)()
			w.before = swap(recs, mine, nil)
			if _, _, err := r.enrol("/dev/c", r.oldKey("/dev/b")); !errors.Is(err, ErrKeyChanged) {
				t.Fatalf("a replacement of a removed key: %v", err)
			}
			is(recs, nil)

			// and without another writer all of it works on the store
			mine = r.must(r.enrol("/dev/b", nil))
			is(recs, mine)
			if err := Remove(ctx, r.env, r.oldKey("/dev/b")); err != nil {
				t.Fatal(err)
			}
			is(recs, nil)
		})
	}
}

func TestADamagedRecordIsAnError(t *testing.T) {
	_, _, recs := storeRig(t, "standard")
	if err := recs.Store.Update(context.Background(), func(w ports.NamedWriter) error { return w.Put(recordRef, []byte("x")) }); err != nil {
		t.Fatal(err)
	}
	if _, err := recs.Load(context.Background()); err == nil {
		t.Error("read")
	}
	if err := recs.Replace(context.Background(), nil, nil); err == nil || errors.Is(err, ErrKeyChanged) {
		t.Errorf("%v", err)
	}
}
