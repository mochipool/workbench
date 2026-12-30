package partystore

import (
	"context"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The end of a party's access is kept, and every reader of the registry sees the party
// as it stands now, whichever call it reads with.
//
// spec: SPO-Xparty-INV-404
func TestTheEndOfAccessIsKept(t *testing.T) {
	ctx := context.Background()
	now := t0
	s, reg := newMem(), Registry{Now: func() time.Time { return now }}
	p := mkParty(1, "alice")
	p.Until = t0.Add(time.Hour)
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return reg.Put(w, p) }); err != nil {
		t.Fatal(err)
	}
	state := func() (out party.State) {
		if err := s.View(ctx, func(r ports.NamedReader) error {
			a, err := reg.ByName(r, "alice")
			if err != nil {
				return err
			}
			b, err := reg.ByFingerprint(r, p.Fingerprint)
			if err != nil {
				return err
			}
			l, err := reg.List(r)
			if err != nil {
				return err
			}
			if a.State != b.State || a.State != l[0].State || !a.Until.Equal(p.Until) {
				t.Errorf("the readers differ: %+v %+v %+v", a, b, l[0])
			}
			out = a.State
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if s := state(); s != party.StateActive {
		t.Errorf("before its end: %s", s)
	}
	now = t0.Add(time.Hour)
	if s := state(); s != party.StateEnded {
		t.Errorf("at its end: %s", s)
	}
}
