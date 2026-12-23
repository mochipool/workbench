package cheapkdf_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/sqlitestore"
	"github.com/mochipool/workbench/spo/internal/platform/seal"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/test/cheapkdf"
	"github.com/mochipool/workbench/spo/test/cheapkdf/floor"
)

// A linkname to a variable that was renamed links without an error and changes
// nothing, so the effect is checked on a real store.
func TestNewSlotsAreCheapAndOpen(t *testing.T) {
	newSlotHas(t, floor.Cheap())
}

// The floor of the released program comes back for a test that asks for it: new
// slots cost it, and a cheap workspace is refused.
func TestProductionPutsTheRealFloorBack(t *testing.T) {
	cheap := newSlotHas(t, floor.Cheap())
	t.Run("real", func(t *testing.T) {
		cheapkdf.Production(t)
		newSlotHas(t, seal.MinKDF())
		s, err := sqlitestore.Open(cheap, pass(t))
		if err == nil {
			s.Close()
			t.Fatal("a slot below the floor was opened")
		}
		if !errors.Is(err, sqlitestore.ErrWrongCredential) || !strings.Contains(err.Error(), "outside the accepted range") {
			t.Errorf("the refusal does not name the parameters: %v", err)
		}
	})
	s, err := sqlitestore.Open(cheap, pass(t))
	if err != nil {
		t.Fatalf("the cheap floor is not back: %v", err)
	}
	s.Close()
}

func pass(t *testing.T) *secret.Buffer {
	b := secret.Take([]byte("correct horse battery staple"))
	t.Cleanup(b.Destroy)
	return b
}

// newSlotHas creates a workspace, checks what its passphrase slot costs and
// returns its path.
func newSlotHas(t *testing.T, want seal.KDFParams) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "workspace.spo")
	rk, err := sqlitestore.Init(path, pass(t))
	if err != nil {
		t.Fatal(err)
	}
	rk.Destroy()
	s, err := sqlitestore.Open(path, pass(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	slots, err := s.Slots(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, sl := range slots {
		if sl.Kind == "passphrase" {
			n++
			if sl.KDF != want {
				t.Errorf("a new passphrase slot has %+v, want %+v", sl.KDF, want)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d passphrase slots in %+v", n, slots)
	}
	return path
}
