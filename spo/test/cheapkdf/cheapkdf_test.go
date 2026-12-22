package cheapkdf_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/sqlitestore"
	"github.com/mochipool/workbench/spo/internal/platform/seal"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	_ "github.com/mochipool/workbench/spo/test/cheapkdf"
)

// A linkname to a variable that was renamed links without an error and changes
// nothing, so the effect is checked on a real store.
func TestNewSlotsUseTheWeakestAcceptedParameters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workspace.spo")
	pass := func() *secret.Buffer { return secret.Take([]byte("correct horse battery staple")) }
	rk, err := sqlitestore.Init(path, pass())
	if err != nil {
		t.Fatal(err)
	}
	rk.Destroy()
	s, err := sqlitestore.Open(path, pass())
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
			if sl.KDF != seal.MinKDF() {
				t.Errorf("a new passphrase slot has %+v, want %+v", sl.KDF, seal.MinKDF())
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d passphrase slots in %+v", n, slots)
	}
}
