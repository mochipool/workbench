package sqlitestore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/labels"
)

// published is a publisher that keeps what it was given.
type published struct {
	t     *testing.T
	dir   string
	heads []Head
	fail  error
}

func (p *published) publish(ctx context.Context, h Head, copyTo func(context.Context, string) error) error {
	if p.fail != nil {
		return p.fail
	}
	if err := copyTo(ctx, filepath.Join(p.dir, "copy-"+h.String()[4:10])); err != nil {
		return err
	}
	p.heads = append(p.heads, h)
	return nil
}

func putNote(s *Store, name string) error {
	return labels.Named(s).Update(ctx, func(w ports.NamedWriter) error {
		return w.Put(ports.NamedRef{Name: name, Kind: ports.AddrVKey}, envKey("PaymentVerificationKeyShelley_ed25519", name))
	})
}

func openPublishing(t *testing.T, path string, p *published) *Store {
	t.Helper()
	rk := recovery() // a rekey needs the recovery credential presented
	defer rk.Destroy()
	s, err := OpenWithRecoveryOptions(path, rk, OpenOptions{Publish: p.publish})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// Every commit is handed to the publisher before the operation succeeds, as a
// sealed copy that verifies and ends at the head it was told; a rekey and a
// read are no exception and no exaggeration.
//
// spec: SPO-Xstate-INV-001, SPO-Xstate-INV-007
func TestEveryCommitIsPublishedBeforeItSucceeds(t *testing.T) {
	s0, path := newStore(t)
	s0.Close()
	p := &published{t: t, dir: t.TempDir()}
	s := openPublishing(t, path, p)
	if len(p.heads) != 0 {
		t.Fatalf("an open published %v", p.heads)
	}
	if err := putNote(s, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.View(ctx, func(ports.Reader) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(p.heads) != 1 || !p.heads[0].equal(headOf(s)) {
		t.Fatalf("published %v, the head is %v", p.heads, headOf(s))
	}
	np := pw()
	defer np.Destroy()
	key, err := s.Rekey(ctx, []Credential{PassphraseCredential(np)})
	if err != nil {
		t.Fatal(err)
	}
	key.Destroy()
	if len(p.heads) != 2 {
		t.Fatalf("a rekey published %v", p.heads)
	}
	ents, _ := os.ReadDir(p.dir)
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(p.dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("alice")) || bytes.Contains(b, []byte("PaymentVerificationKey")) {
			t.Fatalf("%s shows a name or a payload", e.Name())
		}
		pass := pw()
		if err := VerifyFile(filepath.Join(p.dir, e.Name()), pass); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		pass.Destroy()
	}
}

func headOf(s *Store) Head { q, m := s.Head(); return Head{Seq: q, MAC: m} }

// A commit the publisher does not confirm is not a success, and the handle does
// nothing more: neither a write that would build on it nor a read that would
// show it. The remembered head stays. An unknown outcome is said to be one, and
// a rekey then returns the key that may be the valid one.
//
// spec: SPO-Xstate-INV-007
func TestAnUnpublishedCommitEndsTheHandle(t *testing.T) {
	refused := errors.New("the lease is gone")
	for name, tc := range map[string]struct {
		fail error
		want error
	}{
		"refused": {refused, ErrNotPublished},
		"unknown": {ErrOutcomeUnknown, ErrOutcomeUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			s0, path := newStore(t)
			s0.Close()
			_, before, _, err := ReadHeadRecord(path)
			if err != nil {
				t.Fatal(err)
			}
			p := &published{t: t, dir: t.TempDir(), fail: tc.fail}
			s := openPublishing(t, path, p)
			np := pw()
			defer np.Destroy()
			key, err := s.Rekey(ctx, []Credential{PassphraseCredential(np)})
			if !errors.Is(err, tc.want) || (key != nil) != (name == "unknown") {
				t.Fatalf("Rekey: key %v, %v", key != nil, err)
			}
			key.Destroy()
			p.fail = nil
			if err := putNote(s, "bob"); !errors.Is(err, tc.want) {
				t.Fatalf("a write after it: %v", err)
			}
			if err := s.View(ctx, func(ports.Reader) error { return nil }); !errors.Is(err, tc.want) {
				t.Fatalf("a read after it: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if len(p.heads) != 0 {
				t.Fatalf("something was published: %v", p.heads)
			}
			if _, h, _, err := ReadHeadRecord(path); err != nil || !h.equal(before) {
				t.Fatalf("the head record moved to %v (%v)", h, err)
			}
		})
	}
}

// ReadOnly changes no byte of the file or its head record and refuses writes.
//
// spec: SPO-Xstate-IF-005
func TestAReadOnlyOpenChangesNothing(t *testing.T) {
	s0, path := newStore(t)
	s0.Close()
	before, _ := os.ReadFile(path)
	pass := pw()
	defer pass.Destroy()
	s, err := OpenWithOptions(path, pass, OpenOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := putNote(s, "alice"); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("a write: %v", err)
	}
	// a backup only reads the workspace, and leaves the handle read-only
	dest := filepath.Join(t.TempDir(), "b.spo")
	if err := s.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	if err := VerifyFile(dest, pass); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE meta SET cleanup_pending = 1`); err == nil {
		t.Fatal("the connection can write after a backup")
	}
	s.Close()
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("the file changed")
	}
}

// Retire puts the file aside only in the state it was copied in and only while
// nobody has it open; the retired file still opens.
//
// spec: SPO-Xstate-INV-008
func TestRetireRefusesAnOpenOrChangedWorkspace(t *testing.T) {
	s, path := newStore(t)
	ws, h := s.ws, headOf(s)
	dest := path + ".moved"
	if err := Retire(path, dest, ws, h); !errors.Is(err, ErrLocked) {
		t.Fatalf("while open: %v", err)
	}
	if err := putNote(s, "alice"); err != nil {
		t.Fatal(err)
	}
	now := headOf(s)
	s.Close()
	if err := Retire(path, dest, ws, h); !errors.Is(err, ErrMovedOn) {
		t.Fatalf("after a change: %v", err)
	}
	if err := os.WriteFile(dest, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Retire(path, dest, ws, now); !errors.Is(err, ErrExists) {
		t.Fatalf("onto a file: %v", err)
	}
	os.Remove(dest)
	if err := Retire(path, dest, ws, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the file is still there")
	}
	pass := pw()
	defer pass.Destroy()
	r, err := Open(dest, pass)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
}
