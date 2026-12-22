package sqlitestore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/labels"
)

// turnLog is a Turns that keeps what it was told.
type turnLog struct {
	begin, end error
	turns      []bool
	open       int
}

func (l *turnLog) Begin(context.Context) (func(bool, error) error, error) {
	if l.begin != nil {
		return nil, l.begin
	}
	l.open++
	return func(committed bool, err error) error {
		l.open--
		l.turns = append(l.turns, committed)
		return errors.Join(err, l.end)
	}, nil
}

func hasNote(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var ok bool
	if err := labels.Named(s).View(ctx, func(r ports.NamedReader) error {
		var err error
		ok, err = r.Exists(ports.NamedRef{Name: name, Kind: ports.AddrVKey})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return ok
}

// A handle that shares its workspace writes in turns only: Update is one, a write
// that is not one changes nothing, and what the end of a turn says is the result.
//
// spec: SPO-Xstate-INV-010
func TestASharedHandleWritesInTurnsOnly(t *testing.T) {
	s0, path := newStore(t)
	s0.Close()
	p := &published{t: t, dir: t.TempDir()}
	s := openPublishing(t, path, p)
	l := &turnLog{}
	if err := s.TakeTurns(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := putNote(s, "alice"); err != nil || len(l.turns) != 1 || !l.turns[0] || l.open != 0 || len(p.heads) != 0 {
		t.Fatalf("%v, turns %v, open %d, published %v", err, l.turns, l.open, p.heads)
	}
	no := errors.New("changed my mind")
	if err := s.Update(ctx, func(ports.Writer) error { return no }); !errors.Is(err, no) || len(l.turns) != 2 || l.turns[1] {
		t.Fatalf("%v, turns %v", err, l.turns)
	}
	was := headOf(s)
	np := pw()
	defer np.Destroy()
	if _, err := s.Rekey(ctx, []Credential{PassphraseCredential(np)}); !errors.Is(err, ErrNoTurn) || !headOf(s).equal(was) {
		t.Fatalf("a rekey of a shared handle: %v", err)
	}
	l.begin = errors.New("held elsewhere")
	if err := putNote(s, "bob"); !errors.Is(err, l.begin) || hasNote(t, s, "bob") {
		t.Fatalf("a write without a turn: %v", err)
	}
	l.begin, l.end = nil, errors.New("not stored")
	if err := putNote(s, "carol"); !errors.Is(err, l.end) {
		t.Fatalf("a commit that was not stored succeeded: %v", err)
	}
	func() { // a panic ends the turn too
		defer func() { recover() }()
		s.Update(ctx, func(ports.Writer) error { panic("bug") })
	}()
	if l.open != 0 || l.turns[len(l.turns)-1] {
		t.Fatalf("a turn was left open: %+v", l)
	}
}

// Adopt changes over to a newer state of the same workspace, opened with the key the
// handle has; anything else leaves the handle as it was. A suspended handle does
// nothing until then.
//
// spec: SPO-Xstate-INV-010, SPO-Xstate-SEC-001
func TestAdoptTakesOnlyAStateOfTheSameWorkspace(t *testing.T) {
	s0, path := newStore(t)
	s0.Close()
	copyOf := func(from string) string {
		p := filepath.Join(t.TempDir(), "ws.db")
		copyFile(t, from, p)
		return p
	}
	newer, rekeyed := copyOf(path), copyOf(path)
	w := openAt(t, newer)
	if err := putNote(w, "elsewhere"); err != nil {
		t.Fatal(err)
	}
	head := headOf(w)
	w.Close()
	s := openAt(t, path)
	if err := s.Adopt(ctx, newer); err == nil {
		t.Fatal("a handle of its own changed its file")
	}
	if err := s.TakeTurns(ctx, &turnLog{}); err != nil {
		t.Fatal(err)
	}
	why := errors.New("this copy is ahead of the workspace")
	s.Suspend(why)
	if err := putNote(s, "x"); !errors.Is(err, why) || !errors.Is(err, ErrNotPublished) {
		t.Fatalf("a write on a suspended handle: %v", err)
	}
	if err := s.View(ctx, func(ports.Reader) error { return nil }); !errors.Is(err, why) {
		t.Fatalf("a read on a suspended handle: %v", err)
	}
	if err := s.Adopt(ctx, newer); err != nil {
		t.Fatal(err)
	}
	if !headOf(s).equal(head) || !hasNote(t, s, "elsewhere") {
		t.Fatalf("the head is %v, not %v", headOf(s), head)
	}
	if err := putNote(s, "here"); err != nil {
		t.Fatal(err)
	}
	head = headOf(s)

	r := openAt(t, rekeyed)
	np := pw()
	defer np.Destroy()
	rk, err := r.Rekey(ctx, []Credential{PassphraseCredential(np)})
	if err != nil {
		t.Fatal(err)
	}
	owned(rk).Destroy()
	r.Close()
	if err := s.Adopt(ctx, rekeyed); !errors.Is(err, ErrStaleHandle) {
		t.Fatalf("a rekeyed state: %v", err)
	}
	other := filepath.Join(t.TempDir(), "other.db")
	p := pw()
	defer p.Destroy()
	ork, err := Init(other, p)
	if err != nil {
		t.Fatal(err)
	}
	owned(ork).Destroy()
	if err := s.Adopt(ctx, other); err == nil {
		t.Fatal("another workspace was adopted")
	}
	damaged := copyOf(newer)
	if _, err := rawDB(t, damaged).Exec(`UPDATE audit SET mac = zeroblob(32)`); err != nil {
		t.Fatal(err)
	}
	if err := s.Adopt(ctx, damaged); err == nil {
		t.Fatal("a state that does not verify was adopted")
	}
	if !headOf(s).equal(head) || !hasNote(t, s, "here") {
		t.Fatal("a refused state changed the handle")
	}
	if err := putNote(s, "still"); err != nil {
		t.Fatal(err)
	}
}
