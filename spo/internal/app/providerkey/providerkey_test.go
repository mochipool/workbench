package providerkey

import (
	"context"
	"errors"
	"maps"
	"os"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/test/leakguard"
)

func TestMain(m *testing.M) { os.Exit(leakguard.Run(m.Run)) }

// memStore keeps secrets in clear, in memory. Like the sealed store it takes the
// deletion of an absent record for done.
type memStore struct {
	recs   map[ports.NamedRef][]byte
	before func() // another writer, right before a transaction or an Open
}

func (s *memStore) other() {
	if f := s.before; f != nil {
		s.before = nil
		f()
	}
}

type memTx struct{ recs map[ports.NamedRef][]byte }

func (memTx) Get(ports.NamedRef) ([]byte, error)      { return nil, ports.ErrSecretKind }
func (memTx) Put(ports.NamedRef, []byte) error        { return ports.ErrSecretKind }
func (t memTx) Exists(r ports.NamedRef) (bool, error) { _, ok := t.recs[r]; return ok, nil }
func (t memTx) Delete(r ports.NamedRef) error         { delete(t.recs, r); return nil }
func (t memTx) PutSecret(r ports.NamedRef, k *ports.Secret) error {
	return k.Use(func(b []byte) error { t.recs[r] = append([]byte(nil), b...); return nil })
}

func (s *memStore) View(_ context.Context, f func(ports.NamedReader) error) error {
	return f(memTx{s.recs})
}
func (s *memStore) Update(_ context.Context, f func(ports.NamedWriter) error) error {
	s.other()
	t := memTx{maps.Clone(s.recs)}
	if err := f(t); err != nil {
		return err
	}
	s.recs = t.recs
	return nil
}
func (s *memStore) Open(_ context.Context, r ports.NamedRef) (*ports.Secret, error) {
	s.other()
	b, ok := s.recs[r]
	if !ok {
		return nil, ports.ErrNotFound
	}
	return ports.TakeSecret(append([]byte(nil), b...))
}

func take(t *testing.T, s string) *ports.Secret {
	t.Helper()
	k, err := ports.TakeSecret([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Destroy)
	return k
}

const here = "https://api.koios.example"

func find(t *testing.T, st *memStore, origin string) (Found, string) {
	t.Helper()
	f, err := Find{Store: st, Vault: st}.Run(context.Background(), "koios", origin)
	if err != nil {
		t.Fatal(err)
	}
	var key string
	if f.Key != nil {
		f.Key.Use(func(b []byte) error { key = string(b); return nil })
		f.Key.Destroy()
	}
	return f, key
}

// A key goes to the endpoint it was stored for and to no other, and one of an
// earlier version, which names no endpoint, goes nowhere.
//
// spec: SPO-Xcustody-SEC-101, SPO-Xcustody-SEC-103
func TestReviewAKeyIsGivenToItsEndpointOnly(t *testing.T) {
	ctx, st := context.Background(), &memStore{recs: map[ports.NamedRef][]byte{}}
	if f, key := find(t, st, here); f.Stored || key != "" {
		t.Errorf("nothing stored: %+v", f)
	}
	if err := (Set{Store: st}).Run(ctx, "koios", here, take(t, "eyJ.a-key")); err != nil {
		t.Fatal(err)
	}
	// the record is the one earlier versions of this program wrote
	if got := string(st.recs[recordRef("koios")]); got != "spo-bound-token/1\x00"+here+"\x00eyJ.a-key" {
		t.Errorf("%q", got)
	}
	if f, key := find(t, st, here); !f.Stored || f.Origin != here || key != "eyJ.a-key" {
		t.Errorf("%+v %q", f, key)
	}
	for _, other := range []string{"", "http://api.koios.example", here + ":8443", here + ".evil.example"} {
		if f, _ := find(t, st, other); !f.Stored || f.Origin != here || f.Key != nil {
			t.Errorf("%q: %+v", other, f)
		}
	}
	for _, old := range []string{"eyJ.an-old-key", "spo-bound-token/1\x00" + here, "spo-bound-token/1\x00" + here + "\x00"} {
		st.recs[recordRef("koios")] = []byte(old)
		for _, origin := range []string{here, ""} {
			if f, _ := find(t, st, origin); !f.Stored || f.Origin != "" || f.Key != nil {
				t.Errorf("%q for %q: %+v", old, origin, f)
			}
		}
	}
	before := maps.Clone(st.recs)
	for name, c := range map[string]struct {
		origin, key string
		want        error
	}{"empty": {here, "", ErrEmpty}, "NUL": {here, "a\x00b", ErrNUL}, "no endpoint": {"", "k", ErrNoOrigin}} {
		k := (*ports.Secret)(nil)
		if c.key != "" {
			k = take(t, c.key)
		}
		if err := (Set{Store: st}).Run(ctx, "koios", c.origin, k); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !maps.EqualFunc(before, st.recs, func(a, b []byte) bool { return string(a) == string(b) }) {
		t.Error("a refused key changed the record")
	}
}

// Clear says whether there was a key at the time of the write, and a key that
// goes between the look and the opening is no error.
//
// spec: SPO-Xcustody-OUT-802
func TestClearSaysWhetherThereWasAKey(t *testing.T) {
	ctx, st := context.Background(), &memStore{recs: map[ports.NamedRef][]byte{}}
	set := func() {
		if err := (Set{Store: st}).Run(ctx, "koios", here, take(t, "k")); err != nil {
			t.Fatal(err)
		}
	}
	gone := func() { delete(st.recs, recordRef("koios")) }
	set()
	for _, want := range []bool{true, false} {
		if had, err := (Clear{Store: st}).Run(ctx, "koios"); err != nil || had != want {
			t.Errorf("%v %v, want %v", had, err, want)
		}
	}
	set()
	st.before = gone
	if had, err := (Clear{Store: st}).Run(ctx, "koios"); err != nil || had {
		t.Errorf("a key that another writer removed: %v %v", had, err)
	}
	set()
	st.before = gone
	if f, _ := find(t, st, here); f.Stored || f.Key != nil {
		t.Errorf("%+v", f)
	}
}
