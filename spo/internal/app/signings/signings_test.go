package signings_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/signings"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/signingport"
	"github.com/mochipool/workbench/spo/test/plainstore"
)

// ids names a body by its SHA-256, as the golden files do.
type ids struct{}

func (ids) TransactionID(cbor []byte) (chain.TxID, error) { return sha256.Sum256(cbor), nil }

// golden is a file that the code before the aggregate wrote (issue 68).
func golden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "domain", "pool", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type rig struct {
	t  *testing.T
	st *plainstore.Store
}

func newRig(t *testing.T) rig {
	t.Helper()
	st, err := plainstore.OpenTestnet(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return rig{t, st}
}

func (r rig) update(f func(w ports.NamedWriter, s signingport.Repository) error) error {
	return r.st.Update(context.Background(), func(w ports.NamedWriter) error { return f(w, signings.In(w, ids{})) })
}

func (r rig) put(ref signing.Ref, b []byte) {
	r.t.Helper()
	at, err := signings.NamedRef(ref)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.update(func(w ports.NamedWriter, _ signingport.Repository) error { return w.Put(at, b) }); err != nil {
		r.t.Fatal(err)
	}
}

func (r rig) stored(ref signing.Ref) (b []byte, err error) {
	at, _ := signings.NamedRef(ref)
	err = r.st.View(context.Background(), func(rd ports.NamedReader) error {
		b, err = rd.Get(at)
		return err
	})
	return b, err
}

func (r rig) load(ref signing.Ref) (rec signingport.Record, err error) {
	err = r.st.View(context.Background(), func(rd ports.NamedReader) error {
		rec, err = signings.From(rd, ids{}).Load(ref)
		return err
	})
	return rec, err
}

var (
	inPool = signing.Ref{Kind: signing.KindPool, Name: "mypool"}
	alone  = signing.Ref{Kind: signing.KindStandalone, Name: "payout"}
)

func signer(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("golden " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func witness(name string, id chain.TxID) (w txbuild.Witness) {
	k := signer(name)
	copy(w.VKey[:], k.Public().(ed25519.PublicKey))
	copy(w.Signature[:], ed25519.Sign(k, id[:]))
	return w
}

// What older code stored is read, and written back byte for byte.
//
// spec: SPO-Xparty-INV-840, SPO-Xparty-PRE-301
func TestStoredSessionsStayByteForByte(t *testing.T) {
	for file, c := range map[string]struct {
		ref   signing.Ref
		about bool
	}{
		"session-descriptor.json":        {inPool, false},
		"session-descriptor-filled.json": {inPool, false},
		"session-upstream-filled.json":   {inPool, false},
		"session-standalone.json":        {alone, true},
		"session-standalone-older.json":  {alone, false},
	} {
		r, want := newRig(t), golden(t, file)
		r.put(c.ref, want)
		rec, err := r.load(c.ref)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if (rec.About != nil) != c.about || rec.Session.Body.ID == (chain.TxID{}) || len(rec.Session.Slots) == 0 {
			t.Errorf("%s: %+v", file, rec)
		}
		if err := r.update(func(_ ports.NamedWriter, s signingport.Repository) error {
			return s.Save(c.ref, rec, rec.Session.Version)
		}); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if got, _ := r.stored(c.ref); !bytes.Equal(got, want) {
			t.Errorf("%s was written as:\n%s", file, got)
		}
	}
}

// A registration that upstream's 05c opened goes on here, and what is written is the
// file that the older code wrote, which 05c and 05d read.
//
// spec: SPO-Xparty-INV-840, SPO-05c-OUT-002, SPO-05d-IN-002
func TestAnUpstreamRegistrationGoesOn(t *testing.T) {
	r := newRig(t)
	r.put(inPool, golden(t, "session-upstream.json"))
	if err := r.update(func(_ ports.NamedWriter, s signingport.Repository) error {
		rec, err := s.Load(inPool)
		if err != nil {
			return err
		}
		from, c := rec.Session.Version, rec.Session
		for slot, k := range map[string]string{"mypool.node": "cold", "pay": "pay", "bob.staking": "bob"} {
			if c, err = c.Bind(slot, signing.Key{KeyHash: txbuild.HashKey(signer(k).Public().(ed25519.PublicKey))}); err != nil {
				return err
			}
		}
		if c, _, err = c.Import(signing.Fill{Slot: "bob.staking", Witness: witness("bob", c.Body.ID), ExpectVersion: from}, 10); err != nil {
			return err
		}
		return s.Save(inPool, signingport.Record{Session: c}, from)
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.stored(inPool); !bytes.Equal(got, golden(t, "session-upstream-filled.json")) {
		t.Errorf("written as:\n%s", got)
	}
}

// Two that read the same session cannot both write it.
//
// spec: SPO-Xparty-INV-845, SPO-Xparty-INV-014
func TestAChangeOfAnotherIsNotWrittenOver(t *testing.T) {
	for file, ref := range map[string]signing.Ref{"session-descriptor.json": inPool, "session-standalone.json": alone} {
		r := newRig(t)
		save := func(rec signingport.Record, from uint64) error {
			return r.update(func(_ ports.NamedWriter, s signingport.Repository) error { return s.Save(ref, rec, from) })
		}
		r.put(ref, golden(t, file))
		rec, err := r.load(ref)
		if err != nil {
			t.Fatal(err)
		}
		from := rec.Session.Version
		first := rec
		if first.Session, err = rec.Session.Fill(signing.Fill{Slot: "alice.staking", Witness: witness("alice", rec.Session.Body.ID), ExpectVersion: from}, 10); err != nil {
			t.Fatal(err)
		}
		if err := save(first, from); err != nil {
			t.Fatal(err)
		}
		after, _ := r.stored(ref)
		for name, err := range map[string]error{
			"a stale change":        save(rec, from),
			"opening another":       save(rec, 0),
			"a version of tomorrow": save(rec, from+5),
		} {
			if !errors.Is(err, signing.ErrVersionConflict) {
				t.Errorf("%s %s: %v", file, name, err)
			}
		}
		if now, _ := r.stored(ref); !bytes.Equal(now, after) {
			t.Errorf("%s changed", file)
		}

		// It ended: a late change does not bring it back.
		clear := func() error {
			return r.update(func(_ ports.NamedWriter, s signingport.Repository) error { return s.Clear(ref) })
		}
		if err := clear(); err != nil {
			t.Fatal(err)
		}
		if _, err := r.load(ref); !errors.Is(err, signingport.ErrNone) {
			t.Errorf("%s: %v", file, err)
		}
		if err := save(first, first.Session.Version); !errors.Is(err, signing.ErrVersionConflict) {
			t.Errorf("%s: a cleared session came back: %v", file, err)
		}
		if err := clear(); err != nil {
			t.Errorf("clearing twice: %v", err)
		}
	}
}

// A session that was discarded and opened again has the same first version: what was
// read of the old one is not written over it.
//
// spec: SPO-Xparty-INV-845
func TestASessionIsNotWrittenOverItsSuccessor(t *testing.T) {
	for file, ref := range map[string]signing.Ref{"session-descriptor.json": inPool, "session-standalone.json": alone} {
		r := newRig(t)
		r.put(ref, golden(t, file))
		old, err := r.load(ref)
		if err != nil {
			t.Fatal(err)
		}
		from := old.Session.Version
		next := old
		next.Session.ID++
		if err := r.update(func(_ ports.NamedWriter, s signingport.Repository) error {
			if err := s.Clear(ref); err != nil {
				return err
			}
			return s.Save(ref, next, 0)
		}); err != nil {
			t.Fatal(err)
		}
		if err := r.update(func(_ ports.NamedWriter, s signingport.Repository) error { return s.Save(ref, old, from) }); !errors.Is(err, signing.ErrVersionConflict) {
			t.Errorf("%s: %v", file, err)
		}
		if now, err := r.load(ref); err != nil || now.Session.ID != next.Session.ID {
			t.Errorf("%s: session %d is there, %v", file, now.Session.ID, err)
		}
	}
}

// Clearing a registration leaves the rest of the descriptor.
//
// spec: SPO-Xparty-INV-840
func TestClearingLeavesTheDescriptor(t *testing.T) {
	r := newRig(t)
	r.put(inPool, golden(t, "session-descriptor.json"))
	if err := r.update(func(_ ports.NamedWriter, s signingport.Repository) error { return s.Clear(inPool) }); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.stored(inPool); !bytes.Equal(got, golden(t, "descriptor-marker.after.json")) {
		t.Errorf("left:\n%s", got)
	}
}

func TestWhatIsNoSession(t *testing.T) {
	r := newRig(t)
	for _, ref := range []signing.Ref{inPool, alone} {
		if _, err := r.load(ref); !errors.Is(err, signingport.ErrNone) {
			t.Errorf("%v: %v", ref, err)
		}
	}
	if _, err := r.load(signing.Ref{Kind: "elsewhere", Name: "x"}); err == nil {
		t.Error("an unknown kind")
	}
	r.put(alone, []byte(`{"regWitness":{"id":1,"type":"Transaction"}}`))
	if _, err := r.load(alone); !errors.Is(err, signing.ErrMalformed) {
		t.Errorf("no body: %v", err)
	}
	r.put(alone, []byte(`nonsense`))
	if _, err := r.load(alone); !errors.Is(err, signing.ErrMalformed) {
		t.Errorf("no JSON: %v", err)
	}
	// The body hash that is stored beside the body is not believed.
	var doc map[string]json.RawMessage
	var w map[string]any
	if err := json.Unmarshal(golden(t, "session-standalone.json"), &doc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(doc["regWitness"], &w); err != nil {
		t.Fatal(err)
	}
	w["bodyHash"] = "00"
	doc["regWitness"], _ = json.Marshal(w)
	b, _ := json.Marshal(doc)
	r.put(alone, b)
	if rec, err := r.load(alone); err == nil && rec.Session.Body.ID != sha256.Sum256(rec.Session.Body.CBOR) {
		t.Error("the stored body hash was believed")
	}
}
