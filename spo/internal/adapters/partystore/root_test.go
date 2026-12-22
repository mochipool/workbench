package partystore

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// testdata/registry-before-root.json was written by the code before party.Registry
// was the root. It holds what the root's rules refuse today: bob's scope repeats a
// key role and names pools that are none, dave is a coordinator whose scope allows
// nothing, and dave's listen key is alice's dial key. It loads, a change of another
// party leaves those records as they are, and each rule applies to the next change
// of the record it is about.
//
// spec: SPO-Xparty-INV-402, SPO-Xparty-OUT-007
func TestARegistryWrittenUnderWeakerRulesLoads(t *testing.T) {
	ctx := context.Background()
	old, err := os.ReadFile("testdata/registry-before-root.json")
	if err != nil {
		t.Fatal(err)
	}
	s, reg := newMem(), Registry{}
	s.data[recordsRef] = old
	ps, err := load1(t, s)
	if err != nil || len(ps) != 5 {
		t.Fatalf("%d parties: %v", len(ps), err)
	}
	by := map[string]party.Party{}
	for _, p := range ps {
		by[p.Name] = p
	}
	if a := by["alice"]; a.Proof == nil || a.Proof.Unverified != "" || a.Link == nil || a.Link.Dial != *by["dave"].Identity.Node {
		t.Errorf("alice: %+v", a)
	}
	if b := by["bob"].Scope; len(b.KeyRoles) != 3 || len(b.Pools) != 3 || !by["dave"].Scope.Empty() || by["carol"].Identity.Node == nil {
		t.Errorf("bob %+v, dave %+v", b, by["dave"].Scope)
	}
	// loaded and saved, it is the same bytes
	if err := s.Update(ctx, func(w ports.NamedWriter) error {
		g, err := reg.Load(w)
		if err != nil {
			return err
		}
		return reg.Save(w, g)
	}); err != nil || string(s.data[recordsRef]) != string(old) {
		t.Fatalf("a load and a save changed the record: %v", err)
	}
	// a change of alice leaves bob and dave
	change := func(f func(w ports.NamedWriter) (party.Party, error)) error {
		return s.Update(ctx, func(w ports.NamedWriter) error { _, err := f(w); return err })
	}
	if err := change(func(w ports.NamedWriter) (party.Party, error) { return reg.SetProof(w, "alice", nil) }); err != nil {
		t.Fatal(err)
	}
	var before, after []map[string]any
	if err := errors.Join(json.Unmarshal(old, &before), json.Unmarshal(s.data[recordsRef], &after)); err != nil {
		t.Fatal(err)
	}
	delete(before[0], "relay")
	if !reflect.DeepEqual(before, after) {
		t.Errorf("another record changed:\n%v\n%v", before, after)
	}
	// the rules hold for the next change, and a good one repairs the record
	if err := change(func(w ports.NamedWriter) (party.Party, error) { return reg.SetScope(w, "bob", by["bob"].Scope) }); !errors.Is(err, party.ErrInvalidEnrollment) {
		t.Errorf("bob's old scope was taken again: %v", err)
	}
	if err := change(func(w ports.NamedWriter) (party.Party, error) { return reg.SetScope(w, "dave", party.Scope{}) }); !errors.Is(err, party.ErrInvalidEnrollment) {
		t.Errorf("a scope that allows nothing: %v", err)
	}
	good := party.Scope{KeyRoles: []custody.Role{custody.RoleStake}, Unscoped: true}
	if err := change(func(w ports.NamedWriter) (party.Party, error) { return reg.SetScope(w, "bob", good) }); err != nil {
		t.Error(err)
	}
	if err := change(func(w ports.NamedWriter) (party.Party, error) { return reg.Revoke(w, "dave") }); err != nil {
		t.Error(err)
	}
}
