package party

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
)

func regWith(t *testing.T, ps ...Party) *Registry {
	t.Helper()
	g := NewRegistry(nil)
	for _, p := range ps {
		if err := g.Add(p); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

func revoked(p Party, name string) Party {
	p.State, p.Name = StateRevoked, name
	return p
}

// Whatever adds a node key to the set, an enrollment, a rotation or a card, one
// that another active party listens or dials under is refused, and the refusal
// changes nothing.
//
// spec: SPO-Xparty-INV-018, SPO-Xpeerlink-PRE-202, SPO-Xparty-INV-032
func TestRegistryKeepsANodeKeyToOneParty(t *testing.T) {
	listen, dial, own := NodeKey{2}, NodeKey{3}, NodeKey{4}
	alice := enrolledOf(withNode(mk(1, "a"), listen), "alice", RoleSigner)
	alice.Link = &LinkIdentity{Dial: dial, Carded: t0}
	bob := enrolledOf(withNode(mk(2, "b"), NodeKey{5}), "bob", RoleSigner)
	for name, k := range map[string]NodeKey{"alice's listen key": listen, "alice's dial key": dial} {
		g := regWith(t, alice, bob)
		before := g.Parties()
		c := withNode(mk(3, "c"), k)
		if _, err := g.Enroll(Enrollment{Document: c.doc("doc-c"), Name: "carol", Roles: []Role{RoleSigner}, Confirmation: typed(c.id.Fingerprint())}, t0); !errors.Is(err, ErrNodeKeyInUse) {
			t.Errorf("Enroll with %s: %v", name, err)
		}
		if err := g.Add(enrolledOf(c, "carol", RoleSigner)); !errors.Is(err, ErrNodeKeyInUse) {
			t.Errorf("Add with %s: %v", name, err)
		}
		if err := g.Replace(bob.Fingerprint, revoked(bob, "bob~1"), enrolledOf(c, "bob", RoleSigner)); !errors.Is(err, ErrNodeKeyInUse) {
			t.Errorf("Replace with %s: %v", name, err)
		}
		if _, err := g.RecordLink("bob", LinkIdentity{Dial: k, Carded: t0}, &own); !errors.Is(err, ErrNodeKeyInUse) {
			t.Errorf("RecordLink with %s: %v", name, err)
		}
		dup := enrolledOf(mk(6, "d"), "dora", RoleSigner)
		dup.Link = &LinkIdentity{Dial: k, Carded: t0}
		if err := g.Add(dup); !errors.Is(err, ErrNodeKeyInUse) {
			t.Errorf("Add with %s as the dial key: %v", name, err)
		}
		if !reflect.DeepEqual(before, g.Parties()) {
			t.Errorf("%s: a refusal changed the registry", name)
		}
		// a revoked party holds no key
		if _, err := g.Revoke("alice"); err != nil {
			t.Fatal(err)
		}
		if err := g.Add(enrolledOf(c, "carol", RoleSigner)); err != nil {
			t.Errorf("%s after alice was revoked: %v", name, err)
		}
	}
	// a rotation keeps its own listen key and dial key
	g := regWith(t, alice, bob)
	next := enrolledOf(withNode(mk(7, "a2"), listen), "alice", RoleSigner)
	next.Link = alice.Link.Clone()
	if err := g.Replace(alice.Fingerprint, revoked(alice, "alice~1"), next); err != nil {
		t.Error(err)
	}
	for _, bad := range []error{g.Replace(Fingerprint{9}, alice, next), g.Replace(next.Fingerprint, next, bob)} {
		if bad == nil {
			t.Error("a replacement of nobody, or by an active retired record, was taken")
		}
	}
}

// spec: SPO-Xpeerlink-OUT-201, SPO-Xparty-OUT-007
func TestRegistryRecordsCardsAndProofs(t *testing.T) {
	own := NodeKey{4}
	bob := enrolledOf(withNode(mk(2, "b"), NodeKey{5}), "bob", RoleSigner)
	g := regWith(t, bob)
	l := LinkIdentity{Dial: NodeKey{6}, Carded: t0.Add(1500 * time.Millisecond)}
	if p, err := g.RecordLink("bob", l, &own); err != nil || p.Link.Carded != t0.Add(time.Second) {
		t.Fatalf("%+v %v", p.Link, err)
	}
	if _, err := g.RecordLink("bob", l, &own); !errors.Is(err, ErrOldCard) {
		t.Errorf("the same card again: %v", err)
	}
	proof := &WalletProof{WalletKey: WalletKey{1}, Device: bob.Fingerprint, From: 1, Until: 2, Statement: []byte{1}, Key: []byte{2}}
	if p, err := g.RecordProof("bob", proof); err != nil || p.Proof == proof || p.Proof.WalletKey != proof.WalletKey {
		t.Errorf("%+v %v", p.Proof, err)
	}
	other := proof.Clone()
	other.Device = Fingerprint{1}
	if _, err := g.RecordProof("bob", other); !errors.Is(err, ErrWalletProof) || g.Parties()[0].Proof == nil {
		t.Errorf("another device's proof: %v", err)
	}
	if p, err := g.RecordProof("bob", nil); err != nil || p.Proof != nil {
		t.Errorf("clear: %v", err)
	}
	for _, err := range []error{func() error { _, e := g.RecordProof("x", nil); return e }(), func() error { _, e := g.RecordLink("x", l, &own); return e }(),
		func() error { _, e := g.Revoke("x"); return e }(), func() error { _, e := g.ChangeScope("x", Scope{}); return e }()} {
		if !errors.Is(err, ErrUnknownParty) {
			t.Errorf("an unknown party: %v", err)
		}
	}
}

// spec: SPO-Xparty-INV-402, SPO-Xparty-INV-010
func TestRegistryChangeScope(t *testing.T) {
	g := regWith(t, enrolledOf(mk(1, "c"), "coord", RoleCoordinator), enrolledOf(mk(2, "s"), "signer", RoleSigner))
	stake, drep := custody.RoleStake, custody.RoleDRep
	p, err := g.ChangeScope("coord", Scope{KeyRoles: []custody.Role{stake, drep}, Pools: []string{"p2", "p1"}})
	if err != nil || p.Scope.KeyRoles[0] != drep || p.Scope.Pools[0] != "p1" {
		t.Fatalf("%+v %v", p.Scope, err)
	}
	for name, bad := range map[string]Scope{"nothing": {}, "no role": {Unscoped: true}, "neither pool nor unscoped": {KeyRoles: []custody.Role{stake}},
		"a role twice": {KeyRoles: []custody.Role{stake, stake}, Unscoped: true}, "no key role": {KeyRoles: []custody.Role{"king"}, Unscoped: true}} {
		if _, err := g.ChangeScope("coord", bad); !errors.Is(err, ErrInvalidEnrollment) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !g.Parties()[0].Scope.Equal(p.Scope) {
		t.Error("a refusal changed the scope")
	}
	if _, err := g.ChangeScope("signer", Scope{}); err != nil {
		t.Errorf("the scope of a party that is no coordinator is never read: %v", err)
	}
	base := Scope{KeyRoles: []custody.Role{stake}, Pools: []string{"p1"}}
	for _, c := range []struct {
		next Scope
		want bool
	}{{base, false}, {Scope{}, false}, {Scope{KeyRoles: []custody.Role{drep}}, true}, {Scope{Pools: []string{"p2"}}, true}, {Scope{Unscoped: true}, true}} {
		if base.WidenedBy(c.next) != c.want {
			t.Errorf("%+v: widens is not %v", c.next, c.want)
		}
	}
}

// spec: SPO-Xparty-INV-010
func TestNewScopeKeepsPoolsInBech32(t *testing.T) {
	id := chain.PoolID{7}
	s, err := NewScope([]custody.Role{custody.RoleStake}, []string{"0700000000000000000000000000000000000000000000000000000000"[:56]}, false)
	if err != nil || s.Pools[0] != id.Bech32() {
		t.Errorf("%+v %v", s, err)
	}
	if _, err := NewScope(nil, []string{"0700"}, true); !errors.Is(err, ErrBadPool) {
		t.Errorf("%v", err)
	}
}
