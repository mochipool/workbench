package party

import (
	"errors"
	"testing"
)

func withNode(k keyset, n NodeKey) keyset { k.id.Node = &n; return k }

// A party with a tailcat node key can rotate more than once: the revoked
// records of the earlier rotations keep the node key, and only an ACTIVE
// record counts for its uniqueness. The same node key can then also be enrolled
// again under a new name after the party was revoked.
//
// spec: SPO-Xparty-INV-032, SPO-Xparty-INV-018
func TestNodeKeyUniquenessIgnoresRevokedRecords(t *testing.T) {
	n := NodeKey{5, 5}
	a, b, c := withNode(mk(1, "a"), n), withNode(mk(2, "b"), n), withNode(mk(3, "c"), n)
	reg := []Party{enrolledOf(a, "bob", RoleSigner)}
	for i, step := range []struct{ from, to keyset }{{a, b}, {b, c}} {
		retired, next, err := ApplyRotation(mkRotation(step.from, step.to, "s"), RotationAcceptance{Confirmation: typed(step.to.id.Fingerprint())}, reg, t0)
		if err != nil {
			t.Fatalf("rotation %d: %v", i+1, err)
		}
		for j := range reg {
			if reg[j].Fingerprint == retired.Fingerprint {
				reg[j] = retired
			}
		}
		reg = append(reg, next)
	}
	// Enrolling the same node key again while an ACTIVE record holds it is refused.
	d := withNode(mk(4, "d"), n)
	doc := d.doc("doc-d")
	e := Enrollment{Document: doc, Name: "dave", Roles: []Role{RoleSigner}, Confirmation: typed(d.id.Fingerprint())}
	if _, err := Enroll(e, reg, t0); !errors.Is(err, ErrNodeKeyInUse) {
		t.Fatalf("a node key held by an active record: %v", err)
	}
	// Revoke the active one: the key is free again for a new enrollment.
	last := reg[len(reg)-1]
	last.State = StateRevoked
	reg[len(reg)-1] = last
	if _, err := Enroll(e, reg, t0); err != nil {
		t.Fatalf("re-enrolling a node key whose records are all revoked: %v", err)
	}
	// The allow-list holds a node key once, for the active identity only.
	reg2 := append(append([]Party{}, reg...), enrolledOf(d, "dave", RoleSigner))
	if keys := AllowedNodeKeys(reg2); len(keys) != 1 || keys[0] != n {
		t.Errorf("allow-list %v", keys)
	}
	if keys := AllowedNodeKeys(reg); len(keys) != 0 {
		t.Errorf("a node key whose records are all revoked is allowed: %v", keys)
	}
}

// A rotation keeps the node key or replaces it, and never takes it away. The key
// that a peer is admitted under goes with a replaced node key and stays with one
// that is kept. A key that another party holds is refused.
//
// spec: SPO-Xparty-INV-030, SPO-Xparty-INV-032, SPO-Xparty-INV-107
func TestApplyRotationAndTheNodeKey(t *testing.T) {
	n, m := NodeKey{1}, NodeKey{2}
	apply := func(next *NodeKey, more ...Party) (Party, error) {
		o, nx := withNode(mk(1, "o"), n), mk(2, "n")
		nx.id.Node = next
		p := enrolledOf(o, "bob", RoleSigner)
		p.Link = &LinkIdentity{Dial: NodeKey{7}, Carded: t0}
		_, got, err := ApplyRotation(mkRotation(o, nx, "s"), RotationAcceptance{Confirmation: typed(nx.id.Fingerprint())}, append([]Party{p}, more...), t0)
		return got, err
	}
	if _, err := apply(nil); !errors.Is(err, ErrRotationNodeKey) {
		t.Errorf("a lost node key: %v", err)
	}
	if p, err := apply(&n); err != nil || p.Link == nil || p.Link.Dial != (NodeKey{7}) {
		t.Errorf("the same node key: %+v %v", p.Link, err)
	}
	if p, err := apply(&m); err != nil || p.Link != nil || *p.Identity.Node != m {
		t.Errorf("another node key: %+v %v", p, err)
	}
	if _, err := apply(&m, enrolledOf(withNode(mk(3, "c"), m), "carol", RoleSigner)); !errors.Is(err, ErrNodeKeyInUse) {
		t.Errorf("a node key another party holds: %v", err)
	}
}

// An identity made without a node key gets one by a rotation, and only there:
// the key must still be nobody else's.
//
// spec: SPO-Xparty-INV-107
func TestApplyRotationAddsANodeKey(t *testing.T) {
	m := NodeKey{2}
	o, nx := mk(1, "o"), withNode(mk(2, "n"), m)
	reg := []Party{enrolledOf(o, "bob", RoleSigner)}
	_, next, err := ApplyRotation(mkRotation(o, nx, "s"), RotationAcceptance{Confirmation: typed(nx.id.Fingerprint())}, reg, t0)
	if err != nil || next.Identity.Node == nil || *next.Identity.Node != m {
		t.Fatalf("adding a node key: %v %+v", err, next.Identity.Node)
	}
	taken := append(reg, enrolledOf(withNode(mk(3, "c"), m), "carol", RoleSigner))
	if _, _, err := ApplyRotation(mkRotation(o, nx, "s"), RotationAcceptance{Confirmation: typed(nx.id.Fingerprint())}, taken, t0); !errors.Is(err, ErrNodeKeyInUse) {
		t.Errorf("a node key another party holds: %v", err)
	}
}
