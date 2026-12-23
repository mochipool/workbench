package party

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A node key names one active party: neither a dial key nor a listen key may be
// taken by a second one, by a card or by an enrolment.
//
// spec: SPO-Xpeerlink-PRE-202
func TestDialKeysNameOneParty(t *testing.T) {
	own, listen, dial := NodeKey{1}, NodeKey{2}, NodeKey{3}
	a, b := enrolledOf(withNode(mk(1, "a"), listen), "alice", RoleSigner), enrolledOf(mk(2, "b"), "bob", RoleSigner)
	a.Link = &LinkIdentity{Dial: dial}
	reg := []Party{a, b}
	for name, k := range map[string]NodeKey{"zero": {}, "own": own, "a listen key": listen, "a dial key": dial} {
		if CheckDialKey(k, b.Fingerprint, &own, reg) == nil {
			t.Errorf("%s was accepted as bob's dial key", name)
		}
	}
	if err := CheckDialKey(dial, a.Fingerprint, &own, reg); err != nil {
		t.Errorf("a party's new card with the same key: %v", err)
	}
	c := withNode(mk(3, "c"), dial)
	e := Enrollment{Document: c.doc("doc-c"), Name: "carol", Roles: []Role{RoleSigner}, Confirmation: typed(c.id.Fingerprint())}
	if _, err := Enroll(e, reg, t0); !errors.Is(err, ErrNodeKeyInUse) {
		t.Errorf("an identity whose listen key is alice's dial key: %v", err)
	}
	reg[0].State = StateRevoked
	if err := CheckDialKey(dial, b.Fingerprint, &own, reg); err != nil {
		t.Errorf("a revoked party's key: %v", err)
	}
}

// spec: SPO-Xpeerlink-OUT-201
func TestLinkCardIsRedactedAndChecked(t *testing.T) {
	c := LinkCard{Address: "tcSECRET", Node: NodeKey{1}, Dial: NodeKey{2}}
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		if strings.Contains(fmt.Sprintf(f, c), "SECRET") {
			t.Errorf("%s shows the address", f)
		}
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []LinkCard{{Node: c.Node, Dial: c.Dial}, {Address: "tc", Dial: c.Dial}, {Address: "tc", Node: c.Node}, {Address: "tc", Node: c.Node, Dial: c.Node},
		{Address: strings.Repeat("x", MaxAddressBytes+1), Node: c.Node, Dial: c.Dial}} {
		if bad.Validate() == nil {
			t.Error("a bad card is valid")
		}
	}
}
