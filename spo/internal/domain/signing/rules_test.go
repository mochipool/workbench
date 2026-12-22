package signing

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

func kh(b byte) (h txbuild.KeyHash) { h[0] = b; return h }

func req(role custody.Role, h txbuild.KeyHash) custody.RequiredKey {
	return custody.RequiredKey{Role: role, Hash: h}
}

// The set of signers is the body's, whatever the slots say.
//
// spec: SPO-Xparty-SEC-841, SPO-Xparty-SEC-842
func TestTheSignersAreThoseOfTheBody(t *testing.T) {
	cold, stake, pay, other := kh(1), kh(2), kh(3), kh(4)
	slot := func(role custody.Role, h txbuild.KeyHash) Slot {
		return Slot{Name: string(role), Role: role, KeyHash: h}
	}
	keys := []custody.RequiredKey{req(custody.RolePoolCold, cold), req(custody.RoleStake, stake)}
	for name, c := range map[string]struct {
		keys  []custody.RequiredKey
		slots []Slot
		want  error
	}{
		"the keys of the body": {keys, []Slot{slot(custody.RolePoolCold, cold), slot(custody.RolePayment, pay), slot(custody.RoleStake, stake)}, nil},
		"a signer left out":    {keys, []Slot{slot(custody.RolePoolCold, cold), slot(custody.RolePayment, pay)}, ErrMissingSigner},
		"a stake key too many": {keys, []Slot{slot(custody.RolePoolCold, cold), slot(custody.RoleStake, stake), slot(custody.RoleStake, other)}, ErrNotRequired},
		"a cold key too many":  {keys[1:], []Slot{slot(custody.RoleStake, stake), slot(custody.RolePoolCold, cold)}, ErrNotRequired},
		"a cold key called a stake key": {keys, []Slot{slot(custody.RoleStake, cold), slot(custody.RoleStake, stake)},
			ErrMalformed},
		"a cold key called a paying key": {keys, []Slot{slot(custody.RolePayment, cold), slot(custody.RoleStake, stake)}, ErrMalformed},
		"a cold key without a role":      {keys, []Slot{slot("", cold), slot(custody.RoleStake, stake)}, ErrMalformed},
		"the wrong role":                 {keys, []Slot{slot(custody.RolePoolCold, cold), slot(custody.RoleDRep, stake)}, ErrNotRequired},
		"an optional signature may be asked for": {[]custody.RequiredKey{{Role: custody.RoleStake, Hash: stake, Optional: true}},
			[]Slot{slot(custody.RoleStake, stake)}, nil},
		"and left out":                        {[]custody.RequiredKey{{Role: custody.RoleStake, Hash: stake, Optional: true}}, []Slot{slot(custody.RolePayment, pay)}, nil},
		"a required signer signs in any role": {[]custody.RequiredKey{{Hash: stake}}, []Slot{slot(custody.RoleStake, stake)}, nil},
	} {
		need, err := RequiredBy(c.keys, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := need.Check(c.slots); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := Unchecked.Check([]Slot{slot(custody.RoleStake, other)}); err != nil {
		t.Errorf("unchecked: %v", err)
	}

	// Opening a session applies it.
	r := newRig(t)
	need, _ := RequiredBy([]custody.RequiredKey{req(custody.RolePoolCold, kh(9))}, nil)
	if _, err := Open(r.c, need); !errors.Is(err, ErrMissingSigner) {
		t.Errorf("open: %v", err)
	}
}

// A script counts only under the hash that the body names.
//
// spec: SPO-Xparty-SEC-841
func TestTheMembersOfAScriptTheBodyNamesMaySign(t *testing.T) {
	script := append([]byte{0x82, 0x00, 0x58, 0x1c}, make([]byte, 28)...) // sig of the key hash 07 00 ...
	script[4] = 7
	need := custody.RequiredKey{Role: custody.RoleStake, Hash: nativescript.Hash(0, script), Script: true}
	member := []Slot{{Name: "a", Role: custody.RoleStake, KeyHash: kh(7)}}
	r, err := RequiredBy([]custody.RequiredKey{need}, [][]byte{script})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Check(member); err != nil {
		t.Errorf("a member: %v", err)
	}
	if err := r.Check([]Slot{{Name: "a", Role: custody.RoleStake, KeyHash: kh(8)}}); !errors.Is(err, ErrNotRequired) {
		t.Errorf("no member: %v", err)
	}
	need.Hash[0] ^= 1 // the body names another script
	if r, err = RequiredBy([]custody.RequiredKey{need}, [][]byte{script}); err != nil {
		t.Fatal(err)
	}
	if err := r.Check(member); !errors.Is(err, ErrNotRequired) {
		t.Errorf("a script of somebody else: %v", err)
	}
	if _, err := RequiredBy(nil, [][]byte{{0xff}}); err == nil {
		t.Error("a script that cannot be read was passed over")
	}
}

// A stake key that signs as a member of a script is given to no peer: not at open, not
// afterwards, and not by a stored record.
//
// spec: SPO-Xparty-SEC-600
func TestAMemberOfAScriptIsGivenToNoParty(t *testing.T) {
	r, peer := newRig(t), identity.Fingerprint{1}
	c := r.c
	c.Slots = append([]Slot(nil), r.c.Slots...)
	i := c.index("alice.staking")
	c.Slots[i].PartyFingerprint = identity.Fingerprint{}
	about := Collected{Keys: [][2]string{{"alice.staking", "{}"}, {"nobody", "{}"}}}
	m, err := c.MarkScripts(about)
	if err != nil || !m.Slots[i].Script || m.Slots[i].MayAssign() || c.Slots[i].Script {
		t.Fatalf("%+v %v", m.Slots[i], err)
	}
	if _, err := m.Assign("alice.staking", peer); !errors.Is(err, ErrByFileOnly) {
		t.Errorf("assign: %v", err)
	}
	m.Slots[i].PartyFingerprint = peer
	if _, err := Open(m, Unchecked); !errors.Is(err, ErrByFileOnly) {
		t.Errorf("open: %v", err)
	}
	c.Slots[i].PartyFingerprint = peer
	if _, err := c.MarkScripts(about); !errors.Is(err, ErrByFileOnly) || !errors.Is(err, ErrMalformed) {
		t.Errorf("a stored record: %v", err)
	}
}

// spec: SPO-Xparty-PRE-004, SPO-Xparty-SEC-842
func TestAColdKeyNeverSignsOverANetwork(t *testing.T) {
	for role, cold := range map[custody.Role]bool{custody.RolePoolCold: true, custody.RoleCommitteeCold: true, custody.RoleStake: false, custody.RolePayment: false} {
		s := Slot{Role: role}
		if s.NeverOverNetwork(false) != cold || !s.NeverOverNetwork(true) {
			t.Errorf("%s", role)
		}
		if s.MayAssign() != (role == custody.RoleStake) {
			t.Errorf("%s: may assign %v", role, s.MayAssign())
		}
	}
}

// spec: SPO-Xparty-INV-844, SPO-05d-PR-002
func TestAWitnessFileMayBeTakenInTwice(t *testing.T) {
	r := newRig(t)
	f := Fill{Slot: "alice.staking", Witness: r.owner.witness(r.body), ExpectVersion: r.c.Version}
	c, changed, err := r.c.Import(f, 10)
	if err != nil || !changed || c.Version != 2 {
		t.Fatalf("%v %v", changed, err)
	}
	if s, _ := c.Slot("alice.staking"); !s.Unauthenticated {
		t.Error("a file has no authenticated sender")
	}
	f.ExpectVersion = c.Version
	again, changed, err := c.Import(f, 10)
	if err != nil || changed || again.Version != c.Version {
		t.Errorf("the same file: %v %v", changed, err)
	}
	if _, err := c.Fill(f, 10); !errors.Is(err, ErrSlotFilled) {
		t.Errorf("fill stays strict: %v", err)
	}
	if _, _, err := c.Import(f, 1000); !errors.Is(err, ErrNotOpen) {
		t.Errorf("after the last slot: %v", err)
	}
	stale := f
	stale.ExpectVersion--
	if _, _, err := c.Import(stale, 10); !errors.Is(err, ErrVersionConflict) {
		t.Errorf("a stale version: %v", err)
	}
	// Another witness in the slot is replaced only on purpose.
	w := *c.Slots[2].Witness
	w.Signature[0] ^= 1
	c.Slots[2].Witness = &w
	if _, _, err := c.Import(f, 10); !errors.Is(err, ErrSlotFilled) {
		t.Errorf("another witness: %v", err)
	}
	f.Overwrite = true
	if _, changed, err := c.Import(f, 10); err != nil || !changed {
		t.Errorf("overwrite: %v %v", changed, err)
	}
	// The same bad witness is not taken for a good one.
	bad := Fill{Slot: "alice.staking", Witness: w, ExpectVersion: c.Version}
	if _, _, err := c.Import(bad, 10); err == nil {
		t.Error("a bad witness was accepted because it is stored")
	}
}

// spec: SPO-Xparty-SEC-843
func TestStoredWitnessesAreVerifiedAgain(t *testing.T) {
	r := newRig(t)
	c := r.c
	for name, s := range map[string]signer{"mypool.node": r.cold, "pay": r.pay, "alice.staking": r.owner} {
		if _, err := c.Witnesses(); err == nil {
			t.Error("witnesses of an incomplete session")
		}
		var err error
		if c, err = r.fill(t, c, name, s, 10); err != nil {
			t.Fatal(err)
		}
	}
	if ws, err := c.Witnesses(); err != nil || len(ws) != 3 {
		t.Fatalf("%d %v", len(ws), err)
	}
	other := c
	other.Body.ID = sha256.Sum256([]byte("another body"))
	if _, err := other.Witnesses(); err == nil {
		t.Error("the witnesses of another body")
	}
	c.Slots[0], c.Slots[1] = c.Slots[1], c.Slots[0]
	c.Slots[0].KeyHash = c.Slots[1].KeyHash
	if _, err := c.Witnesses(); err == nil {
		t.Error("a witness of another key")
	}
}

// spec: SPO-Xparty-INV-840
func TestBindGivesAnUpstreamSlotItsKey(t *testing.T) {
	c := Session{ID: 1, Version: 1, Slots: []Slot{{Name: "mypool.node"}, {Name: "bob.staking"}}}
	got, err := c.Bind("mypool.node", Key{Role: custody.RolePoolCold, KeyHash: kh(1), Party: identity.Fingerprint{5}})
	if err != nil || got.Version != 1 || !got.Slots[0].NeverOverNetwork(false) || got.Slots[0].KeyHash != kh(1) || !got.Slots[0].Assigned() {
		t.Fatalf("%+v %v", got, err)
	}
	if c.Slots[0].KeyHash != (txbuild.KeyHash{}) {
		t.Error("the value it was called on changed")
	}
	if _, err := got.Bind("mypool.node", Key{KeyHash: kh(2)}); !errors.Is(err, ErrMalformed) {
		t.Errorf("another key: %v", err)
	}
	if _, err := got.Bind("nobody", Key{}); !errors.Is(err, ErrUnknownSlot) {
		t.Errorf("no such slot: %v", err)
	}
}
