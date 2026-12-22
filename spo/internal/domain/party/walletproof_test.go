package party

import (
	"errors"
	"testing"
)

func proofOf(fp Fingerprint) *WalletProof {
	return &WalletProof{WalletKey: WalletKey{7}, Device: fp, From: 100, Until: 200, Statement: []byte{1}, Key: []byte{2}}
}

// A wallet proof belongs to one device: the party's own fingerprint. One that
// names another device, has no wallet key, an unordered window or no evidence is
// refused, at enrollment and at rotation acceptance; nil is no wallet proof.
//
// spec: SPO-Xparty-OUT-007, SPO-Xparty-INV-042
func TestCheckRelay(t *testing.T) {
	fp := mk(1, "a").id.Fingerprint()
	if err := CheckWalletProof(nil, fp); err != nil {
		t.Fatal(err)
	}
	if err := CheckWalletProof(proofOf(fp), fp); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(r *WalletProof){
		"another device":  func(r *WalletProof) { r.Device[0] ^= 1 },
		"no wallet key":   func(r *WalletProof) { r.WalletKey = WalletKey{} },
		"until = from":    func(r *WalletProof) { r.Until = r.From },
		"negative from":   func(r *WalletProof) { r.From = -1 },
		"no statement":    func(r *WalletProof) { r.Statement = nil },
		"no key evidence": func(r *WalletProof) { r.Key = nil },
	} {
		r := proofOf(fp)
		mut(r)
		if err := CheckWalletProof(r, fp); !errors.Is(err, ErrWalletProof) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Enrollment records the wallet proof it is given, as a copy; one for another
// device enrolls nothing; and a valid wallet proof never stands in for the
// typed fingerprint groups.
//
// spec: SPO-Xparty-OUT-007, SPO-Xparty-PR-007
func TestEnrollWithAWalletProof(t *testing.T) {
	k := mk(1, "alice")
	fp := k.id.Fingerprint()
	e := Enrollment{Document: k.doc("c"), Name: "alice", Roles: []Role{RoleSigner}, Scope: testScope, Confirmation: typed(fp), Proof: proofOf(fp)}
	p, err := Enroll(e, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	if p.Proof == nil || p.Proof.WalletKey != (WalletKey{7}) || p.Proof.Device != fp {
		t.Fatalf("relay = %+v", p.Proof)
	}
	e.Proof.Statement[0] = 9
	if p.Proof.Statement[0] != 1 {
		t.Fatal("the record shares the caller's evidence bytes")
	}
	other := e
	other.Proof = proofOf(mk(2, "b").id.Fingerprint())
	if _, err := Enroll(other, nil, t0); !errors.Is(err, ErrWalletProof) {
		t.Fatalf("another device's binding: %v", err)
	}
	for _, c := range []string{"", "aaaa-aaaa-aaaa-aaaa"} {
		noTyped := e
		noTyped.Proof = proofOf(fp)
		noTyped.Confirmation = c
		if _, err := Enroll(noTyped, nil, t0); !errors.Is(err, ErrConfirmation) {
			t.Fatalf("typed %q with a valid binding: %v", c, err)
		}
	}
}

// Accepting a rotation without a wallet proof clears it (the new identity has
// none); with one it must name the NEW fingerprint.
//
// spec: SPO-Xparty-INV-042
func TestApplyRotationWalletProof(t *testing.T) {
	old, next := mk(1, "old"), mk(2, "new")
	bob := enrolledOf(old, "bob", RoleSigner)
	bob.Proof = proofOf(old.id.Fingerprint())
	r := mkRotation(old, next, "stmt")
	conf := typed(next.id.Fingerprint())
	_, np, err := ApplyRotation(r, RotationAcceptance{Confirmation: conf}, []Party{bob}, t0)
	if err != nil || np.Proof != nil {
		t.Fatalf("without a binding: relay %+v, %v", np.Proof, err)
	}
	_, np, err = ApplyRotation(r, RotationAcceptance{Confirmation: conf, Proof: proofOf(next.id.Fingerprint())}, []Party{bob}, t0)
	if err != nil || np.Proof == nil || np.Proof.Device != next.id.Fingerprint() {
		t.Fatalf("with a binding: relay %+v, %v", np.Proof, err)
	}
	if _, _, err := ApplyRotation(r, RotationAcceptance{Confirmation: conf, Proof: proofOf(old.id.Fingerprint())}, []Party{bob}, t0); !errors.Is(err, ErrWalletProof) {
		t.Fatalf("a binding of the old identity: %v", err)
	}
}
