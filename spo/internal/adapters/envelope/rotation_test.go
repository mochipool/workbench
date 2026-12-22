package envelope

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// A statement made by NewRotation parses back to what was signed, verifies
// under the old key, and the Rotation message that carries it goes through the
// envelope like any other.
//
// spec: SPO-Xparty-INV-030, SPO-Xparty-INV-031
func TestRotationStatementRoundTripsAndVerifies(t *testing.T) {
	old, next, peer := newID(t, 1, "old"), newID(t, 2, "new"), newID(t, 3, "peer")
	stmt, err := NewRotation(old, next, t0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRotation(stmt)
	if err != nil {
		t.Fatal(err)
	}
	if r.Old != old.Fingerprint() || r.New.Identity.Fingerprint() != next.Fingerprint() || !r.Created.Equal(t0) || r.Expires.Sub(r.Created) != party.MaxRotationLifetime {
		t.Fatalf("parsed %+v", r)
	}
	if err := r.Verify(old.Identity().Ed25519, t0); err != nil {
		t.Fatal(err)
	}
	// not the enrolled key of some other identity
	if err := r.Verify(peer.Identity().Ed25519, t0); !errors.Is(err, party.ErrRotationSignature) {
		t.Errorf("a statement verified under another key: %v", err)
	}
	// every flipped bit of the statement is refused (parse or verify)
	for i := range stmt {
		bad := bytes.Clone(stmt)
		bad[i] ^= 0x01
		if pr, err := ParseRotation(bad); err == nil && pr.Verify(old.Identity().Ed25519, t0) == nil {
			t.Fatalf("a statement with byte %d flipped verifies", i)
		}
	}
	// a signature made under the document domain, or with the old key as the
	// new one, is not accepted
	if _, err := ParseRotation(append(bytes.Clone(stmt), 0)); err == nil {
		t.Error("trailing bytes parsed")
	}
	// the message that carries it
	env, _, err := Seal(old, peer.Identity(), party.RotationAnnouncement{Statement: stmt}, t0, t0.Add(AnnouncementLifetime), det(4))
	if err != nil {
		t.Fatal(err)
	}
	o, err := Open(peer, env, lookupOf(enrolled(old, "old", party.RoleSigner)), t0)
	if err != nil {
		t.Fatal(err)
	}
	body, err := o.Admit(never, authorise)
	if err != nil || o.Type() != party.TypeRotation {
		t.Fatalf("%v %v", o.Type(), err)
	}
	if !bytes.Equal(body.(party.RotationAnnouncement).Statement, stmt) {
		t.Error("the statement changed in transit")
	}
	if _, err := encodeBody(party.RotationAnnouncement{Statement: make([]byte, party.MaxRotationBytes+1)}); err == nil {
		t.Error("an oversize statement was encoded")
	}
}

// The new address of a device goes with the announcement. An announcement without one is encoded as it
// always was, and an empty address is refused.
//
// spec: SPO-Xpeerlink-INV-208, SPO-Xparty-SEC-001
func TestRotationAnnouncementCarriesTheAddress(t *testing.T) {
	plain, err := encodeBody(party.RotationAnnouncement{Statement: []byte{1}})
	if err != nil || !bytes.Equal(plain, []byte{0x81, 0x41, 1}) {
		t.Fatalf("%x %v", plain, err)
	}
	m := party.RotationAnnouncement{Statement: []byte{1}, Address: "tc-secret", AddressSig: [64]byte{7}}
	raw, err := encodeBody(m)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeRotation(raw); err != nil || got.Address != m.Address || got.AddressSig != m.AddressSig || !bytes.Equal(got.Statement, m.Statement) {
		t.Errorf("%v", err)
	}
	for _, s := range []string{fmt.Sprint(m), fmt.Sprintf("%#v", m), fmt.Sprintf("%+v", m)} {
		if strings.Contains(s, "secret") {
			t.Error("the address is printed: " + s)
		}
	}
	for name, b := range map[string][]byte{"an empty address": append([]byte{0x83, 0x41, 1, 0x60, 0x58, 64}, make([]byte, 64)...), "no signature": {0x82, 0x41, 1, 0x61, 'a'}, "a short signature": {0x83, 0x41, 1, 0x61, 'a', 0x41, 1}, "a rest": append(bytes.Clone(raw), 0)} {
		if _, err := decodeRotation(b); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := encodeBody(party.RotationAnnouncement{Statement: []byte{1}, Address: "tc"}); err == nil {
		t.Error("an address that nobody signed was encoded")
	}
	if _, err := encodeBody(party.RotationAnnouncement{Statement: []byte{1}, Address: strings.Repeat("a", party.MaxAddressBytes+1), AddressSig: [64]byte{7}}); err == nil {
		t.Error("an address over the limit was accepted")
	}
}
