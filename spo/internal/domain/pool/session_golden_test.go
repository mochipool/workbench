package pool

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// goldenSession compares got with a file of testdata. The files were written by the code
// before the signing session became an aggregate of its own (issue 68) and are not
// written anew by a change of it: SPO_WRITE_GOLDEN=1 is for a new file only.
func goldenSession(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	want, err := os.ReadFile(p)
	if os.IsNotExist(err) && os.Getenv("SPO_WRITE_GOLDEN") == "1" {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs:\n%s", name, got)
	}
}

func fixedSigner(name string) signer {
	seed := sha256.Sum256([]byte("golden " + name))
	return signer{ed25519.NewKeyFromSeed(seed[:])}
}

func hashedID(cbor []byte) (chain.TxID, error) { return sha256.Sum256(cbor), nil }

func goldenBody() txbuild.TxBody {
	cbor := []byte("the bytes of a transaction")
	return txbuild.TxBody{CBOR: cbor, ID: sha256.Sum256(cbor)}
}

func goldenCollection(t *testing.T, typ signing.Type) signing.Session {
	t.Helper()
	c, err := OpenCollection(signing.Session{ID: 1700000000, Type: typ, TTL: 1000, PayName: "pay", PayAmount: 505_000_000, PayReturn: 100,
		Body: goldenBody(), HardwareWalletIncluded: true, Slots: []signing.Slot{
			{Name: "mypool.node", Role: custody.RolePoolCold, KeyHash: fixedSigner("cold").hash()},
			{Name: "pay", Role: custody.RolePayment, KeyHash: fixedSigner("pay").hash()},
			{Name: "alice.staking", Role: custody.RoleStake, KeyHash: fixedSigner("alice").hash(), PartyFingerprint: identity.Fingerprint{9, 8, 7}},
			{Name: "bob.staking", Role: custody.RoleStake, KeyHash: fixedSigner("bob").hash()},
		}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []signing.Fill{{Slot: "pay", Witness: fixedSigner("pay").witness(goldenBody())},
		{Slot: "bob.staking", Witness: fixedSigner("bob").witness(goldenBody()), Unauthenticated: true}} {
		f.ExpectVersion = c.Version
		if c, err = c.Fill(f, 10); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func goldenDescriptor(t *testing.T) *Descriptor {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "descriptor-marker.after.json"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := ParseDescriptor(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// spec: SPO-05c-OUT-002, SPO-Xparty-INV-840
func TestGoldenDescriptorWithARegistrationInProgress(t *testing.T) {
	d := goldenDescriptor(t)
	before := d.Render()
	c := goldenCollection(t, signing.PoolRegistration)
	d.SetCollection(c)
	goldenSession(t, "session-descriptor.json", d.Render())

	// Read and written back, byte for byte.
	back, err := ParseDescriptor(d.Render())
	if err != nil {
		t.Fatal(err)
	}
	got, err := back.Collection(hashedID)
	if err != nil || got == nil {
		t.Fatalf("%v %v", got, err)
	}
	back.SetCollection(*got)
	goldenSession(t, "session-descriptor.json", back.Render())

	// One more change of the session.
	next, err := got.Fill(signing.Fill{Slot: "alice.staking", Witness: fixedSigner("alice").witness(goldenBody()), ExpectVersion: got.Version}, 10)
	if err != nil {
		t.Fatal(err)
	}
	back.SetCollection(next)
	goldenSession(t, "session-descriptor-filled.json", back.Render())

	// Without a session the descriptor is what it was.
	back.ClearCollection()
	if !bytes.Equal(back.Render(), before) {
		t.Errorf("clearing left:\n%s", back.Render())
	}
}

// A registration that upstream's 05c opened: no version, no body hash, and slots
// that name no key. The first change writes what this program adds, and leaves
// every key that 05c and 05d read.
//
// spec: SPO-05c-OUT-002, SPO-05d-IN-002, SPO-Xparty-INV-840
func TestGoldenUpstreamRegistration(t *testing.T) {
	src := newODoc()
	src.setAny("id", 1700000000)
	src.setAny("type", "PoolRegistration")
	src.setAny("ttl", 1000)
	src.setAny("regPayName", "pay")
	env, _ := parseODoc(TxEnvelope(goldenBody().CBOR))
	src.set("txBody", env.renderCompact())
	src.set("witnesses", []byte(`{"mypool.node":{"witness":{}},"pay":{"witness":{}},"bob.staking":{"witness":{}}}`))
	src.setAny("regPayAmount", 505000000)
	src.setAny("regPayReturn", 100)
	src.setAny("hardwareWalletIncluded", "no")
	src.setAny("metadataFilesList", "mypool.metadata.json")
	d := goldenDescriptor(t)
	d.doc.set(FieldRegWitness, src.renderCompact())
	goldenSession(t, "session-upstream.json", d.Render())

	c, err := d.Collection(hashedID)
	if err != nil || c == nil {
		t.Fatal(err)
	}
	for i, k := range []string{"cold", "pay", "bob"} {
		c.Slots[i].KeyHash = fixedSigner(k).hash()
	}
	next, err := c.Fill(signing.Fill{Slot: "bob.staking", Witness: fixedSigner("bob").witness(goldenBody()), ExpectVersion: c.Version, Unauthenticated: true}, 10)
	if err != nil {
		t.Fatal(err)
	}
	d.SetCollection(next)
	goldenSession(t, "session-upstream-filled.json", d.Render())
}
