package owners_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/owners"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/labels"
	"github.com/mochipool/workbench/spo/test/plainstore"
)

var ctx = context.Background()

func vk(typ, label string) []byte {
	sum := sha256.Sum256([]byte("owners test " + label))
	pub := ed25519.NewKeyFromSeed(sum[:]).Public().(ed25519.PublicKey)
	return []byte(fmt.Sprintf(`{"type":%q,"description":"","cborHex":"5820%s"}`, typ, hex.EncodeToString(pub)))
}

func open(t *testing.T) *plainstore.Store {
	t.Helper()
	st, err := plainstore.OpenTestnet(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// wallet stores the verification keys of a wallet, made from its key name.
func wallet(t *testing.T, st ports.NamedStore, name, key string, stake bool) {
	t.Helper()
	if err := st.Update(ctx, func(w ports.NamedWriter) error {
		if err := w.Put(ports.NamedRef{Name: name + ".payment", Kind: ports.AddrVKey}, vk("PaymentVerificationKeyShelley_ed25519", key)); err != nil || !stake {
			return err
		}
		return w.Put(ports.NamedRef{Name: name, Kind: ports.StakingVKey}, vk("StakeVerificationKeyShelley_ed25519", key))
	}); err != nil {
		t.Fatal(err)
	}
}

func has(t *testing.T, st ports.NamedStore, name string) (ok bool) {
	t.Helper()
	if err := st.View(ctx, func(r ports.NamedReader) (err error) {
		ok, err = r.Exists(ports.NamedRef{Name: name + ".payment", Kind: ports.AddrVKey})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return ok
}

// spec: SPO-Xcustody-IF-014
func TestStem(t *testing.T) {
	for in, want := range map[string]string{"apay": "apay", "apay.payment": "apay", "apay.staking": "apay", ".payment": ".payment", "a.b": "a.b"} {
		if got := owners.Stem(identity.OwnerWallet, in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if got := owners.Stem(identity.OwnerPool, "p.payment"); got != "p.payment" {
		t.Errorf("a pool: %s", got)
	}
}

// otherWriter is a store that another holder of the workspace writes to right
// before a transaction of this command.
type otherWriter struct {
	ports.Store
	before func()
}

func (s otherWriter) Update(c context.Context, f func(ports.Writer) error) error {
	s.before()
	return s.Store.Update(c, f)
}

// The name is looked for in the transaction that gives it: one that another
// writer took a moment before is refused, and both wallets stay.
//
// spec: SPO-Xidentity-IF-003
func TestRenameLooksAndWritesTogether(t *testing.T) {
	st := open(t)
	wallet(t, st, "a", "a", true)
	if err := (owners.Rename{Store: st.Anchor()}).Run(ctx, identity.OwnerWallet, "a.payment", "b.staking"); err != nil || has(t, st, "a") || !has(t, st, "b") {
		t.Fatalf("%v", err)
	}
	raced := otherWriter{st.Anchor(), func() { wallet(t, st, "c", "c", false) }}
	if err := (owners.Rename{Store: raced}).Run(ctx, identity.OwnerWallet, "b", "c"); !errors.Is(err, labels.ErrLabelTaken) || !has(t, st, "b") || !has(t, st, "c") {
		t.Fatalf("%v", err)
	}
}

// A name that no owner has is refused also when the new name is the same one: a
// success would say that the owner is there.
//
// spec: SPO-Xidentity-IF-003
func TestRenameToTheSameNameLooksForTheOwner(t *testing.T) {
	st := open(t)
	wallet(t, st, "a", "a", true)
	rn := owners.Rename{Store: st.Anchor()}
	if err := rn.Run(ctx, identity.OwnerWallet, "nosuch", "nosuch"); !errors.Is(err, ports.ErrNotFound) {
		t.Errorf("a name nobody has: %v", err)
	}
	if err := rn.Run(ctx, identity.OwnerWallet, "a.payment", "a"); err != nil || !has(t, st, "a") {
		t.Errorf("a name the owner has already: %v", err)
	}
}

// The member sets are compared in the transaction that records the alias.
//
// spec: SPO-Xidentity-IF-004
func TestMergeLooksAndWritesTogether(t *testing.T) {
	dir, st := open(t), open(t)
	wallet(t, dir, "x", "a", true)
	wallet(t, st, "a", "a", true)
	other, ok, err := owners.FindIn{Source: dir}.Run(ctx, identity.OwnerWallet, "x")
	if err != nil || !ok || len(other.Members) != 2 {
		t.Fatalf("%+v %v %v", other, ok, err)
	}
	if _, ok, err := (owners.FindIn{Source: dir}).Run(ctx, identity.OwnerWallet, "nobody"); ok || err != nil {
		t.Errorf("%v %v", ok, err)
	}
	if err := (owners.Merge{Store: st.Anchor()}).Run(ctx, identity.OwnerWallet, "a.payment", other); err != nil {
		t.Fatal(err)
	}
	// the owner is another one by the time of the write
	raced := otherWriter{st.Anchor(), func() {
		if err := (owners.Rename{Store: st.Anchor()}).Run(ctx, identity.OwnerWallet, "a", "old"); err != nil {
			t.Fatal(err)
		}
		wallet(t, st, "a", "someone else", true)
	}}
	if err := (owners.Merge{Store: raced}).Run(ctx, identity.OwnerWallet, "a", other); !errors.Is(err, labels.ErrMergeDiffers) {
		t.Errorf("%v", err)
	}
}
