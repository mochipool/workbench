package peerlink_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/test/plainstore"
)

// maker makes keys of one repeated byte, a new one each time.
type maker struct {
	made int
	fail error
}

func (m *maker) NewLinkKey() (*ports.Secret, error) {
	if m.fail != nil {
		return nil, m.fail
	}
	m.made++
	return secret.TryTake(bytes.Repeat([]byte{byte(m.made)}, 32))
}

// interleaved is a store that another device of the workspace writes to right
// before each of this device's transactions.
type interleaved struct {
	ports.NamedStore
	before func()
}

func (s interleaved) Update(ctx context.Context, f func(ports.NamedWriter) error) error {
	s.before()
	return s.NamedStore.Update(ctx, f)
}

func openStore(t *testing.T) *plainstore.Store {
	t.Helper()
	st, err := plainstore.OpenTestnet(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func putKey(t *testing.T, st ports.NamedStore, ref ports.NamedRef, b byte) {
	t.Helper()
	k, err := secret.TryTake(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	if err := st.Update(context.Background(), func(w ports.NamedWriter) error { return w.PutSecret(ref, k) }); err != nil {
		t.Fatal(err)
	}
}

// keyByte is the first byte of a stored key, 0 for none.
func keyByte(t *testing.T, st *plainstore.Store, ref ports.NamedRef) (out byte) {
	t.Helper()
	k, err := st.Open(context.Background(), ref)
	if errors.Is(err, ports.ErrNotFound) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	if err := k.Use(func(b []byte) error { out = b[0]; return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

// A key that another device stores between this device's look and its write is
// kept, and the other key is still made.
//
// spec: SPO-Xpeerlink-INV-401
func TestAKeyThatAppearsBetweenLookAndWriteIsKept(t *testing.T) {
	ctx, st, m := context.Background(), openStore(t), &maker{}
	raced := interleaved{st, func() { putKey(t, st, peerport.OwnPSK, 0xaa) }}
	if err := (peerlink.EnsureLinkKeys{Store: raced, Keys: m}).Run(ctx, peerlink.LinkKeysRequest{NewNode: true, PSK: true}); err != nil {
		t.Fatal(err)
	}
	if n, p := keyByte(t, st, peerport.OwnNodeKey), keyByte(t, st, peerport.OwnPSK); n != 1 || p != 0xaa || m.made != 1 {
		t.Errorf("node key %x, pre-shared key %x, %d made", n, p, m.made)
	}

	st, m = openStore(t), &maker{}
	raced = interleaved{st, func() { putKey(t, st, peerport.OwnNodeKey, 0xbb) }}
	if err := (peerlink.EnsureLinkKeys{Store: raced, Keys: m}).Run(ctx, peerlink.LinkKeysRequest{NewNode: true}); err != nil {
		t.Fatal(err)
	}
	if n := keyByte(t, st, peerport.OwnNodeKey); n != 0xbb || m.made != 0 {
		t.Errorf("node key %x, %d made", n, m.made)
	}
}

// spec: SPO-Xpeerlink-INV-401
func TestEnsureLinkKeys(t *testing.T) {
	ctx, st, m := context.Background(), openStore(t), &maker{}
	uc := peerlink.EnsureLinkKeys{Store: st, Keys: m}
	// a node key is made only when asked for, and nothing is written without one
	if err := uc.Run(ctx, peerlink.LinkKeysRequest{PSK: true}); !errors.Is(err, peerlink.ErrNoNodeKey) || m.made != 0 {
		t.Errorf("%v, %d made", err, m.made)
	}
	// a failure of the maker leaves neither key
	m.fail = errors.New("no memory")
	if err := uc.Run(ctx, peerlink.LinkKeysRequest{NewNode: true, PSK: true}); !errors.Is(err, m.fail) || keyByte(t, st, peerport.OwnNodeKey) != 0 {
		t.Errorf("%v", err)
	}
	m.fail = nil
	for range 2 {
		if err := uc.Run(ctx, peerlink.LinkKeysRequest{NewNode: true, PSK: true}); err != nil {
			t.Fatal(err)
		}
	}
	if m.made != 2 || keyByte(t, st, peerport.OwnNodeKey) != 1 || keyByte(t, st, peerport.OwnPSK) != 2 {
		t.Errorf("%d made", m.made)
	}
	// with both there, no transaction is opened
	uc.Store = interleaved{st, func() { t.Error("a write for keys that exist") }}
	if err := uc.Run(ctx, peerlink.LinkKeysRequest{PSK: true}); err != nil {
		t.Fatal(err)
	}
}

// An address that another device stores between this device's look and its write is
// kept with the key that it names; a renewal replaces both, together.
//
// spec: SPO-Xpeerlink-INV-820
func TestAnAddressThatAppearsMeanwhileIsKept(t *testing.T) {
	ctx, st := context.Background(), openStore(t)
	secretOf := func(b byte) *ports.Secret {
		k, err := secret.TryTake(bytes.Repeat([]byte{b}, 32))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		return k
	}
	raced := interleaved{st, func() {
		putKey(t, st, peerport.OwnPSK, 0xaa)
		putKey(t, st, peerport.OwnAddress, 0xab)
	}}
	if stored, err := (peerlink.StoreLinkAddress{Store: raced}).Run(ctx, secretOf(1), secretOf(2), false); err != nil || stored {
		t.Fatalf("stored %v, %v", stored, err)
	}
	if a, k := keyByte(t, st, peerport.OwnAddress), keyByte(t, st, peerport.OwnPSK); a != 0xab || k != 0xaa {
		t.Errorf("address %x, key %x", a, k)
	}
	if stored, err := (peerlink.StoreLinkAddress{Store: st}).Run(ctx, secretOf(1), secretOf(2), true); err != nil || !stored {
		t.Fatalf("stored %v, %v", stored, err)
	}
	if a, k := keyByte(t, st, peerport.OwnAddress), keyByte(t, st, peerport.OwnPSK); a != 1 || k != 2 {
		t.Errorf("after a renewal: address %x, key %x", a, k)
	}
}
