package sharedwallet

import (
	"bytes"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
)

func members(names ...string) (out []Member) {
	for _, n := range names {
		out = append(out, Member{Name: n, Key: [32]byte{n[0], 1}})
	}
	return out
}

// The address depends on the keys and the count, not on names or order.
//
// spec: SPO-Xparty-PRE-302
func TestAddressIsTheMembersKeys(t *testing.T) {
	w, err := New(2, members("alice", "bob", "carol"))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := w.Address(0)
	ms := members("carol", "alice", "bob")
	ms[0].Name = "third"
	o, _ := New(2, ms)
	if b, _ := o.Address(0); a == "" || a != b {
		t.Errorf("%s and %s", a, b)
	}
	three, _ := New(3, members("alice", "bob", "carol"))
	swapped, _ := New(2, members("alice", "bob", "dave"))
	for _, x := range []Wallet{three, swapped} {
		if b, _ := x.Address(0); b == a {
			t.Error("another wallet has the same address")
		}
	}
	// What cardano-cli reads is the script whose hash is in the address.
	s, err := nativescript.FromJSON(w.ScriptJSON())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := AddressOf(s, 0); b != a {
		t.Errorf("the script file has the address %s, want %s", b, a)
	}
	back, err := Parse(w.Render())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := back.Address(0); b != a {
		t.Errorf("read back: %s", b)
	}
}

// spec: SPO-Xparty-PRE-302, SPO-Xparty-OUT-302
func TestRefusals(t *testing.T) {
	twice := members("alice", "bob")
	twice[1].Key = twice[0].Key
	for name, f := range map[string]func() error{
		"one member":      func() error { _, err := New(1, members("alice")); return err },
		"none signs":      func() error { _, err := New(0, members("alice", "bob")); return err },
		"too many sign":   func() error { _, err := New(3, members("alice", "bob")); return err },
		"one key twice":   func() error { _, err := New(2, twice); return err },
		"a cold key name": func() error { _, err := New(1, members("alice", "bob.node")); return err },
	} {
		if err := f(); !errors.Is(err, ErrWallet) {
			t.Errorf("%s: %v", name, err)
		}
	}
	w, _ := New(2, members("alice", "bob", "carol"))
	for _, names := range [][]string{nil, {"alice"}, {"alice", "alice"}, {"alice", "dave"}, {"alice", "bob", "carol"}} {
		if _, err := w.Signers(names); !errors.Is(err, ErrWallet) {
			t.Errorf("signers %v: %v", names, err)
		}
	}
	if ms, err := w.Signers([]string{"carol", "alice"}); err != nil || len(ms) != 2 {
		t.Errorf("%v, %v", ms, err)
	}
	all, _ := New(3, members("alice", "bob", "carol"))
	if ms, err := all.Signers(nil); err != nil || len(ms) != 3 {
		t.Errorf("all: %v, %v", ms, err)
	}
}

// The stake part is asked for, changes the address, and is the same script: who may
// spend decides about the rewards and the votes too. A wallet made before it exists
// keeps its address and its file.
//
// spec: SPO-Xparty-PRE-603
func TestTheStakePartIsTheSameScript(t *testing.T) {
	w, err := New(2, members("alice", "bob", "carol"))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := w.Address(0)
	if bytes.Contains(w.Render(), []byte("staked")) {
		t.Error("the file of a wallet without a stake part changed")
	}
	if _, err := w.StakeAddress(0); !errors.Is(err, ErrNoStake) {
		t.Errorf("a stake address without a stake part: %v", err)
	}
	w.Staked = true
	a, err := w.Address(0)
	if err != nil || a == plain {
		t.Fatal(a, err)
	}
	h := w.ScriptHash()
	_, b, err := chain.Bech32Decode(string(a))
	if err != nil || len(b) != 57 || b[0] != 0x30 || !bytes.Equal(b[1:29], h[:]) || !bytes.Equal(b[29:], h[:]) {
		t.Errorf("the address is %x: %v", b, err)
	}
	sa, err := w.StakeAddress(1)
	hrp, b, err2 := chain.Bech32Decode(string(sa))
	if err != nil || err2 != nil || hrp != "stake" || b[0] != 0xf1 || !bytes.Equal(b[1:], h[:]) {
		t.Errorf("the stake address is %s %x: %v %v", hrp, b, err, err2)
	}
	back, err := Parse(w.Render())
	if err != nil || !back.Staked {
		t.Fatalf("read back: %+v %v", back, err)
	}
	if c, _ := back.Address(0); c != a {
		t.Errorf("read back: %s", c)
	}
}
