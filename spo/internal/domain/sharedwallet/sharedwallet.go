// Package sharedwallet is a payment address that M of N keys spend from: a native
// `atLeast` script over the payment keys of its members. Every member computes the
// same address from the same keys. It is pure.
package sharedwallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// MaxMembers bounds a wallet: each signature and key is paid for in every payment.
const MaxMembers = 16

// ErrWallet is every refusal of a shared wallet that cannot be used.
var ErrWallet = errors.New("invalid shared wallet")

// Member is one holder: a local name and the public payment key.
type Member struct {
	Name string
	Key  [32]byte
}

// Hash is the key hash in the script.
func (m Member) Hash() txbuild.KeyHash { return txbuild.HashKey(m.Key[:]) }

// Wallet is Required of Members.
type Wallet struct {
	Required int
	Members  []Member
	// Staked gives the address a stake part, and it is the same script: what M of the
	// members decide over the money they decide over its stake, with the same keys and
	// the same signatures. A wallet without it earns nothing and votes for nobody.
	Staked bool
}

// A member's name is the name of a slot, which has no suffix: `.node` and `.staking`
// ask for other keys.
var memberName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

// New checks a wallet. The order of the members does not matter for the address.
//
// spec: SPO-Xparty-PRE-302
func New(required int, members []Member) (Wallet, error) {
	if len(members) < 2 || len(members) > MaxMembers {
		return Wallet{}, fmt.Errorf("%w: it has %d members, and needs 2 to %d", ErrWallet, len(members), MaxMembers)
	}
	if required < 1 || required > len(members) {
		return Wallet{}, fmt.Errorf("%w: %d of %d signatures", ErrWallet, required, len(members))
	}
	names, keys := map[string]bool{}, map[[32]byte]bool{}
	for _, m := range members {
		if !memberName.MatchString(m.Name) {
			return Wallet{}, fmt.Errorf("%w: the member name %q (letters, digits, - and _)", ErrWallet, m.Name)
		}
		if names[m.Name] || keys[m.Key] {
			return Wallet{}, fmt.Errorf("%w: the member %s or its key is there twice", ErrWallet, m.Name)
		}
		names[m.Name], keys[m.Key] = true, true
	}
	return Wallet{Required: required, Members: slices.Clone(members)}, nil
}

// Script is the script, its keys in the order of their hashes.
func (w Wallet) Script() nativescript.Script {
	s := nativescript.Script{Kind: nativescript.AtLeast, Required: uint64(w.Required)}
	for _, m := range w.Members {
		s.Subs = append(s.Subs, nativescript.Script{Kind: nativescript.Sig, Key: nativescript.KeyHash(m.Hash())})
	}
	slices.SortFunc(s.Subs, func(a, b nativescript.Script) int { return bytes.Compare(a.Key[:], b.Key[:]) })
	return s
}

// ScriptJSON is the script as cardano-cli reads it.
func (w Wallet) ScriptJSON() []byte {
	type sig struct {
		Type    string `json:"type"`
		KeyHash string `json:"keyHash"`
	}
	doc := struct {
		Type     string `json:"type"`
		Required int    `json:"required"`
		Scripts  []sig  `json:"scripts"`
	}{Type: "atLeast", Required: w.Required}
	for _, s := range w.Script().Subs {
		doc.Scripts = append(doc.Scripts, sig{"sig", hex.EncodeToString(s.Key[:])})
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return append(b, '\n')
}

// AddressOf is the enterprise address of a native script. It has no stake part, so
// what it holds is delegated to nobody.
func AddressOf(s nativescript.Script, network uint8) (chain.Address, error) {
	return encode("addr", 0x70, s, 1, network)
}

// StakedAddressOf is the base address whose payment and stake part are both the script.
//
// spec: SPO-Xparty-PRE-603
func StakedAddressOf(s nativescript.Script, network uint8) (chain.Address, error) {
	return encode("addr", 0x30, s, 2, network)
}

// StakeAddressOf is the reward account that a native script guards.
func StakeAddressOf(s nativescript.Script, network uint8) (chain.StakeAddress, error) {
	t, err := encode("stake", 0xf0, s, 1, network)
	return chain.StakeAddress(t), err
}

func encode(hrp string, header byte, s nativescript.Script, times int, network uint8) (chain.Address, error) {
	h := nativescript.Hash(0, s.Encode())
	if network != 1 {
		hrp += "_test"
	}
	t, err := chain.Bech32Encode(hrp, append([]byte{header | network&0x0f}, bytes.Repeat(h[:], times)...))
	return chain.Address(t), err
}

// ScriptHash is the hash of the script: the payment credential, and with Staked the
// stake credential too.
func (w Wallet) ScriptHash() [28]byte { return nativescript.Hash(0, w.Script().Encode()) }

// Address is the address of the wallet.
func (w Wallet) Address(network uint8) (chain.Address, error) {
	if w.Staked {
		return StakedAddressOf(w.Script(), network)
	}
	return AddressOf(w.Script(), network)
}

// ErrNoStake: the wallet was made without a stake part, and its address cannot get one.
var ErrNoStake = errors.New("this shared wallet has no stake part, and its address cannot get one: make a second one from the same members with a stake part, and send what this one holds there")

// StakeAddress is the reward account of a wallet with a stake part.
func (w Wallet) StakeAddress(network uint8) (chain.StakeAddress, error) {
	if !w.Staked {
		return "", ErrNoStake
	}
	return StakeAddressOf(w.Script(), network)
}

// Signers picks exactly Required members by name. Without names it is every member
// when all must sign, and otherwise a refusal: who signs is decided before the
// transaction is built, because the fee counts the signatures.
func (w Wallet) Signers(names []string) ([]Member, error) {
	if len(names) == 0 && w.Required == len(w.Members) {
		return slices.Clone(w.Members), nil
	}
	out, err := w.named(names)
	if err != nil {
		return nil, err
	}
	if len(out) != w.Required {
		return nil, fmt.Errorf("%w: name the %d members who sign, there are %d named", ErrWallet, w.Required, len(out))
	}
	return out, nil
}

func (w Wallet) named(names []string) ([]Member, error) {
	var out []Member
	for _, n := range names {
		i := slices.IndexFunc(w.Members, func(m Member) bool { return m.Name == n })
		if i < 0 {
			return nil, fmt.Errorf("%w: no member is called %q", ErrWallet, n)
		}
		if slices.Contains(out, w.Members[i]) {
			return nil, fmt.Errorf("%w: %s is named twice", ErrWallet, n)
		}
		out = append(out, w.Members[i])
	}
	return out, nil
}

// Asked picks the members who are asked to sign a payment whose signatures are
// collected: every member when none is named, and never fewer than Required. The first
// Required of them to sign are enough, and the fee counts that many.
//
// spec: SPO-Xparty-INV-605
func (w Wallet) Asked(names []string) ([]Member, error) {
	if len(names) == 0 {
		return slices.Clone(w.Members), nil
	}
	out, err := w.named(names)
	if err == nil && len(out) < w.Required {
		err = fmt.Errorf("%w: name at least the %d members who must sign, there are %d named", ErrWallet, w.Required, len(out))
	}
	return out, err
}

type doc struct {
	Required int      `json:"required"`
	Staked   bool     `json:"staked,omitempty"`
	Members  []docMem `json:"members"`
}

type docMem struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// Render is the stored form.
func (w Wallet) Render() []byte {
	d := doc{Required: w.Required, Staked: w.Staked}
	for _, m := range w.Members {
		d.Members = append(d.Members, docMem{m.Name, hex.EncodeToString(m.Key[:])})
	}
	b, _ := json.MarshalIndent(d, "", "  ")
	return append(b, '\n')
}

// Parse reads the stored form.
func Parse(b []byte) (Wallet, error) {
	var d doc
	if err := json.Unmarshal(b, &d); err != nil {
		return Wallet{}, fmt.Errorf("%w: %v", ErrWallet, err)
	}
	var ms []Member
	for _, m := range d.Members {
		k, err := hex.DecodeString(m.Key)
		if err != nil || len(k) != 32 {
			return Wallet{}, fmt.Errorf("%w: the key of %s", ErrWallet, m.Name)
		}
		ms = append(ms, Member{Name: m.Name, Key: [32]byte(k)})
	}
	w, err := New(d.Required, ms)
	w.Staked = d.Staked
	return w, err
}
