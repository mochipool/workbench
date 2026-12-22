// Package peerproof holds the rules about the wallet proof of another party
// (ADR 0014 decision 2; spec Xparty "Wallet proof of a party"): whether a
// binding a party gave is evidence for its record, and whether its wallet key may
// be recorded. It is pure: no I/O, no clock of its own and
// no private key.
//
// The evidence never grants authority. A party is enrolled by the typed
// fingerprint check (SPO-Xparty-PR-001); the binding shows that the holder of a
// wallet key vouches for that device. The envelope is sealed to the party's
// device, and a witness is checked against the slot's own key hash.
package peerproof

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
)

// MaxDevicesPerWalletKey is how many active enrolled parties may share one wallet
// key (ADR 0014 decision 5).
const MaxDevicesPerWalletKey = 8

// NetworkAny is the network argument of Verify that checks no network.
const NetworkAny = -1

// Refusals.
var (
	// ErrEvidence: the binding is not valid evidence for this party; the reason
	// from walletproof is wrapped.
	ErrEvidence = errors.New("peerproof: the binding is not valid evidence for this party")
	// ErrTooLarge: the statement or the key is empty or over its bound; nothing
	// was parsed.
	ErrTooLarge = errors.New("peerproof: the statement or the key is empty or over its bound")
	// ErrNetwork: the address the wallet signed for is on another network than
	// the workspace's.
	ErrNetwork = errors.New("peerproof: the binding's address is on another network")
	// ErrColdKey: the wallet key is, or may be, a cold key: its role history in
	// this store is cold, holds another role than payment and stake, or cannot be
	// read, or it is a pool id named in a scope.
	ErrColdKey = errors.New("peerproof: the wallet key is or may be a cold key and is never a wallet key of a party")
	// ErrTooManyDevices: the wallet key is the wallet proof of
	// MaxDevicesPerWalletKey other active parties already.
	ErrTooManyDevices = errors.New("peerproof: the wallet key is already the wallet proof of 8 other active parties")
	// ErrOlder: the binding is older (an earlier from) than the one recorded for
	// the same wallet key.
	ErrOlder = errors.New("peerproof: the binding is older than the one recorded for that wallet key")
)

// Evidence is a binding that verified for a party: its wallet proof and the
// form of the address the wallet signed for.
type Evidence struct {
	Proof party.WalletProof
	Part  walletproof.AddressPart
}

// Verify is the evidence check of SPO-Xparty-PRE-008 that needs no store:
// the sizes before anything is parsed, the strict parse, walletproof.VerifyBinding
// for device on the clock now with the policy (signature, key hash, canonical
// payload, window, lifetime), and, when the header carries an address rather
// than the bare key hash, its network id equal to network (NetworkAny checks
// none). device is the fingerprint the caller computed from the identity being
// enrolled, never one read from the binding.
func Verify(sign1, coseKey []byte, device party.Fingerprint, now int64, pol walletproof.Policy, network int) (Evidence, error) {
	if len(sign1) == 0 || len(sign1) > walletproof.MaxSign1Bytes || len(coseKey) == 0 || len(coseKey) > walletproof.MaxKeyBytes {
		return Evidence{}, fmt.Errorf("%w: %w: statement %d bytes (1 to %d), key %d bytes (1 to %d)", ErrEvidence, ErrTooLarge,
			len(sign1), walletproof.MaxSign1Bytes, len(coseKey), walletproof.MaxKeyBytes)
	}
	st, err := walletproof.ParseStatement(sign1)
	if err != nil {
		return Evidence{}, fmt.Errorf("%w: %w", ErrEvidence, err)
	}
	vkey, err := walletproof.ParseCOSEKey(coseKey)
	if err != nil {
		return Evidence{}, fmt.Errorf("%w: %w", ErrEvidence, err)
	}
	vb, err := walletproof.VerifyBinding(st, vkey, device, now, pol)
	if err != nil {
		return Evidence{}, fmt.Errorf("%w: %w", ErrEvidence, err)
	}
	if network != NetworkAny && vb.AddressPart() != walletproof.PartKeyHash {
		// an address form: its header byte's low nibble is the network id
		if got := int(st.Address()[0] & 0x0f); got != network {
			return Evidence{}, fmt.Errorf("%w: %w: network id %d, the workspace's is %d", ErrEvidence, ErrNetwork, got, network)
		}
	}
	if network != NetworkAny && network != 0 && network != 1 {
		return Evidence{}, fmt.Errorf("%w: %w: the workspace's network id %d is not 0 or 1", ErrEvidence, ErrNetwork, network)
	}
	b := vb.Binding()
	return Evidence{
		Proof: party.WalletProof{WalletKey: party.WalletKey(vb.Key()), Device: b.Device, From: b.From, Until: b.Until,
			Statement: bytes.Clone(sign1), Key: bytes.Clone(coseKey)},
		Part: vb.AddressPart(),
	}, nil
}

// CheckKeyHistory is the cold-key rule for a peer's wallet key (h, known and err
// are keyport.RoleHistoryOf's answer): a key this store has no history of passes,
// because it lives in the other party's wallet; a known history with a cold role
// or any role other than payment and stake, a history of another identity and
// one that cannot be read are ErrColdKey.
func CheckKeyHistory(k party.WalletKey, h custody.RoleHistory, known bool, err error) error {
	id, rerr := identity.NewRef(identity.KindKeyHash, k[:])
	if rerr != nil {
		return fmt.Errorf("%w: %w", ErrColdKey, rerr)
	}
	// The role is a stand-in: CheckHistory reads the history, not the label.
	wk, rerr := proofkey.FromRef(custody.KeyRef{Role: custody.RolePayment, Identity: id})
	if rerr != nil {
		return fmt.Errorf("%w: %w", ErrColdKey, rerr)
	}
	if cerr := wk.CheckHistoryAllowingUnknown(h, known, err); cerr != nil {
		return fmt.Errorf("%w: %w", ErrColdKey, cerr)
	}
	return nil
}

// IsPoolID reports whether k is the id of a pool named in the scope of any
// party (the scope keeps pools in bech32). A pool id is the hash of a cold key.
func IsPoolID(k party.WalletKey, existing []party.Party) bool {
	for _, p := range existing {
		for _, s := range p.Scope.Pools {
			if id, err := chain.ParsePoolBech32(s); err == nil && [28]byte(id) == [28]byte(k) {
				return true
			}
		}
	}
	return false
}

// CheckClaim checks a wallet key against the registry: it is not a pool id named
// in any party's scope, and fewer than MaxDevicesPerWalletKey active parties other
// than self have it. It returns the names of the active parties other than self
// that share it, for the operator.
func CheckClaim(k party.WalletKey, self party.Fingerprint, existing []party.Party) ([]string, error) {
	if IsPoolID(k, existing) {
		return nil, fmt.Errorf("%w: it is the id of a pool named in a scope", ErrColdKey)
	}
	var shared []string
	for _, p := range existing {
		if p.Fingerprint != self && p.Active() && p.Proof != nil && p.Proof.WalletKey == k {
			shared = append(shared, p.Name)
		}
	}
	if len(shared) >= MaxDevicesPerWalletKey {
		return shared, fmt.Errorf("%w: %v", ErrTooManyDevices, shared)
	}
	return shared, nil
}

// CheckUpdate compares a new wallet proof with the one recorded: same reports
// the same statement again (no change); under the same wallet key a binding with
// an earlier from is ErrOlder.
func CheckUpdate(cur *party.WalletProof, next party.WalletProof) (same bool, err error) {
	if cur == nil || cur.Unverified != "" {
		return false, nil // nothing verified to compare with: the new binding repairs it
	}
	if cur.WalletKey == next.WalletKey && bytes.Equal(cur.Statement, next.Statement) && bytes.Equal(cur.Key, next.Key) {
		return true, nil
	}
	if cur.WalletKey == next.WalletKey && next.From < cur.From {
		return false, fmt.Errorf("%w: it starts at %d, the recorded one at %d", ErrOlder, next.From, cur.From)
	}
	return false, nil
}

// Reverify checks a stored wallet proof again: the evidence verifies for
// device at its own from with the default policy, and says exactly the wallet
// key, device and window recorded.
func Reverify(r party.WalletProof, device party.Fingerprint) error {
	if err := party.CheckWalletProof(&r, device); err != nil {
		return err
	}
	ev, err := Verify(r.Statement, r.Key, device, r.From, walletproof.DefaultPolicy(), NetworkAny)
	if err != nil {
		return err
	}
	if ev.Proof.WalletKey != r.WalletKey || ev.Proof.From != r.From || ev.Proof.Until != r.Until || ev.Proof.Device != r.Device {
		return fmt.Errorf("%w: the record does not say what its evidence says", ErrEvidence)
	}
	return nil
}

// Recheck is Reverify for a load: an error is a stored wallet proof that
// cannot be this party's or says something its evidence does not (a damaged or
// altered record, refused); unverified is why evidence that is intact as a
// record no longer verifies under the current policy (its signature, its
// parse, its lifetime), and such a wallet proof is kept as unverified.
func Recheck(r party.WalletProof, device party.Fingerprint) (unverified string, err error) {
	if err := party.CheckWalletProof(&r, device); err != nil {
		return "", err
	}
	ev, err := Verify(r.Statement, r.Key, device, r.From, walletproof.DefaultPolicy(), NetworkAny)
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			return "", err
		}
		return err.Error(), nil
	}
	if ev.Proof.WalletKey != r.WalletKey || ev.Proof.From != r.From || ev.Proof.Until != r.Until || ev.Proof.Device != r.Device {
		return "", fmt.Errorf("%w: the record does not say what its evidence says", ErrEvidence)
	}
	return "", nil
}
