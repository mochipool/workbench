package peerproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
)

// What a wallet proof shows (ADR 0016 decision 5, "Wallet types"). The type is
// worked out here from the credential and the script, never taken from the
// peer's word; the wording of the command line and of the terminal interface
// comes from Assessment, so that both say the same.

// WalletType is what kind of wallet a credential is.
type WalletType uint8

// The types.
const (
	TypeKey           WalletType = iota + 1 // the hash of a payment or stake key
	TypeMultisig                            // a native script of keys
	TypeTimelocked                          // a native script with a time bound
	TypeContract                            // a Plutus script
	TypeUnknownScript                       // a script hash whose script was not given
)

// Standing is how far the proof goes.
type Standing uint8

// The standings. StandingNotProven is the zero value on purpose.
const (
	StandingNotProven Standing = iota
	StandingPartial            // some keys of the script signed, not enough
	StandingProven
)

// Refusals of an answer.
var (
	// ErrScriptHash: the script given is not the script of the credential.
	ErrScriptHash = errors.New("peerproof: the script does not have the hash of the wallet credential")
	// ErrAddress: the address does not contain the credential, or is a form that
	// is not accepted.
	ErrAddress = errors.New("peerproof: the address does not belong to the wallet credential")
	// ErrForeignKey: a signature is by a key the script does not name, or twice by
	// one key, or there is no script to look the key up in.
	ErrForeignKey = errors.New("peerproof: a signature is not by a key of the script")
	// ErrNoAnswer: the answer names another challenge than the one asked.
	ErrNoAnswer = errors.New("peerproof: the answer is not for this challenge")
)

// Assessment is what an answer showed.
type Assessment struct {
	Type     WalletType
	Standing Standing
	Wallet   walletproof.Credential
	// Address is the address given with the wallet, or nil. Only the credential in
	// it is proven: StakeUnchecked says that it also has a staking part.
	Address        []byte
	StakeUnchecked bool
	Claim          party.KeyClaim
	// Signers are the keys whose signature verified.
	Signers []walletproof.KeyHash
	// Keys is how many keys the script names. Needed is how many signatures would
	// have been enough, 0 when it was not worked out.
	Keys, Needed int
	Locks        []nativescript.Lock
	// Language is the Plutus version, for TypeContract.
	Language uint8
	// Why says why a native script is not proven, when it is not for want of
	// signatures.
	Why string
	// Judged is the verdict on a native script, to be kept with the evidence and
	// handed to AssessKept; nil for every other wallet.
	Judged *Verdict
}

// Bounds of a native script that is judged. Working out how many signatures are
// missing evaluates the script once for each set of up to
// nativescript.MaxCountedKeys keys, so a peer's script is bounded before the
// first evaluation; wallets people run are far smaller.
const (
	MaxJudgedParts = 256
	MaxJudgedKeys  = 64
)

// Verdict is what judging a native script gave. Of names what was judged: the
// script, the keys that signed and the slot.
type Verdict struct {
	Of       [32]byte
	Standing Standing
	Needed   int
	Why      string
}

// verdictRules is part of Verdict.Of: change it when judge changes.
const verdictRules = "judge/1"

func verdictOf(w walletproof.Credential, signers []walletproof.KeyHash, slot SlotReading) [32]byte {
	b := append([]byte(verdictRules), w.Hash[:]...)
	sorted := slices.SortedFunc(slices.Values(signers), func(x, y walletproof.KeyHash) int { return bytes.Compare(x[:], y[:]) })
	for _, k := range sorted {
		b = append(b, k[:]...)
	}
	b = binary.BigEndian.AppendUint64(b, slot.Slot)
	if slot.Known {
		b = append(b, 1)
	}
	return sha256.Sum256(b)
}

// SlotReading is the verifier's current slot, or not known.
type SlotReading struct {
	Slot  uint64
	Known bool
}

// Assess verifies an answer to the challenge c, which the verifier stored itself,
// at now and at the slot, and works out what it shows. An error is an answer that
// is refused as a whole: a signature that does not verify is never skipped over.
// network is the workspace's network id (NetworkAny checks none).
//
// A script is proven only when the signatures that verified satisfy it AND it is
// not satisfied without any: a script anyone can spend from has no owner to
// prove. A Plutus script and an unknown script are never proven.
//
// spec: SPO-Xparty-INV-102, SPO-Xparty-INV-103, SPO-Xparty-PRE-101
func Assess(c walletproof.Challenge, a party.ProofAnswer, now int64, slot SlotReading, network int) (Assessment, error) {
	return AssessKept(c, a, now, slot, network, nil)
}

// AssessKept is Assess with the verdict an earlier assessment of the same
// evidence gave. Every signature is verified again; a native script is judged
// again only when kept is nil or is of another script, signers or slot.
//
// spec: SPO-Xparty-INV-106
func AssessKept(c walletproof.Challenge, a party.ProofAnswer, now int64, slot SlotReading, network int, kept *Verdict) (Assessment, error) {
	if err := a.Validate(); err != nil {
		return Assessment{}, err
	}
	if a.Nonce != c.Nonce {
		return Assessment{}, ErrNoAnswer
	}
	if err := c.Validate(); err != nil {
		return Assessment{}, err
	}
	if err := c.OpenAt(now); err != nil {
		return Assessment{}, err
	}
	out := Assessment{Wallet: walletproof.Credential{Script: a.IsScript, Hash: a.Wallet}, Claim: a.Claim, Address: append([]byte(nil), a.Address...)}
	var err error
	if out.StakeUnchecked, err = checkAddress(a.Address, out.Wallet, network); err != nil {
		return Assessment{}, err
	}
	var script nativescript.Script
	switch {
	case !a.IsScript:
		out.Type = TypeKey
	case len(a.Script) == 0:
		out.Type = TypeUnknownScript
	case nativescript.Hash(a.Language, a.Script) != a.Wallet:
		return Assessment{}, ErrScriptHash
	case a.Language != 0:
		out.Type, out.Language = TypeContract, a.Language
	default:
		if script, err = nativescript.Parse(a.Script); err != nil {
			return Assessment{}, err
		}
		out.Type = TypeMultisig
		if out.Locks = script.Locks(); len(out.Locks) > 0 {
			out.Type = TypeTimelocked
		}
	}
	members := map[walletproof.KeyHash]bool{}
	if out.Type == TypeMultisig || out.Type == TypeTimelocked {
		for _, k := range script.Keys() {
			members[walletproof.KeyHash(k)] = true
		}
	}
	out.Keys = len(members)
	signed := map[nativescript.KeyHash]bool{}
	want := walletproof.ChallengeStatement{Challenge: c, Wallet: out.Wallet}
	for _, g := range a.Signatures {
		st, err := walletproof.ParseChallengeStatement(g.Statement)
		if err != nil {
			return Assessment{}, err
		}
		vkey, err := walletproof.ParseCOSEKey(g.Key)
		if err != nil {
			return Assessment{}, err
		}
		v, err := walletproof.VerifyChallenge(st, vkey, want, now)
		if err != nil {
			return Assessment{}, err
		}
		k := v.Key()
		if a.IsScript && (!members[k] || signed[nativescript.KeyHash(k)]) {
			return Assessment{}, fmt.Errorf("%w: %x", ErrForeignKey, k[:])
		}
		signed[nativescript.KeyHash(k)] = true
		out.Signers = append(out.Signers, k)
	}
	switch out.Type {
	case TypeKey:
		out.Standing = StandingProven // Validate asked for exactly one signature, and it verified
	case TypeMultisig, TypeTimelocked:
		of := verdictOf(out.Wallet, out.Signers, slot)
		switch parts := script.Size(); {
		case parts > MaxJudgedParts || out.Keys > MaxJudgedKeys:
			out.Why = fmt.Sprintf("the script is too large to judge here (%d parts and %d keys, at most %d and %d)", parts, out.Keys, MaxJudgedParts, MaxJudgedKeys)
			out.Locks = out.Locks[:min(len(out.Locks), 4)]
		case kept != nil && kept.Of == of:
			out.Standing, out.Needed, out.Why = kept.Standing, kept.Needed, kept.Why
		default:
			out.judge(script, signed, slot)
		}
		out.Judged = &Verdict{Of: of, Standing: out.Standing, Needed: out.Needed, Why: out.Why}
	}
	return out, nil
}

// judge is the standing of a native script given the keys that signed.
func (a *Assessment) judge(s nativescript.Script, signed map[nativescript.KeyHash]bool, slot SlotReading) {
	if a.Type == TypeTimelocked && !slot.Known {
		a.Why = "the current slot is not known here, so its time bounds were not checked"
		return
	}
	if s.Satisfied(slot.Slot, nil) {
		a.Why = "the script needs no signature, so anyone can use it"
		return
	}
	missing, possible, known := s.Missing(slot.Slot, signed)
	if !possible {
		a.Why = "its time bounds do not allow it to be used now, whoever signs"
		return
	}
	if known {
		a.Needed = len(signed) + missing
	}
	switch {
	case known && missing == 0:
		a.Standing = StandingProven
	case len(signed) > 0:
		a.Standing = StandingPartial
	default:
		a.Why = "none of its keys signed"
	}
}

// Header types of a Shelley address, the high nibble of its first byte.
const (
	hdrBaseKeyKey, hdrBaseScriptKey, hdrBaseKeyScript, hdrBaseScriptScript = 0, 1, 2, 3
	hdrEnterpriseKey, hdrEnterpriseScript                                  = 6, 7
	hdrRewardKey, hdrRewardScript                                          = 14, 15
)

// checkAddress requires that the address holds the credential as its payment
// part, or as the credential of a reward address, on the network. A credential
// that is only the staking part of a base address is refused: the payment part
// would then be someone else's. stake reports a staking part, which nothing here
// checks.
func checkAddress(addr []byte, w walletproof.Credential, network int) (stake bool, err error) {
	if len(addr) == 0 {
		return false, nil
	}
	typ, net := addr[0]>>4, int(addr[0]&0x0f)
	var script bool
	switch {
	case len(addr) == 57 && (typ == hdrBaseKeyKey || typ == hdrBaseKeyScript):
		stake = true
	case len(addr) == 57 && (typ == hdrBaseScriptKey || typ == hdrBaseScriptScript):
		stake, script = true, true
	case len(addr) == 29 && (typ == hdrEnterpriseKey || typ == hdrRewardKey):
	case len(addr) == 29 && (typ == hdrEnterpriseScript || typ == hdrRewardScript):
		script = true
	default:
		return false, fmt.Errorf("%w: not an address form that is accepted", ErrAddress)
	}
	if net > 1 || (network != NetworkAny && net != network) {
		return false, fmt.Errorf("%w: network id %d, the workspace's is %d", ErrNetwork, net, network)
	}
	if script != w.Script || [28]byte(addr[1:29]) != [28]byte(w.Hash) {
		return false, ErrAddress
	}
	return stake, nil
}

// IsReward reports that the address is a reward (stake) address.
func IsReward(addr []byte) bool {
	return len(addr) == 29 && (addr[0]>>4 == hdrRewardKey || addr[0]>>4 == hdrRewardScript)
}

// TypeText is the wallet type as the operator reads it. Whatever rests only on
// the peer's word says so.
func (a Assessment) TypeText() string {
	switch a.Type {
	case TypeKey:
		return KeyTypeText(a.Claim)
	case TypeMultisig:
		if a.Keys == 1 {
			return "native script with one key"
		}
		return fmt.Sprintf("native script: multi-signature, %d keys", a.Keys)
	case TypeTimelocked:
		return fmt.Sprintf("native script: time-locked, %d %s, %s", a.Keys, plural(a.Keys, "key"), locksText(a.Locks))
	case TypeContract:
		return fmt.Sprintf("smart contract (Plutus V%d)", a.Language)
	case TypeUnknownScript:
		return "script, not identified"
	}
	return "not known"
}

// KeyTypeText is the type of a wallet that is a key, with the peer's claim about
// where the key is kept.
func KeyTypeText(c party.KeyClaim) string {
	switch c {
	case party.ClaimSoftware:
		return "key wallet (a software key, by the peer's own word)"
	case party.ClaimHardware:
		return "key wallet (a hardware wallet, by the peer's own word: a signature does not show it)"
	}
	return "key wallet (software or hardware: not stated)"
}

func plural(n int, w string) string {
	if n == 1 {
		return w
	}
	return w + "s"
}

func locksText(l []nativescript.Lock) string {
	const show = 4
	var p []string
	for i, x := range l {
		if i == show {
			p = append(p, fmt.Sprintf("and %d more bounds", len(l)-show))
			break
		}
		w := "from slot"
		if x.Kind == nativescript.Before {
			w = "before slot"
		}
		p = append(p, fmt.Sprintf("%s %d", w, x.Slot))
	}
	return strings.Join(p, ", ")
}

// StandingText says how far the wallet is proven.
func (a Assessment) StandingText() string {
	switch {
	case a.Type == TypeContract:
		return "not proven: nobody holds a key for a contract, so no signature can prove it; the peer only names it"
	case a.Type == TypeUnknownScript:
		return "not proven: the peer did not give the script, so nobody can say which keys own it"
	case a.Type == TypeKey && a.Standing == StandingProven:
		return "proven: the key signed this device's challenge"
	case a.Standing == StandingProven:
		if a.Keys == 1 {
			return "proven: its one key signed this device's challenge"
		}
		return fmt.Sprintf("proven: %d of its %d keys signed this device's challenge, enough for the script", len(a.Signers), a.Keys)
	case a.Standing == StandingPartial && a.Needed > 0:
		return fmt.Sprintf("partly proven, %d of %d: at least %d more of its keys must sign", len(a.Signers), a.Needed, a.Needed-len(a.Signers))
	case a.Standing == StandingPartial:
		return fmt.Sprintf("partly proven: %d of its %d keys signed, which is not enough for the script", len(a.Signers), a.Keys)
	case a.Why != "":
		return "not proven: " + a.Why
	}
	return "not proven"
}

// Word is the standing in one or two words, for a list.
func (a Assessment) Word() string {
	switch a.Standing {
	case StandingProven:
		return "proven"
	case StandingPartial:
		if a.Needed > 0 {
			return fmt.Sprintf("partly proven, %d of %d", len(a.Signers), a.Needed)
		}
		return "partly proven"
	}
	return "not proven"
}

// ShortType is the type in a few words, for a list.
func (a Assessment) ShortType() string {
	switch a.Type {
	case TypeKey:
		switch a.Claim {
		case party.ClaimSoftware:
			return "key wallet, says software"
		case party.ClaimHardware:
			return "key wallet, says hardware"
		}
		return "key wallet"
	case TypeMultisig:
		return "multi-signature"
	case TypeTimelocked:
		return "time-locked"
	case TypeContract:
		return "smart contract"
	}
	return "script, not identified"
}
