package peerproof_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
)

var ch = walletproof.Challenge{Network: 2, Nonce: [32]byte{7}, Verifier: walletprooftest.Device(1), Device: walletprooftest.Device(2), From: now, Until: now + 3600}

func sigOf(n byte) nativescript.Script {
	return nativescript.Script{Kind: nativescript.Sig, Key: nativescript.KeyHash(walletprooftest.NewWallet(n).Key)}
}

// answerFor is an answer about a wallet signed by the wallets given.
func answerFor(cred walletproof.Credential, script []byte, lang uint8, by ...byte) party.ProofAnswer {
	a := party.ProofAnswer{Nonce: ch.Nonce, IsScript: cred.Script, Wallet: cred.Hash, Script: script, Language: lang}
	for _, n := range by {
		s := walletprooftest.NewWallet(n).ChallengeAnswer(walletproof.ChallengeStatement{Challenge: ch, Wallet: cred})
		a.Signatures = append(a.Signatures, party.ProofSignature{Statement: s.Sign1, Key: s.COSEKey})
	}
	return a
}

func scriptAnswer(s nativescript.Script, by ...byte) party.ProofAnswer {
	b := s.Encode()
	return answerFor(walletproof.Credential{Script: true, Hash: nativescript.Hash(0, b)}, b, 0, by...)
}

func keyAnswer(n byte) party.ProofAnswer {
	return answerFor(walletproof.Credential{Hash: walletprooftest.NewWallet(n).Key}, nil, 0, n)
}

func group(kind nativescript.Kind, need uint64, subs ...nativescript.Script) nativescript.Script {
	return nativescript.Script{Kind: kind, Required: need, Subs: subs}
}

var slot100 = peerproof.SlotReading{Slot: 100, Known: true}

// Every wallet type of ADR 0016 with the exact words shown for it. Nothing but
// enough signatures says "proven"; a claim is named as one.
//
// spec: SPO-Xparty-INV-102, SPO-Xparty-INV-103, SPO-Xparty-OUT-101
func TestWalletTypesAndTheirWords(t *testing.T) {
	two := group(nativescript.AtLeast, 2, sigOf(1), sigOf(2), sigOf(3))
	lock := func(k nativescript.Kind, s uint64) nativescript.Script { return nativescript.Script{Kind: k, Slot: s} }
	plutus := []byte{0x4d, 1, 0, 0, 0x33, 0x22, 0x22, 0x20, 5, 0x12, 0, 0x12, 0, 0x11}
	hw, sw := keyAnswer(1), keyAnswer(1)
	hw.Claim, sw.Claim = party.ClaimHardware, party.ClaimSoftware
	for name, c := range map[string]struct {
		a              party.ProofAnswer
		slot           peerproof.SlotReading
		standing       peerproof.Standing
		typ, standText string
	}{
		"software key": {sw, slot100, peerproof.StandingProven, "key wallet (a software key, by the peer's own word)", "proven: the key signed this device's challenge"},
		"hardware key": {hw, slot100, peerproof.StandingProven, "key wallet (a hardware wallet, by the peer's own word: a signature does not show it)", "proven: the key signed this device's challenge"},
		"key, silent":  {keyAnswer(1), slot100, peerproof.StandingProven, "key wallet (software or hardware: not stated)", "proven: the key signed this device's challenge"},
		"multisig, enough": {scriptAnswer(two, 1, 3), slot100, peerproof.StandingProven, "native script: multi-signature, 3 keys",
			"proven: 2 of its 3 keys signed this device's challenge, enough for the script"},
		"multisig, partly": {scriptAnswer(two, 1), slot100, peerproof.StandingPartial, "native script: multi-signature, 3 keys",
			"partly proven, 1 of 2: at least 1 more of its keys must sign"},
		"multisig, nobody": {scriptAnswer(two), slot100, peerproof.StandingNotProven, "native script: multi-signature, 3 keys", "not proven: none of its keys signed"},
		"open to anyone": {scriptAnswer(group(nativescript.Any, 0, sigOf(1), group(nativescript.All, 0)), 1), slot100, peerproof.StandingNotProven, "native script with one key",
			"not proven: the script needs no signature, so anyone can use it"},
		"time-locked, open": {scriptAnswer(group(nativescript.All, 0, sigOf(1), lock(nativescript.After, 50)), 1), slot100, peerproof.StandingProven,
			"native script: time-locked, 1 key, from slot 50", "proven: its one key signed this device's challenge"},
		"time-locked, closed": {scriptAnswer(group(nativescript.All, 0, sigOf(1), lock(nativescript.Before, 100)), 1), slot100, peerproof.StandingNotProven,
			"native script: time-locked, 1 key, before slot 100", "not proven: its time bounds do not allow it to be used now, whoever signs"},
		"time-locked, no slot": {scriptAnswer(group(nativescript.All, 0, sigOf(1), lock(nativescript.After, 50)), 1), peerproof.SlotReading{}, peerproof.StandingNotProven,
			"native script: time-locked, 1 key, from slot 50", "not proven: the current slot is not known here, so its time bounds were not checked"},
		"contract": {answerFor(walletproof.Credential{Script: true, Hash: nativescript.Hash(2, plutus)}, plutus, 2), slot100, peerproof.StandingNotProven,
			"smart contract (Plutus V2)", "not proven: nobody holds a key for a contract, so no signature can prove it; the peer only names it"},
		"unknown script": {answerFor(walletproof.Credential{Script: true, Hash: walletproof.KeyHash{9}}, nil, 0), slot100, peerproof.StandingNotProven,
			"script, not identified", "not proven: the peer did not give the script, so nobody can say which keys own it"},
	} {
		got, err := peerproof.Assess(ch, c.a, now+5, c.slot, 0)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.Standing != c.standing || got.TypeText() != c.typ || got.StandingText() != c.standText {
			t.Errorf("%s: %d\n %q\n %q", name, got.Standing, got.TypeText(), got.StandingText())
		}
		if strings.HasPrefix(got.StandingText(), "proven") != (c.standing == peerproof.StandingProven) {
			t.Errorf("%s: the list says %q", name, got.StandingText())
		}
	}
}

// What is not an honest answer is refused as a whole: it is never shown as
// "partly" anything.
//
// spec: SPO-Xparty-PRE-101, SPO-Xparty-INV-102
func TestAssessRefuses(t *testing.T) {
	two := group(nativescript.AtLeast, 2, sigOf(1), sigOf(2), sigOf(3))
	edit := func(a party.ProofAnswer, f func(*party.ProofAnswer)) party.ProofAnswer { f(&a); return a }
	w := walletprooftest.NewWallet(1)
	for name, c := range map[string]struct {
		a    party.ProofAnswer
		at   int64
		want error
	}{
		"another nonce":                     {edit(keyAnswer(1), func(a *party.ProofAnswer) { a.Nonce[0]++ }), now, peerproof.ErrNoAnswer},
		"late":                              {keyAnswer(1), now + 3601, walletproof.ErrExpired},
		"another script":                    {edit(scriptAnswer(two, 1, 2), func(a *party.ProofAnswer) { a.Script = group(nativescript.Any, 0, sigOf(1)).Encode() }), now, peerproof.ErrScriptHash},
		"native bytes as a plutus":          {edit(scriptAnswer(two), func(a *party.ProofAnswer) { a.Language = 1 }), now, peerproof.ErrScriptHash},
		"a key not in the script":           {scriptAnswer(two, 1, 9), now, peerproof.ErrForeignKey},
		"one key twice":                     {scriptAnswer(two, 1, 1), now, peerproof.ErrForeignKey},
		"signature for no script":           {answerFor(walletproof.Credential{Script: true, Hash: walletproof.KeyHash{9}}, nil, 0, 1), now, peerproof.ErrForeignKey},
		"signature of another key":          {answerFor(walletproof.Credential{Hash: w.Key}, nil, 0, 2), now, walletproof.ErrWrongKey},
		"a key signature with no signature": {answerFor(walletproof.Credential{Hash: w.Key}, nil, 0), now, party.ErrInvalidBody},
		"an address of somebody else":       {edit(keyAnswer(1), func(a *party.ProofAnswer) { a.Address = walletprooftest.NewWallet(2).EnterpriseAddress(0) }), now, peerproof.ErrAddress},
		"the key only as staking part": {edit(keyAnswer(1), func(a *party.ProofAnswer) {
			a.Address = append(append([]byte{0x00}, make([]byte, 28)...), w.Key[:]...)
		}), now, peerproof.ErrAddress},
		"a script address for a key":    {edit(keyAnswer(1), func(a *party.ProofAnswer) { a.Address = append([]byte{0x70}, w.Key[:]...) }), now, peerproof.ErrAddress},
		"a pointer address":             {edit(keyAnswer(1), func(a *party.ProofAnswer) { a.Address = append([]byte{0x40}, w.Key[:]...) }), now, peerproof.ErrAddress},
		"an address of another network": {edit(keyAnswer(1), func(a *party.ProofAnswer) { a.Address = w.EnterpriseAddress(1) }), now, peerproof.ErrNetwork},
	} {
		if got, err := peerproof.Assess(ch, c.a, c.at, slot100, 0); !errors.Is(err, c.want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	// the key's own base address is taken, and its staking part is named as unchecked
	a := keyAnswer(1)
	a.Address = append(append([]byte{0x00}, w.Key[:]...), make([]byte, 28)...)
	got, err := peerproof.Assess(ch, a, now, slot100, 0)
	if err != nil || !got.StakeUnchecked {
		t.Fatalf("%+v, %v", got, err)
	}
}
