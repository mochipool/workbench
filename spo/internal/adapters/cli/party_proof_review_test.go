package cli

import (
	"context"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// Review R1: a pool cold key that was imported under a payment name, in a
// workspace that knows its pool only by the id, signs no wallet proof: not for
// another member of a shared wallet, whose machine gets the printed signature,
// and not for this device. It is refused before the vault is asked to sign.
//
// spec: SPO-Xwalletproof-SEC-075
func TestReviewAKnownPoolIDNeverSignsAProof(t *testing.T) {
	p := newProofPair(t)
	ka, kb := p.wa.AddKey(custody.RolePayment, "alice"), p.wb.AddKey(custody.RolePayment, "coldkey")
	if err := p.fb.st.Update(context.Background(), func(w ports.NamedWriter) error {
		return w.Put(ports.NamedRef{Name: "mypool", Kind: ports.PoolIDFile}, []byte(hex.EncodeToString(kb[:])+"\n"))
	}); err != nil {
		t.Fatal(err)
	}
	third := walletprooftest.NewWallet(3)
	script := writeScript(t, fmt.Sprintf(`{"type":"all","scripts":[{"type":"sig","keyHash":"%x"},{"type":"sig","keyHash":"%x"},{"type":"sig","keyHash":"%x"}]}`, ka[:], kb[:], third.Key[:]))
	p.fb.must(p.fb.term(), "party", "challenge", "alice")
	carry(t, p.fb, p.fa)
	payload := regexp.MustCompile(`spo-wallet-proof-v3 network [0-9a-z ]+`).FindString(p.fa.must(p.fa.term(), "party", "prove", "bob", "--script", script, "--print"))

	out, err := p.fb.run(p.fb.term("y"), "party", "cosign", payload, "--script", script, "--key", "coldkey")
	if err == nil || strings.Contains(out, "--sign1") {
		t.Errorf("cosign: a pool id signed: %v\n%s", err, out)
	}
	if strings.Contains(out, "belongs to a device") {
		t.Error("cosign: the operator was asked before the key was refused")
	}

	// alice asks bob in turn: his answer with that key is refused as well
	p.fa.must(p.fa.term(), "party", "challenge", "bob")
	carry(t, p.fa, p.fb)
	if out, err := p.fb.run(p.fb.term("y"), "party", "prove", "alice", "--key", "coldkey"); err == nil || strings.Contains(err.Error(), "the answer would be refused") {
		t.Errorf("prove: the refusal did not come before the signature: %v\n%s", err, out)
	}
}

// Review R2: a member who is asked to sign for another device is told which
// party that device is, or that it is none he enrolled.
//
// spec: SPO-Xparty-IF-102
func TestReviewCosignNamesTheDevice(t *testing.T) {
	p := newProofPair(t)
	kb := p.wb.AddKey(custody.RolePayment, "bobkey")
	script := writeScript(t, fmt.Sprintf(`{"type":"sig","keyHash":"%x"}`, kb[:]))
	p.fb.must(p.fb.term(), "party", "challenge", "alice")
	carry(t, p.fb, p.fa)
	payload := regexp.MustCompile(`spo-wallet-proof-v3 network [0-9a-z ]+`).FindString(p.fa.must(p.fa.term(), "party", "prove", "bob", "--script", script, "--print"))
	out := p.fb.must(p.fb.term("y"), "party", "cosign", payload, "--script", script, "--key", "bobkey")
	wantText(t, "enrolled", out, "your party alice", "this device")

	stranger := strings.Replace(payload, hex.EncodeToString(p.wa.Identity.Fingerprint[:]), strings.Repeat("ab", len(p.wa.Identity.Fingerprint)), 1)
	if stranger == payload {
		t.Fatalf("the payload does not name the device in hex: %s", payload)
	}
	out, err := p.fb.run(p.fb.term("n"), "party", "cosign", stranger, "--script", script, "--key", "bobkey")
	if err == nil {
		t.Error("signed after a no")
	}
	wantText(t, "stranger", out, "not a party you enrolled")
}

// Review R9: a member signs nothing for another network than their workspace's.
//
// spec: SPO-Xwalletproof-SEC-104
func TestReviewCosignRefusesAnotherNetwork(t *testing.T) {
	p := newProofPair(t)
	kb := p.wb.AddKey(custody.RolePayment, "bobkey")
	script := writeScript(t, fmt.Sprintf(`{"type":"sig","keyHash":"%x"}`, kb[:]))
	p.fb.must(p.fb.term(), "party", "challenge", "alice")
	carry(t, p.fb, p.fa)
	payload := regexp.MustCompile(`spo-wallet-proof-v3 network [0-9a-z ]+`).FindString(p.fa.must(p.fa.term(), "party", "prove", "bob", "--script", script, "--print"))
	other := strings.Replace(payload, " network 2 ", " network 764824073 ", 1)
	if other == payload {
		t.Fatalf("the payload does not name the network: %s", payload)
	}
	out, err := p.fb.run(p.fb.term("y"), "party", "cosign", other, "--script", script, "--key", "bobkey")
	if err == nil || !strings.Contains(err.Error(), "magic 764824073") || strings.Contains(out, "--sign1") {
		t.Errorf("signed for another network: %v\n%s", err, out)
	}
}
