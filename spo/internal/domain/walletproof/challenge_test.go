package walletproof_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
)

const chNow = int64(1_800_000_000)

func challenge() walletproof.Challenge {
	return walletproof.Challenge{Network: 2, Nonce: [32]byte{1, 2, 3}, Verifier: walletprooftest.Device(1), Device: walletprooftest.Device(2), From: chNow, Until: chNow + 3600}
}

func statementOf(w *walletprooftest.Wallet) walletproof.ChallengeStatement {
	return walletproof.ChallengeStatement{Challenge: challenge(), Wallet: walletproof.Credential{Hash: w.Key}}
}

func verifyAnswer(a walletprooftest.Statements, want walletproof.ChallengeStatement, now int64) (walletproof.VerifiedChallenge, error) {
	st, err := walletproof.ParseChallengeStatement(a.Sign1)
	if err != nil {
		return walletproof.VerifiedChallenge{}, err
	}
	k, err := walletproof.ParseCOSEKey(a.COSEKey)
	if err != nil {
		return walletproof.VerifiedChallenge{}, err
	}
	return walletproof.VerifyChallenge(st, k, want, now)
}

// The signed text is pinned byte for byte: it is a wire format.
//
// spec: SPO-Xwalletproof-OUT-101
func TestChallengeTextIsPinned(t *testing.T) {
	s := walletproof.ChallengeStatement{Challenge: walletproof.Challenge{Network: 2, Nonce: [32]byte{0xab}, Verifier: party.Fingerprint{0x01}, Device: party.Fingerprint{0x02}, From: 1800000000, Until: 1800003600},
		Wallet: walletproof.Credential{Script: true, Hash: walletproof.KeyHash{0x03}}}
	got, err := s.Render()
	if err != nil {
		t.Fatal(err)
	}
	want := "spo-wallet-proof-v3 network 2 nonce ab" + strings.Repeat("0", 62) + " verifier 01" + strings.Repeat("0", 38) + " device 02" + strings.Repeat("0", 38) +
		" wallet script 03" + strings.Repeat("0", 54) + " from 1800000000 until 1800003600"
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if !cose.IsReserved(got) {
		t.Fatal("the generic message path could sign it")
	}
	back, err := walletproof.ParseChallengeText(got)
	if err != nil || back != s {
		t.Fatalf("%+v, %v", back, err)
	}
}

// Text that is not the one rendering is refused.
//
// spec: SPO-Xwalletproof-OUT-101
func TestChallengeTextHasOneRendering(t *testing.T) {
	good, err := statementOf(walletprooftest.NewWallet(1)).Render()
	if err != nil {
		t.Fatal(err)
	}
	g := string(good)
	for name, p := range map[string]string{
		"upper case":     strings.ToUpper(g),
		"double space":   strings.Replace(g, " nonce", "  nonce", 1),
		"line feed":      g + "\n",
		"another kind":   strings.Replace(g, "wallet key", "wallet pool", 1),
		"leading zero":   strings.Replace(g, "from 1", "from 01", 1),
		"short nonce":    strings.Replace(g, "nonce 01", "nonce ", 1),
		"another label":  strings.Replace(g, "-v3", "-v2", 1),
		"too long":       g + strings.Repeat(" ", 200),
		"window too big": strings.Replace(g, "until 1800003600", "until 1900000000", 1),
		"empty":          "",
	} {
		if _, err := walletproof.ParseChallengeText([]byte(p)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An answer verifies for the challenge it was made for, and for nothing else:
// another nonce, verifier, device, wallet kind or window is refused, and so is a
// late answer.
//
// spec: SPO-Xwalletproof-SEC-101, SPO-Xwalletproof-PRE-101
func TestAnswerIsForOneChallenge(t *testing.T) {
	w := walletprooftest.NewWallet(1)
	want := statementOf(w)
	a := w.ChallengeAnswer(want)
	v, err := verifyAnswer(a, want, chNow+10)
	if err != nil || v.Key() != w.Key || v.IsZero() || v.Statement() != want {
		t.Fatalf("%+v, %v", v, err)
	}
	edits := map[string]func(*walletproof.ChallengeStatement){
		"nonce":    func(s *walletproof.ChallengeStatement) { s.Challenge.Nonce[31]++ },
		"verifier": func(s *walletproof.ChallengeStatement) { s.Challenge.Verifier = walletprooftest.Device(3) },
		"device":   func(s *walletproof.ChallengeStatement) { s.Challenge.Device = walletprooftest.Device(3) },
		"script":   func(s *walletproof.ChallengeStatement) { s.Wallet.Script = true },
		"until":    func(s *walletproof.ChallengeStatement) { s.Challenge.Until++ },
	}
	for name, edit := range edits {
		s := want
		edit(&s)
		if _, err := verifyAnswer(a, s, chNow+10); !errors.Is(err, walletproof.ErrNotThisChallenge) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := verifyAnswer(a, want, chNow+3601); !errors.Is(err, walletproof.ErrExpired) {
		t.Errorf("late: %v", err)
	}
	if _, err := verifyAnswer(a, want, chNow-3600); !errors.Is(err, walletproof.ErrNotYetValid) {
		t.Errorf("early: %v", err)
	}
	// another key signs the right text
	other := walletprooftest.NewWallet(2)
	if _, err := verifyAnswer(other.ChallengeAnswer(want), want, chNow+10); !errors.Is(err, walletproof.ErrWrongKey) {
		t.Errorf("another key: %v", err)
	}
	bad := a
	bad.Sign1 = append([]byte(nil), a.Sign1...)
	bad.Sign1[len(bad.Sign1)-1] ^= 1
	if _, err := verifyAnswer(bad, want, chNow+10); !errors.Is(err, walletproof.ErrBadSignature) {
		t.Errorf("broken signature: %v", err)
	}
}

// The two statement kinds cannot stand in for each other: a standing binding
// does not answer a challenge, and an answer is no binding.
//
// spec: SPO-Xwalletproof-SEC-102
func TestBindingAndAnswerAreSeparate(t *testing.T) {
	w := walletprooftest.NewWallet(1)
	b := w.BindingStatement(walletprooftest.Device(2), chNow, chNow+7200, false)
	if _, err := verifyAnswer(b, statementOf(w), chNow+10); !errors.Is(err, walletproof.ErrPayloadNotCanonical) {
		t.Errorf("a binding answered a challenge: %v", err)
	}
	a := w.ChallengeAnswer(statementOf(w))
	if _, err := walletproof.ParseStatement(a.Sign1); !errors.Is(err, walletproof.ErrPayloadSize) {
		t.Errorf("an answer passed the binding's parser: %v", err)
	}
}

// The largest statement a wallet can return, with a base address in its header,
// fits the bounds.
//
// spec: SPO-Xwalletproof-INV-102
func TestLargestAnswerFits(t *testing.T) {
	w := walletprooftest.NewWallet(1)
	s := walletproof.ChallengeStatement{Challenge: walletproof.Challenge{Network: 1<<32 - 1, Nonce: [32]byte{1}, Verifier: walletprooftest.Device(1), Device: walletprooftest.Device(2),
		From: walletproof.MaxTime - 3600, Until: walletproof.MaxTime}, Wallet: walletproof.Credential{Script: true, Hash: w.Key}}
	p, err := s.Render()
	if err != nil {
		t.Fatal(err)
	}
	if len(p) > walletproof.MaxChallengePayloadBytes {
		t.Fatalf("payload of %d bytes", len(p))
	}
	base := append(append([]byte{0x01}, w.Key[:]...), make([]byte, 28)...)
	raw := w.Sign1At(base, p)
	if len(raw) > walletproof.MaxSign1Bytes {
		t.Fatalf("statement of %d bytes", len(raw))
	}
	if _, err := verifyAnswer(walletprooftest.Statements{Sign1: raw, COSEKey: w.COSEKey()}, s, walletproof.MaxTime-10); err != nil {
		t.Fatal(err)
	}
}

// A challenge no verifier makes cannot be rendered or signed.
//
// spec: SPO-Xwalletproof-PRE-101
func TestChallengeBounds(t *testing.T) {
	for name, c := range map[string]func(*walletproof.Challenge){
		"zero nonce":     func(c *walletproof.Challenge) { c.Nonce = [32]byte{} },
		"one device":     func(c *walletproof.Challenge) { c.Device = c.Verifier },
		"no device":      func(c *walletproof.Challenge) { c.Device = party.Fingerprint{} },
		"over a day":     func(c *walletproof.Challenge) { c.Until = c.From + walletproof.MaxChallengeSeconds + 1 },
		"seconds long":   func(c *walletproof.Challenge) { c.Until = c.From + 10 },
		"ends first":     func(c *walletproof.Challenge) { c.Until = c.From - 1 },
		"negative times": func(c *walletproof.Challenge) { c.From = -1; c.Until = 3000 },
	} {
		s := statementOf(walletprooftest.NewWallet(1))
		c(&s.Challenge)
		if _, err := s.Render(); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
}

// Review R9: the text names the network, so an answer made on one network is no
// answer on another, and the version without a network is not taken.
//
// spec: SPO-Xwalletproof-SEC-104
func TestReviewAnAnswerNamesItsNetwork(t *testing.T) {
	w := walletprooftest.NewWallet(1)
	asked := statementOf(w)
	other := asked
	other.Challenge.Network = 764824073
	if _, err := verifyAnswer(w.ChallengeAnswer(other), asked, asked.Challenge.From+1); !errors.Is(err, walletproof.ErrNotThisChallenge) {
		t.Errorf("another network: %v", err)
	}
	line, err := asked.Render()
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(strings.Replace(string(line), "-v3 network 2 ", "-v2 ", 1), "-v3", "-v2", 1)
	if old == string(line) || strings.Contains(old, "network") {
		t.Fatal("not the old line: " + old)
	}
	if _, err := walletproof.ParseChallengeText([]byte(old)); err == nil {
		t.Error("the version without a network is accepted")
	}
	asked.Challenge.Network = 0
	if _, err := asked.Render(); !errors.Is(err, walletproof.ErrNetwork) {
		t.Errorf("no network: %v", err)
	}
}
