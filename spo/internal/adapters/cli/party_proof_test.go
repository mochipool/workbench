package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
)

// proofPair is alice, who proves her wallet, and bob, who asks.
func newProofPair(t *testing.T) *bindPair {
	p := newBindPair(t)
	p.wa.Enroll(p.wb, "bob", []party.Role{party.RoleSigner}, nil)
	p.wb.Enroll(p.wa, "alice", []party.Role{party.RoleSigner}, nil)
	return p
}

// carry moves what waits in the outbox of one to the other by file.
func carry(t *testing.T, from, to *pfix) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "carry")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	from.must(from.term(), "party", "outbox", "export", dir, "--yes")
	files, _ := filepath.Glob(filepath.Join(dir, "*.spo"))
	if len(files) != 1 {
		t.Fatalf("%d files in the outbox", len(files))
	}
	return to.must(to.term(), "party", "inbox", "import", files[0], "--as", "coordinator")
}

// carryAll is carry for several items.
func carryAll(t *testing.T, from, to *pfix) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "carry")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	from.must(from.term(), "party", "outbox", "export", dir, "--yes")
	files, _ := filepath.Glob(filepath.Join(dir, "*.spo"))
	for _, f := range files {
		to.must(to.term(), "party", "inbox", "import", f, "--as", "coordinator")
	}
}

func wantText(t *testing.T, what, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("%s: no %q in:\n%s", what, w, out)
		}
	}
}

func writeScript(t *testing.T, text string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "script.json")
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// enterprise is the test-network enterprise address of a key hash.
func enterprise(t *testing.T, k []byte) string {
	t.Helper()
	s, err := chain.Bech32Encode("addr_test", append([]byte{0x60}, k...))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type handleUtxos struct {
	asked *[]chain.Address
	name  string
	err   error
}

func (h handleUtxos) Source() chain.Source { return "koios preview" }
func (h handleUtxos) Utxos(_ context.Context, a chain.Address) ([]chain.Utxo, error) {
	*h.asked = append(*h.asked, a)
	if h.name == "" {
		return nil, h.err
	}
	return []chain.Utxo{{Assets: []chain.AssetAmount{{Asset: chain.AssetID{Policy: [28]byte{7}, Name: []byte(h.name)}, Quantity: 1}}}}, h.err
}

// A question, the answer with a vault key and what the asking side then shows,
// all through the commands, with the four readings of the handle.
//
// spec: SPO-Xparty-IF-101, SPO-Xparty-OUT-103, SPO-Xparty-OUT-102, SPO-Xparty-INV-105
func TestChallengeProveShow(t *testing.T) {
	p := newProofPair(t)
	kh := p.wa.AddKey(custody.RolePayment, "alice")
	wantText(t, "show before", p.fb.must(p.fb.term(), "party", "show", "alice"), "wallet: not proven; ask with: spo party challenge alice")
	p.fb.must(p.fb.term(), "party", "challenge", "alice")
	wantText(t, "waiting", p.fb.must(p.fb.term(), "party", "list"), "a question for a fresh proof is open until")
	wantText(t, "import", carry(t, p.fb, p.fa), "nothing is signed until you answer it")
	wantText(t, "requests", p.fa.must(p.fa.term(), "party", "prove"), "bob asks for a wallet proof until")

	p.fa.edit = func(_ *Env, k *PartyKit) {
		k.KeyOnDevice = func(context.Context, proofkey.WalletKey) (bool, error) { return false, nil }
	}
	addr := enterprise(t, kh[:])
	wantText(t, "prove", p.fa.must(p.fa.term(), "party", "prove", "bob", "--key", "alice", "--address", addr), "bob will see:", "proven: the key signed this device's challenge")
	wantText(t, "answer", carry(t, p.fa, p.fb), "a wallet proof", "proven")
	if _, err := p.fa.run(p.fa.term(), "party", "prove", "bob", "--key", "alice"); err == nil {
		t.Error("a question was answered twice")
	}

	block := []string{"key wallet (a software key, by the peer's own word)", "proven: the key signed this device's challenge", fmt.Sprintf("wallet key %x", kh[:]), addr + " (of the proven wallet)"}
	wantText(t, "offline", p.fb.must(p.fb.term(), "party", "show", "alice"), append(block, "ADA Handle: not looked up (offline mode)")...)

	p.fb.mode = ModeLight
	var asked []chain.Address
	reader := handleUtxos{asked: &asked}
	p.fb.edit = func(e *Env, _ *PartyKit) { e.HandlePolicy, e.Utxos = [28]byte{7}, reader }
	wantText(t, "none", p.fb.must(p.fb.term(), "party", "show", "alice", "--handles"), "ADA Handle: none at this address (chain lookup by koios preview, not a proof)")
	reader.name = "alice"
	wantText(t, "value", p.fb.must(p.fb.term(), "party", "show", "alice", "--handles"), "ADA Handle: $alice (chain lookup by koios preview, not a proof)")
	reader.name, reader.err = "", errors.New("down \x1b[2J")
	out := p.fb.must(p.fb.term(), "party", "show", "alice", "--handles")
	wantText(t, "unknown", out, "ADA Handle: unknown: ")
	if strings.Contains(out, "\x1b") || strings.Contains(out, "none") {
		t.Errorf("a failed lookup is shown as %q", out)
	}
	if len(asked) != 3 || string(asked[0]) != addr {
		t.Errorf("asked for %v", asked)
	}
	// Without --handles neither command tells a provider the address.
	for _, args := range [][]string{{"party", "list"}, {"party", "show", "alice"}} {
		wantText(t, strings.Join(args, " "), p.fb.must(p.fb.term(), args...), "not looked up (pass --handles: the provider then sees this peer's address)")
	}
	if len(asked) != 3 {
		t.Error("a provider was asked without being told to")
	}
}

// A shared wallet: one signature is partly proven and asks before it is sent; the
// co-signer signs on the machine of their own, for their own copy of the script.
//
// spec: SPO-Xparty-IF-101, SPO-Xparty-IF-102, SPO-Xparty-OUT-103
func TestProveASharedWallet(t *testing.T) {
	p := newProofPair(t)
	ka, kb := p.wa.AddKey(custody.RolePayment, "alice"), p.wb.AddKey(custody.RolePayment, "bobkey")
	third := walletprooftest.NewWallet(3)
	sig := func(k []byte) string { return fmt.Sprintf(`{"type":"sig","keyHash":"%x"}`, k) }
	script := writeScript(t, fmt.Sprintf(`{"type":"atLeast","required":2,"scripts":[%s,%s,%s]}`, sig(ka[:]), sig(kb[:]), sig(third.Key[:])))
	p.fb.must(p.fb.term(), "party", "challenge", "alice", "--hours", "2")
	carry(t, p.fb, p.fa)

	out, err := p.fa.run(p.fa.term("n"), "party", "prove", "bob", "--key", "alice", "--script", script)
	if err == nil || len(p.fa.outbox()) != 0 {
		t.Errorf("a partial answer was sent without a yes: %v", err)
	}
	wantText(t, "partial", out, "native script: multi-signature, 3 keys", "partly proven, 1 of 2: at least 1 more of its keys must sign")

	printed := p.fa.must(p.fa.term(), "party", "prove", "bob", "--script", script, "--print")
	payload := regexp.MustCompile(`spo-wallet-proof-v3 network [0-9a-z ]+`).FindString(printed)
	other := writeScript(t, sig(kb[:]))
	for name, args := range map[string][]string{
		"another script":       {payload, "--script", other, "--key", "bobkey"},
		"a changed text":       {payload + " x", "--script", script, "--key", "bobkey"},
		"a standing binding":   {"spo-relay-binding-v1 device 00 from 1 until 2", "--script", script, "--key", "bobkey"},
		"a role of a cold key": {payload, "--script", script, "--key", "bobkey", "--role", "pool-cold"},
	} {
		if out, err := p.fb.run(p.fb.term("y"), append([]string{"party", "cosign"}, args...)...); err == nil || strings.Contains(out, "--sign1") {
			t.Errorf("%s was signed: %s", name, out)
		}
	}
	if out, err := p.fb.run(p.fb.term("n"), "party", "cosign", payload, "--script", script, "--key", "bobkey"); err == nil || strings.Contains(out, "--sign1") {
		t.Errorf("signed after a no: %s", out)
	}
	co := p.fb.must(p.fb.term("y"), "party", "cosign", payload, "--script", script, "--key", "bobkey")
	wantText(t, "cosign", co, p.wa.Identity.Fingerprint.String(), "not necessarily yours")
	m := regexp.MustCompile(`--sign1 ([0-9a-f]+) --cose-key ([0-9a-f]+)`).FindStringSubmatch(co)
	if m == nil {
		t.Fatal(co)
	}
	p.fa.must(p.fa.term(), "party", "prove", "bob", "--key", "alice", "--script", script, "--import", "--sign1", m[1], "--cose-key", m[2])
	carry(t, p.fa, p.fb)
	wantText(t, "show", p.fb.must(p.fb.term(), "party", "show", "alice"), "native script: multi-signature, 3 keys",
		"proven: 2 of its 3 keys signed this device's challenge, enough for the script", "script wallet ", "not looked up (the peer gave no address, only a key)")
}

// A smart contract is shown as one and never as proven, and no handle is looked
// up for it.
//
// spec: SPO-Xparty-OUT-103, SPO-Xparty-INV-105
func TestAContractIsNeverProven(t *testing.T) {
	p := newProofPair(t)
	script := writeScript(t, `{"type":"PlutusScriptV1","description":"","cborHex":"4e4d01000033222220051200120011"}`)
	p.fb.must(p.fb.term(), "party", "challenge", "alice")
	carry(t, p.fb, p.fa)
	h, _ := hex.DecodeString("67f33146617a5e61936081db3b2117cbf59bd2123748f58ac9678656")
	addr, _ := chain.Bech32Encode("addr_test", append([]byte{0x70}, h...))
	p.fa.must(p.fa.term("y"), "party", "prove", "bob", "--script", script, "--address", addr)
	wantText(t, "answer", carry(t, p.fa, p.fb), "NOT proven")
	p.fb.mode = ModeLight
	wantText(t, "show", p.fb.must(p.fb.term(), "party", "show", "alice"), "smart contract (Plutus V1)", "not proven: nobody holds a key for a contract",
		addr+" (named by the peer, not proven)", "not looked up (the wallet is not proven)")
}

// An external wallet: print, sign elsewhere, import. The kind is the peer's word.
//
// spec: SPO-Xparty-IF-101
func TestProveWithAnExternalWallet(t *testing.T) {
	p := newProofPair(t)
	wal := walletprooftest.NewWallet(5)
	p.fb.must(p.fb.term(), "party", "challenge", "alice")
	carry(t, p.fb, p.fa)
	k := hex.EncodeToString(wal.Key[:])
	if out, err := p.fa.run(p.fa.term("cold"), "party", "prove", "bob", "--print", "--wallet", k); err == nil || strings.Contains(out, "spo-wallet-proof") {
		t.Errorf("printed for a key whose role was not confirmed: %s", out)
	}
	out := p.fa.must(p.fa.term("payment"), "party", "prove", "bob", "--print", "--wallet", k)
	payload := regexp.MustCompile(`spo-wallet-proof-v3 network [0-9a-z ]+`).FindString(out)
	s1, ck := hex.EncodeToString(wal.Sign1([]byte(payload), false)), hex.EncodeToString(wal.COSEKey())
	p.fa.must(p.fa.term(), "party", "prove", "bob", "--import", "--sign1", s1, "--cose-key", ck, "--wallet-kind", "hardware")
	carry(t, p.fa, p.fb)
	wantText(t, "show", p.fb.must(p.fb.term(), "party", "show", "alice"), "a hardware wallet, by the peer's own word: a signature does not show it")
	// the same signature for a later question is refused
	p.clock().Advance(time.Minute)
	p.fb.must(p.fb.term(), "party", "challenge", "alice")
	carry(t, p.fb, p.fa)
	if _, err := p.fa.run(p.fa.term(), "party", "prove", "bob", "--import", "--sign1", s1, "--cose-key", ck); err == nil {
		t.Error("an old signature answered a new question")
	}
}

func (p *bindPair) clock() interface{ Advance(time.Duration) } { return p.wa.Clock }

// spec: SPO-Xparty-IF-101
func TestProveMisuse(t *testing.T) {
	f := newPfix(t)
	for _, args := range [][]string{
		{"party", "challenge", "a", "--hours", "25"},
		{"party", "prove", "a"},
		{"party", "prove", "a", "--key", "k", "--key", "l"},
		{"party", "prove", "a", "--key", "k", "--role", "pool-cold"},
		{"party", "prove", "a", "--print"},
		{"party", "prove", "a", "--import", "--sign1", "00"},
		{"party", "prove", "a", "--key", "k", "--wallet-kind", "hardware"},
		{"party", "cosign", "x"},
	} {
		if _, err := f.run(forbid{t}, args...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}

// The binding of an enrollment gives an address when the wallet signed for one;
// an ended or damaged one gives none.
//
// spec: SPO-Xparty-OUT-102, SPO-Xparty-OUT-103
func TestTheAddressOfABinding(t *testing.T) {
	wal, dev, now := walletprooftest.NewWallet(5), party.Fingerprint{9}, partyT0.Unix()
	ent := wal.EnterpriseAddress(0)
	base := append(append([]byte{0x00}, wal.Key[:]...), make([]byte, 28)...)
	reward := append([]byte{0xe0}, wal.Key[:]...)
	peer := func(addr []byte) party.Party {
		s := wal.BindingStatementAt(addr, dev, now-60, now+3600)
		return party.Party{Fingerprint: dev, Proof: &party.WalletProof{WalletKey: party.WalletKey(wal.Key), Device: dev, From: now - 60, Until: now + 3600, Statement: s.Sign1, Key: s.COSEKey}}
	}
	v := peerView{now: partyT0}
	for name, c := range map[string]struct {
		addr []byte
		ok   bool
	}{"enterprise": {ent, true}, "base": {base, true}, "reward": {reward, false}, "key hash": {wal.Key[:], false}} {
		got, why := v.provenAddress(peer(c.addr))
		if (why == "") != c.ok || c.ok && string(got) != string(c.addr) {
			t.Errorf("%s: %x %q", name, got, why)
		}
	}
	if _, why := (peerView{now: partyT0.Add(2 * time.Hour)}).provenAddress(peer(ent)); why == "" {
		t.Error("the address of an ended binding is used")
	}
	bad := peer(ent)
	bad.Proof.Unverified = "x"
	if _, why := v.provenAddress(bad); why == "" {
		t.Error("the address of a damaged binding is used")
	}
}
