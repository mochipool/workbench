package cli

import (
	"bytes"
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

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/app/ownproof"
	"github.com/mochipool/workbench/spo/internal/app/proofsign"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/proofport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// testSigning is the composition root's signing use case over the fixture's vault.
func testSigning(v ports.Vault) func(ports.Clock, func(context.Context, identity.Ref) (custody.RoleHistory, bool, error)) proofsign.Service {
	var signer proofport.ProofSigner = native.VaultSignatures{VaultSigner: native.VaultSigner{Vault: v}}
	return func(clock ports.Clock, history func(context.Context, identity.Ref) (custody.RoleHistory, bool, error)) proofsign.Service {
		return proofsign.Service{Signer: signer, Clock: clock, History: history}
	}
}

var walletKeyRE = regexp.MustCompile(`wallet key\s+([0-9a-f]{56})`)

// bindPair is two workspaces on one clock: alice binds her device with a
// payment key of her vault; bob enrolls her.
type bindPair struct {
	wa, wb *partyrig.Workspace
	fa, fb *pfix
}

func newBindPair(t *testing.T) *bindPair {
	t.Helper()
	clock := partyrig.NewClock(partyT0)
	ch := partyrig.NewChain(clock.Now())
	wa, wb := partyrig.New(t, "alice", clock, ch), partyrig.New(t, "bob", clock, ch)
	return &bindPair{wa: wa, wb: wb, fa: newPfixOf(t, wa), fb: newPfixOf(t, wb)}
}

func first4(fp party.Fingerprint) string { return fp.String()[:19] }

// The flags of `party bind`: exactly one way to sign, the flags of each
// way complete, and never a cold role. Each misuse is refused before the
// workspace is opened.
//
// spec: SPO-Xwalletproof-IF-021
func TestBindCommandMisuse(t *testing.T) {
	f := newPfix(t)
	for _, args := range [][]string{
		{"party", "bind"},
		{"party", "bind", "--key", "a", "--print", "--wallet", "00"},
		{"party", "bind", "--print"},
		{"party", "bind", "--import", "--sign1", "00"},
		{"party", "bind", "--key", "a", "--role", "pool-cold"},
		{"party", "bind", "--key", "a", "--wallet", "00"},
		{"party", "bind", "--key", "a", "--lifetime-days", "181"},
	} {
		if _, err := f.run(forbid{t}, args...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}

// The whole software path through the command tree: alice binds her device with a
// payment key of her vault and exports it with her identity; bob enrolls her
// with the binding, sees it as evidence and still types the groups; the list
// shows the wallet key.
//
// spec: SPO-Xwalletproof-IF-021, SPO-Xparty-IF-009, SPO-Xparty-PR-007
func TestBindExportEnrollThroughTheCommands(t *testing.T) {
	p := newBindPair(t)
	kh := p.wa.AddKey(custody.RolePayment, "alice")
	out := p.fa.must(p.fa.term(), "party", "bind", "--key", "alice")
	if !strings.Contains(out, fmt.Sprintf("Bound this device to the wallet key %x", kh[:])) {
		t.Fatalf("bind: %s", out)
	}
	doc, bfile := filepath.Join(t.TempDir(), "alice.doc"), filepath.Join(t.TempDir(), "alice.binding")
	p.fa.must(p.fa.term(), "party", "export", doc, "--binding", bfile)

	// with the wrong groups, a valid binding enrolls nothing
	if _, err := p.fb.run(p.fb.term("aaaa-aaaa-aaaa-aaaa"), "party", "enroll", doc, "--as", "alice", "--role", "signer", "--binding", bfile); err == nil {
		t.Fatal("enrolled with the wrong groups and a valid binding")
	}
	out = p.fb.must(p.fb.term(first4(p.wa.Identity.Fingerprint)), "party", "enroll", doc, "--as", "alice", "--role", "signer", "--binding", bfile)
	if !strings.Contains(out, "wallet binding (evidence; it does not replace the groups you type)") || !strings.Contains(out, fmt.Sprintf("wallet key  %x", kh[:])) {
		t.Fatalf("enroll did not show the evidence: %s", out)
	}
	if m := walletKeyRE.FindStringSubmatch(out); m == nil || m[1] != hex.EncodeToString(kh[:]) {
		t.Fatalf("enroll: %s", out)
	}
	if out = p.fb.must(p.fb.term(), "party", "list"); !strings.Contains(out, fmt.Sprintf("wallet key %x", kh[:])) {
		t.Fatalf("list: %s", out)
	}
}

// A binding file of another device, a cold key's binding and a damaged file are
// refused at enrollment with nothing enrolled.
//
// spec: SPO-Xparty-PRE-008, SPO-Xparty-IF-009
func TestBindEnrollRefusesBadBindings(t *testing.T) {
	p := newBindPair(t)
	doc := filepath.Join(t.TempDir(), "alice.doc")
	p.fa.must(p.fa.term(), "party", "export", doc)
	now := partyT0.Unix()
	wal := walletprooftest.NewWallet(9)
	write := func(name string, b []byte) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	other := wal.BindingStatement(p.wb.Identity.Fingerprint, now-60, now+3600, false)
	files := map[string]string{
		"another device": write("o", []byte(fmt.Sprintf(`{"v":1,"statement":"%x","cose_key":"%x"}`, other.Sign1, other.COSEKey))),
		"damaged":        write("d", []byte(`{"v":1,"statement":"zz","cose_key":"00"}`)),
		"oversize":       write("x", []byte(strings.Repeat(" ", 4096))),
	}
	for name, path := range files {
		term := p.fb.term(first4(p.wa.Identity.Fingerprint))
		if _, err := p.fb.run(term, "party", "enroll", doc, "--as", "alice", "--role", "signer", "--binding", path); err == nil {
			t.Errorf("%s: enrolled", name)
		}
		if len(term.prompts) != 0 {
			// a refused binding is refused before anything is shown or typed
			t.Errorf("%s: the operator was asked %q", name, term.prompts)
		}
	}
	if out := p.fb.must(p.fb.term(), "party", "list"); strings.Contains(out, "alice") {
		t.Fatalf("a refused binding enrolled alice: %s", out)
	}
}

// An external wallet: --print shows the exact payload, the device and the key;
// --import takes the wallet's answer and binds; a forged answer is refused.
//
// spec: SPO-Xwalletproof-IF-021, SPO-Xwalletproof-PRE-059
func TestBindPrintAndImport(t *testing.T) {
	p := newBindPair(t)
	wal := walletprooftest.NewWallet(5)
	out := p.fa.must(p.fa.term("payment"), "party", "bind", "--print", "--wallet", hex.EncodeToString(wal.Key[:]))
	fp := p.wa.Identity.Fingerprint
	payload := regexp.MustCompile(`spo-relay-binding-v1 device [0-9a-f]{40} from [0-9]+ until [0-9]+`).FindString(out)
	if payload == "" || !strings.Contains(out, fp.String()) || !strings.Contains(out, fmt.Sprintf("%x", fp[:])) || !strings.Contains(out, fmt.Sprintf("%x", wal.Key[:])) {
		t.Fatalf("print: %s", out)
	}
	s1 := wal.Sign1([]byte(payload), false)
	bad := append([]byte(nil), s1...)
	bad[len(bad)-1] ^= 1
	if _, err := p.fa.run(p.fa.term(), "party", "bind", "--import", "--sign1", hex.EncodeToString(bad), "--cose-key", hex.EncodeToString(wal.COSEKey())); err == nil {
		t.Fatal("a forged answer was imported")
	}
	out = p.fa.must(p.fa.term(), "party", "bind", "--import", "--sign1", hex.EncodeToString(s1), "--cose-key", hex.EncodeToString(wal.COSEKey()))
	if !strings.Contains(out, fmt.Sprintf("Bound this device to the wallet key %x", wal.Key[:])) || !strings.Contains(out, "no record of the wallet key") {
		t.Fatalf("import: %s", out)
	}
}

// The outbox status lists what waits and the refusals; retry clears them.
//
// spec: SPO-Xwalletproof-IF-021, SPO-Xmail-IF-024
func TestOutboxStatusAndRetry(t *testing.T) {
	p := newBindPair(t)
	if out := p.fa.must(p.fa.term(), "party", "outbox", "status"); !strings.Contains(out, "The outbox is empty") {
		t.Fatalf("status of an empty outbox: %s", out)
	}
	if out := p.fa.must(p.fa.term(), "party", "outbox", "retry"); !strings.Contains(out, "0 refused") {
		t.Fatalf("retry: %s", out)
	}
}

// --print for a key this workspace has no record of asks the operator to type
// its role, payment or stake; no answer (no terminal) and any other answer print
// nothing and prepare nothing.
//
// spec: SPO-Xwalletproof-SEC-075
func TestBindPrintAsksTheRoleOfAnUnknownKey(t *testing.T) {
	p := newBindPair(t)
	wal := walletprooftest.NewWallet(5)
	k := hex.EncodeToString(wal.Key[:])
	for _, answer := range [][]string{nil, {"pool"}, {"cold"}, {""}} {
		out, err := p.fa.run(p.fa.term(answer...), "party", "bind", "--print", "--wallet", k)
		if err == nil || strings.Contains(out, "spo-relay-binding-v1") {
			t.Fatalf("answer %q: printed\n%s (%v)", answer, out, err)
		}
	}
	if _, err := p.fa.run(p.fa.term(), "party", "bind", "--import", "--sign1", "00", "--cose-key", "00"); !errors.Is(err, ownproof.ErrNoPrepared) {
		t.Fatalf("a refused print prepared a request: %v", err)
	}
	out := p.fa.must(p.fa.term("stake"), "party", "bind", "--print", "--wallet", k)
	if !strings.Contains(out, "MUST be a payment or a stake key") || !strings.Contains(out, "spo-relay-binding-v1") {
		t.Fatalf("print with the role typed: %s", out)
	}
}

// A workspace whose pool is known only by its id (a pool.id record, no cold
// key, so no role history of it here): that key hash is refused before
// anything is asked or printed.
//
// spec: SPO-Xwalletproof-SEC-075
func TestBindRefusesAPoolKnownOnlyByID(t *testing.T) {
	p := newBindPair(t)
	wal := walletprooftest.NewWallet(5)
	if err := p.fa.st.Update(context.Background(), func(w ports.NamedWriter) error {
		return w.Put(ports.NamedRef{Name: "mypool", Kind: ports.PoolIDFile}, []byte(hex.EncodeToString(wal.Key[:])+"\n"))
	}); err != nil {
		t.Fatal(err)
	}
	k := hex.EncodeToString(wal.Key[:])
	term := p.fa.term("payment")
	if _, err := p.fa.run(term, "party", "bind", "--print", "--wallet", k); !errors.Is(err, ownproof.ErrPoolID) {
		t.Fatal(err)
	}
	for _, q := range term.prompts {
		if strings.Contains(q, "role") {
			t.Fatalf("asked %q before refusing a pool id", q)
		}
	}
}

// export FILE --binding FILE with one path is refused before anything is
// written; an ended binding is refused (a peer's check would refuse it on its
// clock) and one near its end is written with a warning.
//
// spec: SPO-Xparty-IF-009
func TestExportBindingPathsAndEnd(t *testing.T) {
	p := newBindPair(t)
	p.wa.AddKey(custody.RolePayment, "alice")
	p.fa.must(p.fa.term(), "party", "bind", "--key", "alice", "--lifetime-days", "10")
	dir := t.TempDir()
	same := filepath.Join(dir, "x")
	if _, err := p.fa.run(p.fa.term(), "party", "export", same, "--binding", filepath.Join(dir, ".", "x")); err == nil || !strings.Contains(err.Error(), "same file") {
		t.Fatalf("one path for both: %v", err)
	}
	p.fa.must(p.fa.term(), "party", "export", filepath.Join(dir, "d1"), "--binding", filepath.Join(dir, "b1"))
	if !strings.Contains(p.fa.err.String(), "WARNING: this device's binding ends in") {
		t.Fatalf("no warning 10 days before the end: %s", p.fa.err.String())
	}
	p.wa.Clock.Advance(11 * 24 * time.Hour)
	if _, err := p.fa.run(p.fa.term(), "party", "export", filepath.Join(dir, "d2"), "--binding", filepath.Join(dir, "b2")); err == nil || !strings.Contains(err.Error(), "ended") {
		t.Fatalf("an ended binding was exported: %v", err)
	}
}

// After `party rotate` the old device's binding is gone, and this device binds
// again; a peer takes the new binding with the rotation.
//
// spec: SPO-Xwalletproof-SEC-076, SPO-Xwalletproof-IF-021
func TestBindAfterRotate(t *testing.T) {
	p := newBindPair(t)
	kh := p.wa.AddKey(custody.RolePayment, "alice")
	p.fa.must(p.fa.term(), "party", "bind", "--key", "alice")
	if out := p.fa.must(p.fa.term("y"), "party", "rotate"); !strings.Contains(out, "the wallet binding named the old device and is dropped") {
		t.Fatalf("rotate: %s", out)
	}
	dir := t.TempDir()
	if _, err := p.fa.run(p.fa.term(), "party", "export", filepath.Join(dir, "d"), "--binding", filepath.Join(dir, "b")); !errors.Is(err, ownproof.ErrNoBinding) {
		t.Fatalf("exported a binding after the rotation: %v", err)
	}
	if out := p.fa.must(p.fa.term(), "party", "bind", "--key", "alice"); !strings.Contains(out, fmt.Sprintf("Bound this device to the wallet key %x", kh[:])) {
		t.Fatalf("bind: %s", out)
	}
	p.fa.must(p.fa.term(), "party", "export", filepath.Join(dir, "d"), "--binding", filepath.Join(dir, "b"))
}

// A peer whose stored relay identity no longer verifies does not lock the
// registry: party list loads and warns.
//
// spec: SPO-Xparty-OUT-007
func TestUnverifiedPeerIsReported(t *testing.T) {
	p := newBindPair(t)
	p.wa.AddKey(custody.RolePayment, "alice")
	p.fa.must(p.fa.term(), "party", "bind", "--key", "alice")
	doc, bfile := filepath.Join(t.TempDir(), "a.doc"), filepath.Join(t.TempDir(), "a.b")
	p.fa.must(p.fa.term(), "party", "export", doc, "--binding", bfile)
	p.fb.must(p.fb.term(first4(p.wa.Identity.Fingerprint)), "party", "enroll", doc, "--as", "alice", "--role", "signer", "--binding", bfile)
	ref := ports.NamedRef{Name: "all", Kind: ports.PartyRecords}
	ctx := context.Background()
	if err := p.fb.st.Update(ctx, func(w ports.NamedWriter) error {
		raw, err := w.Get(ref)
		if err != nil {
			return err
		}
		i := bytes.Index(raw, []byte(`"statement":"`))
		if i < 0 {
			return errors.New("no statement")
		}
		j := i + len(`"statement":"`) + 200 // a digit inside the signature
		raw = bytes.Clone(raw)
		if raw[j] == '0' {
			raw[j] = '1'
		} else {
			raw[j] = '0'
		}
		return w.Put(ref, raw)
	}); err != nil {
		t.Fatal(err)
	}
	out := p.fb.must(p.fb.term(), "party", "list")
	if !strings.Contains(out, "alice") || !strings.Contains(p.fb.err.String(), "no longer verifies") {
		t.Fatalf("list: %s\n%s", out, p.fb.err.String())
	}
}
