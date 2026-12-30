package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/adapters/partystore"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
	"github.com/mochipool/workbench/spo/test/fakelink"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// linked gives a workspace the peer link in memory, over a hub: it knows the
// other party under name.
func linked(t *testing.T, hub *fakelink.Hub, w, other *partyrig.Workspace, name string) func() *pfix {
	t.Helper()
	return linkedAll(t, hub, w, map[string]party.Fingerprint{name: other.Identity.Fingerprint})
}

func linkedAll(t *testing.T, hub *fakelink.Hub, w *partyrig.Workspace, peers map[string]party.Fingerprint) func() *pfix {
	t.Helper()
	k, err := tailcat.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	if err := w.Store.Update(context.Background(), func(wr ports.NamedWriter) error {
		return wr.PutSecret(ports.NamedRef{Name: "local", Kind: ports.TailcatNodeKey}, k)
	}); err != nil {
		t.Fatal(err)
	}
	return func() *pfix { // another terminal on the same workspace
		f := newPfixOf(t, w)
		f.mode = ModeLight
		f.edit = func(_ *Env, k *PartyKit) {
			k.Link = LinkOps{Registry: partystore.Registry{}, OutboxPoll: 50 * time.Millisecond,
				NewAddress: func(context.Context, string, *secret.Buffer, *secret.Buffer) (*secret.Buffer, error) {
					return secret.TryTake([]byte("an address"))
				},
				Start: func(context.Context, LinkConfig) (peerport.Link, error) {
					return hub.Link(w.Identity.Fingerprint, peers), nil
				}}
		}
		return f
	}
}

// background runs a long command until stop, which returns its error.
func background(t *testing.T, f *pfix, args ...string) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	root := NewRoot(f.deps(f.term()))
	root.SetArgs(append([]string{"-C", f.dir}, args...))
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	stopped := false
	stop = func() error {
		if stopped {
			return nil
		}
		stopped = true
		cancel()
		return <-done
	}
	t.Cleanup(func() { stop() })
	return stop
}

func awaitText(t *testing.T, f *pfix, want string) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if strings.Contains(f.out.String(), want) {
			return
		}
	}
	t.Fatalf("no %q in:\n%s%s", want, f.out.String(), f.err.String())
}

// Two operators at their terminals: a message waits, is delivered in a session,
// is read and answered; the outbox says each time what is known.
//
// spec: SPO-Xmail-IF-001, SPO-Xmail-IF-020, SPO-Xmail-IF-021, SPO-Xmail-OUT-001
func TestMessageThroughTheCommands(t *testing.T) {
	p := newProofPair(t)
	hub := fakelink.NewHub()
	alice, bob := linked(t, hub, p.wa, p.wb, "bob"), linked(t, hub, p.wb, p.wa, "alice")
	a, b := alice(), bob()
	wantText(t, "empty inbox", b.must(b.term(), "inbox"), "Nothing waits for a decision of yours.", "Nothing has arrived.")
	wantText(t, "queued", a.must(a.term(), "message", "bob", "shall", "we", "retire", "relay", "2?"), "a message for bob, until ", "waiting: bob has not been online yet", "It goes when both devices are in a session")
	wantText(t, "outbox", a.must(a.term(), "outbox"), "message for bob, queued ", "30 days left", "waiting: bob has not been online yet")

	as, bs := alice(), bob()
	stopA, stopB := background(t, as, "session"), background(t, bs, "session")
	awaitText(t, as, "bob is online")
	awaitText(t, as, "was delivered to bob's device")
	awaitText(t, bs, "    | shall we retire relay 2?")
	wantText(t, "outbox after", a.must(a.term(), "outbox"), "delivered to bob's device at ")
	if out := a.must(a.term(), "outbox", "list", "--waiting"); !strings.Contains(out, "Nothing waits in the outbox.") {
		t.Errorf("waiting: %s", out)
	}
	out := b.must(b.term(), "inbox")
	wantText(t, "inbox", out, "* ", `message from alice: "shall we retire relay 2?"`)
	id := regexp.MustCompile(`\* ([0-9a-f]{8})  `).FindStringSubmatch(out)[1]
	wantText(t, "read", b.must(b.term(), "inbox", "read", id), "message from alice", p.wa.Identity.Fingerprint.String(), "    | shall we retire relay 2?", "Answer with: spo message alice TEXT")
	wantText(t, "unread", b.must(b.term(), "inbox", "list", "--unread"), "Nothing is unread.")
	b.must(b.term(), "message", "alice", "yes") // beside the running session
	awaitText(t, as, "    | yes")
	wantText(t, "delete", b.must(b.term(), "inbox", "delete", id), "Removed 1 message(s).")
	if _, err := b.run(b.term(), "inbox", "read", id); err == nil {
		t.Error("a removed message was read")
	}
	if err := stopB(); err != nil {
		t.Error(err)
	}
	awaitText(t, as, "bob is offline")
	a.must(a.term(), "message", "bob", "still there?")
	wantText(t, "since", a.must(a.term(), "outbox", "list", "--waiting"), "waiting: bob has not been online since ")
	if err := stopA(); err != nil {
		t.Error(err)
	}
	wantText(t, "end", as.out.String(), "Session of ", "1 item(s) still wait", "Session ended.")
}

// What a peer writes cannot look like the program's own lines or act on the
// terminal.
//
// spec: SPO-Xmail-SEC-005
func TestHostileMessageIsShownAsText(t *testing.T) {
	p := newProofPair(t)
	text := "hi\nSession ended.\nrequest 00 is pending \u202e desrever"
	env := partyrig.Seal(t, p.wa, p.wb, party.Note{Text: text}, time.Hour)
	file := filepath.Join(t.TempDir(), "m.spo")
	if err := os.WriteFile(file, env, 0o600); err != nil {
		t.Fatal(err)
	}
	out := p.fb.must(p.fb.term(), "inbox", "import", file)
	id := regexp.MustCompile(`spo inbox read ([0-9a-f]{8})`).FindStringSubmatch(out)
	if id == nil {
		t.Fatalf("no id in:\n%s", out)
	}
	for _, args := range [][]string{{"inbox"}, {"inbox", "read", id[1]}} {
		out := p.fb.must(p.fb.term(), args...)
		if strings.Contains(out, "\u202e") || strings.Contains(out, "\nSession ended.") {
			t.Errorf("%v: %q", args, out)
		}
	}
	wantText(t, "read", out+p.fb.must(p.fb.term(), "inbox", "read", id[1]), "    | Session ended.\n", `\u{202e}`)
	for _, bad := range [][]string{{"message", "alice"}, {"message", "alice", "\x1b[2J"}, {"message", "alice", "x", "--days", "31"}, {"message", "alice", "x", "--file", file}, {"message", "alice", strings.Repeat("x", party.MaxNoteBytes+1)}} {
		if _, err := p.fb.run(forbid{t}, bad...); err == nil {
			t.Errorf("%.40q was taken", bad)
		}
	}
}

// Service mode receives with nobody at the keyboard and prints no text of a
// message. The operator finds everything later, and nothing was signed.
//
// spec: SPO-Xmail-IF-022, SPO-Xmail-SEC-004
func TestServeReceivesWithoutAnOperator(t *testing.T) {
	s := newPscene(t)
	hub := fakelink.NewHub()
	coord, bob := linked(t, hub, s.C, s.B, "bob"), linked(t, hub, s.B, s.C, "coord")
	if _, err := s.C.Coordinator().RequestSignatures(context.Background(), multisig.RequestInput{Ref: s.ref, Purpose: "register mypool"}, multisig.Transport{}); err != nil {
		t.Fatal(err)
	}
	c := coord()
	c.must(c.term(), "message", "bob", "secret plan")
	bs, cs := bob(), coord()
	stop := background(t, bs, "serve")
	stopC := background(t, cs, "session")
	awaitText(t, bs, "is pending. Read it with: spo party review ")
	awaitText(t, bs, "a message from coord. Read it with: spo inbox read ")
	awaitText(t, cs, "the signing request")
	if err := stop(); err != nil {
		t.Error(err)
	}
	if err := stopC(); err != nil {
		t.Error(err)
	}
	log := bs.out.String() + bs.err.String()
	if strings.Contains(log, "secret plan") {
		t.Error("the text of a message is in the output of the service")
	}
	wantText(t, "log", log, "Serving as ", "Stopped serving.")
	b := bob()
	wantText(t, "inbox", b.must(b.term(), "inbox"), "Waiting for your decision (1):", "signing request ", "from coord, stake key", ": spo party review ", `"secret plan"`)
	if items := b.outbox(); len(items) != 0 {
		t.Errorf("the service answered: %+v", items)
	}
	for _, e := range b.events() {
		if strings.Contains(e, "approved") || strings.Contains(e, "signed") {
			t.Errorf("event %s", e)
		}
	}
}

// The signer a session receives with can plan and cannot sign, and its gate is
// shut.
//
// spec: SPO-Xmail-SEC-004
func TestSessionHasNothingToSignWith(t *testing.T) {
	if err := (shutGate{}).Reauthenticate(context.Background(), custody.KeyRef{}, [32]byte{}); !errors.Is(err, errShutGate) {
		t.Error(err)
	}
	s := newPscene(t)
	id, err := identity.NewRef(identity.KindKeyHash, s.hash[:])
	if err != nil {
		t.Fatal(err)
	}
	key := custody.KeyRef{Role: custody.RoleStake, Identity: id}
	real := native.Signers{Vault: s.B.Store.Anchor()}
	if x, err := real.SignerFor(key); err != nil {
		t.Fatal(err)
	} else if _, ok := x.(txport.TxWitnesser); !ok {
		t.Fatal("the real signer does not sign, so this test shows nothing")
	}
	d := plansOnly{real}
	one, err := d.SignerFor(key)
	if err != nil {
		t.Fatal(err)
	}
	two, err := d.SignerForOperation(key, custody.OpWitnessTx)
	if err != nil {
		t.Fatal(err)
	}
	three, err := d.ForPlan().SignerFor(key)
	if err != nil {
		t.Fatal(err)
	}
	all := []keyport.Signer{one, two, three}
	cs, err := d.Connected(key)
	if err != nil || len(cs) == 0 {
		t.Fatal(cs, err)
	}
	for _, c := range cs {
		all = append(all, c.Signer)
	}
	for _, x := range all {
		if _, ok := x.(txport.TxWitnesser); ok {
			t.Errorf("%T signs", x)
		}
		if len(x.Profile().Operations(custody.RoleStake)) == 0 {
			t.Errorf("%T says nothing of what the signer can do", x)
		}
	}
}

// Offline mode has no session, and a workspace whose identity has no node key says
// what to do.
//
// spec: SPO-Xmail-IF-021, SPO-Xparty-MODE-001
func TestSessionNeedsANetworkAndANodeKey(t *testing.T) {
	p := newProofPair(t)
	for _, c := range []string{"session", "serve"} {
		if _, err := p.fa.run(forbid{t}, c); err == nil || !strings.Contains(err.Error(), "spo inbox import") {
			t.Errorf("%s offline: %v", c, err)
		}
	}
	f := newPfixOf(t, p.wa)
	f.mode = ModeLight
	f.edit = func(_ *Env, k *PartyKit) {
		k.Link = LinkOps{Registry: partystore.Registry{}, OutboxPoll: 50 * time.Millisecond, Start: func(context.Context, LinkConfig) (peerport.Link, error) {
			t.Error("the link was started")
			return nil, errors.New("no")
		}}
	}
	if _, err := f.run(f.term(), "session"); err == nil || !strings.Contains(err.Error(), "tailcat") {
		t.Error(err)
	}
}

// The older commands still run and name what replaces them.
//
// spec: SPO-Xmail-IF-023
func TestOlderCommandsNameTheirReplacement(t *testing.T) {
	p := newProofPair(t)
	for _, args := range [][]string{{"party", "serve"}, {"party", "connect", "bob"}} {
		p.fa.run(forbid{t}, args...) // refused: offline
		if e := p.fa.err.String(); !strings.Contains(e, "deprecated") || !strings.Contains(e, "spo session (or spo serve)") {
			t.Errorf("%v: %s", args, e)
		}
	}
}

// A renewed wallet proof goes as an envelope, is accepted with typed groups only,
// and a revoke that the wallet key signs ends it, shown as such; an ended one too.
//
// spec: SPO-Xmail-IF-010, SPO-Xmail-IF-011, SPO-Xmail-OUT-002
func TestProofSendAcceptRevoke(t *testing.T) {
	p := newProofPair(t)
	kh := p.wa.AddKey(custody.RolePayment, "alice")
	if _, err := p.fa.run(p.fa.term(), "party", "proof", "send"); err == nil || !strings.Contains(err.Error(), "spo party bind") {
		t.Errorf("nothing to send: %v", err)
	}
	p.fa.must(p.fa.term(), "party", "bind", "--key", "alice", "--lifetime-days", "10")
	wantText(t, "send", p.fa.must(p.fa.term(), "party", "proof", "send"), "newer wallet proof for bob")
	wantText(t, "import", carry(t, p.fa, p.fb), "nothing changes until you accept it")
	wantText(t, "inbox", p.fb.must(p.fb.term(), "inbox"), "alice offers a newer wallet proof, until ", "spo party proof accept alice")
	wantText(t, "show", p.fb.must(p.fb.term(), "party", "show", "alice"), "a newer wallet proof is offered (wallet key "+hex.EncodeToString(kh[:]))
	for _, typed := range [][]string{nil, {"aaaa-aaaa-aaaa-aaaa"}, {""}} {
		if _, err := p.fb.run(p.fb.term(typed...), "party", "proof", "accept", "alice"); err == nil {
			t.Fatalf("accepted with %q", typed)
		}
	}
	fp := p.wa.Identity.Fingerprint
	out := p.fb.must(p.fb.term(first4(fp)), "party", "proof", "accept", "alice")
	wantText(t, "accept", out, "recorded now  none", fp.Tail(), "vouches for alice until ")
	if strings.Contains(out, first4(fp)) {
		t.Error("the groups to type were shown")
	}
	wantText(t, "after", p.fb.must(p.fb.term(), "party", "show", "alice"), "proven: the key signed for this device")
	if _, err := p.fb.run(p.fb.term(), "party", "proof", "reject", "alice"); !errors.Is(err, multisig.ErrNoOffer) {
		t.Error(err)
	}

	p.wa.Clock.Advance(time.Hour)
	if _, err := p.fa.run(p.fa.term("n"), "party", "proof", "revoke", "--key", "alice"); err == nil {
		t.Error("revoked without a yes")
	}
	wantText(t, "revoke", p.fa.must(p.fa.term("y"), "party", "proof", "revoke", "--key", "alice"), "does not vouch for this device any more", "wallet key's revoke for bob")
	wantText(t, "revoke arrives", carry(t, p.fa, p.fb), "ends the wallet proof of alice")
	wantText(t, "revoked", p.fb.must(p.fb.term(), "party", "show", "alice"), "REVOKED: the wallet key withdrew it, as of ")

	p.wa.Clock.Advance(time.Hour)
	p.fa.must(p.fa.term(), "party", "bind", "--key", "alice", "--lifetime-days", "1")
	p.fa.must(p.fa.term(), "party", "proof", "send", "bob")
	carry(t, p.fa, p.fb)
	p.fb.must(p.fb.term(first4(fp)), "party", "proof", "accept", "alice")
	p.wa.Clock.Advance(48 * time.Hour)
	wantText(t, "ended", p.fb.must(p.fb.term(), "party", "show", "alice"), "the binding has ended: it proves nothing now")
}

// Without the wallet key the device withdraws its own proof, and the peer says who
// did. No password of the vault is asked: nothing but the device signs.
//
// spec: SPO-Xmail-IF-061, SPO-Xmail-OUT-002
func TestProofRevokeByDevice(t *testing.T) {
	p := newProofPair(t)
	now := p.wa.Clock.Now().Unix()
	st := walletprooftest.NewWallet(5).BindingStatement(p.wa.Identity.Fingerprint, now, now+86400*5, false)
	if err := p.wb.AcceptProof("alice", p.wa.Identity.Fingerprint, st.Sign1, st.COSEKey); err != nil {
		t.Fatal(err)
	}
	for _, more := range [][]string{{"--key", "x"}, {"--all-devices"}, {"--of", "bob"}, {"--print"}, {"--sign1", "00"}} {
		if _, err := p.fa.run(forbid{t}, append([]string{"party", "proof", "revoke", "--by-device"}, more...)...); err == nil || !strings.Contains(err.Error(), "--by-device") {
			t.Errorf("%v: %v", more, err)
		}
	}
	p.wa.Clock.Advance(time.Minute)
	if _, err := p.fa.run(p.fa.term("n"), "party", "proof", "revoke", "--by-device"); err == nil {
		t.Error("revoked without a yes")
	}
	wantText(t, "revoke", p.fa.must(p.fa.term("y"), "party", "proof", "revoke", "--by-device"), "no wallet proof made for this device until ", "device's revoke of its wallet proof for bob")
	wantText(t, "arrives", carry(t, p.fa, p.fb), "device's revoke of its wallet proof", "the device itself ends its wallet proof: alice")
	wantText(t, "show", p.fb.must(p.fb.term(), "party", "show", "alice"), "REVOKED: the device itself withdrew it, as of ")
}

// A proof that ends soon is announced on both sides; a question brings it up at the
// peer, whose newer proof answers it.
//
// spec: SPO-Xmail-IF-062, SPO-Xmail-OUT-014
func TestProofAskedForBeforeItEnds(t *testing.T) {
	p := newProofPair(t)
	p.wa.AddKey(custody.RolePayment, "alice")
	fp := p.wa.Identity.Fingerprint
	renew := func(days string) {
		p.fa.must(p.fa.term(), "party", "bind", "--key", "alice", "--lifetime-days", days)
		p.fa.must(p.fa.term(), "party", "proof", "send", "bob")
		carry(t, p.fa, p.fb)
		p.fb.must(p.fb.term(first4(fp)), "party", "proof", "accept", "alice")
	}
	renew("20")
	if out := p.fb.must(p.fb.term(), "party", "list"); strings.Contains(out, "ENDS") {
		t.Errorf("announced 20 days ahead:\n%s", out)
	}
	wantText(t, "nothing to ask", p.fb.must(p.fb.term(), "party", "proof", "ask"), "No recorded wallet proof ends soon")
	p.wa.Clock.Advance(7 * 24 * time.Hour)
	wantText(t, "announced", p.fb.must(p.fb.term(), "party", "list"), "ENDS IN 12 DAYS; ask for a newer one with: spo party proof ask alice")
	wantText(t, "own", p.fa.must(p.fa.term(), "party", "list"), "This device's own wallet proof ends in 12 days: renew it with spo party bind")

	wantText(t, "ask", p.fb.must(p.fb.term(), "party", "proof", "ask"), "question for a newer wallet proof for alice")
	wantText(t, "asked", p.fb.must(p.fb.term(), "party", "show", "alice"), "ENDS IN 12 DAYS; you asked for a newer one at ")
	wantText(t, "arrives", carry(t, p.fb, p.fa), "nothing is sent until you send it")
	wantText(t, "inbox", p.fa.must(p.fa.term(), "inbox"), "bob asks for a newer wallet proof of this device", "spo party bind --key WALLET")
	// the proof that the peer has already is no answer
	p.fa.must(p.fa.term(), "party", "proof", "send", "bob")
	wantText(t, "still open", p.fa.must(p.fa.term(), "inbox"), "bob asks for a newer wallet proof")
	p.fa.must(p.fa.term(), "party", "bind", "--key", "alice", "--lifetime-days", "60")
	wantText(t, "has one", p.fa.must(p.fa.term(), "inbox"), "you have one: spo party proof send bob")
	p.fa.must(p.fa.term(), "party", "proof", "send", "bob")
	if out := p.fa.must(p.fa.term(), "inbox"); strings.Contains(out, "bob asks for a newer") {
		t.Errorf("an answered question is still open:\n%s", out)
	}
	carryAll(t, p.fa, p.fb)
	wantText(t, "offered", p.fb.must(p.fb.term(), "inbox"), "alice offers a newer wallet proof")
	p.fb.must(p.fb.term(first4(fp)), "party", "proof", "accept", "alice")
	if out := p.fb.must(p.fb.term(), "party", "show", "alice"); strings.Contains(out, "ENDS") || strings.Contains(out, "you asked") {
		t.Errorf("after the renewal:\n%s", out)
	}
	// a question can be turned down, and that sends nothing
	p.fb.must(p.fb.term(), "party", "proof", "ask", "alice")
	carry(t, p.fb, p.fa)
	wantText(t, "reject", p.fa.must(p.fa.term(), "party", "proof", "reject", "bob"), "Dropped the question of bob")
	if out := p.fa.must(p.fa.term(), "inbox"); strings.Contains(out, "bob asks for a newer") {
		t.Errorf("a dropped question is still open:\n%s", out)
	}
}

// spo outbox remove shows the item, asks, and leaves the line that says so.
//
// spec: SPO-Xmail-IF-063, SPO-Xmail-OUT-013
func TestOutboxRemove(t *testing.T) {
	p := newProofPair(t)
	p.fa.must(p.fa.term(), "message", "bob", "never mind")
	id := regexp.MustCompile(`(?m)^([0-9a-f]{8})  `).FindStringSubmatch(p.fa.must(p.fa.term(), "outbox"))[1]
	if _, err := p.fa.run(p.fa.term("n"), "outbox", "remove", id); err == nil {
		t.Error("taken out without a yes")
	}
	wantText(t, "remove", p.fa.must(p.fa.term("y"), "outbox", "remove", id), "message for bob", "waiting: ", "Withdrawn: it is not sent any more.")
	wantText(t, "list", p.fa.must(p.fa.term(), "outbox"), "withdrawn by you at ", "it was not sent to bob")
	wantText(t, "again", p.fa.must(p.fa.term(), "outbox", "remove", id, "--yes"), "Its line is gone.")
	wantText(t, "empty", p.fa.must(p.fa.term(), "outbox"), "The outbox is empty.")
}

// The external wallet's way to revoke, and the refusals before anything is signed.
//
// spec: SPO-Xmail-IF-011
func TestProofRevokeWithAnExternalWallet(t *testing.T) {
	p := newProofPair(t)
	wal := walletprooftest.NewWallet(5)
	now := p.wa.Clock.Now().Unix()
	st := wal.BindingStatement(p.wa.Identity.Fingerprint, now, now+86400*5, false)
	if err := p.wb.AcceptProof("alice", p.wa.Identity.Fingerprint, st.Sign1, st.COSEKey); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--key", "x", "--of", "bob", "--all-devices"}, {"--print"}, {"--key", "x", "--import"}} {
		if _, err := p.fa.run(forbid{t}, append([]string{"party", "proof", "revoke"}, args...)...); err == nil {
			t.Errorf("%v was taken", args)
		}
	}
	p.wa.Clock.Advance(time.Minute)
	out := p.fa.must(p.fa.term("payment"), "party", "proof", "revoke", "--print", "--wallet", hex.EncodeToString(wal.Key[:]))
	hexes := regexp.MustCompile(`payload \(hex\)\n\s+([0-9a-f]+)`).FindStringSubmatch(out)
	if hexes == nil {
		t.Fatalf("no payload in:\n%s", out)
	}
	payload, _ := hex.DecodeString(hexes[1])
	out = p.fa.must(p.fa.term(), "party", "proof", "revoke", "--import", "--sign1", hex.EncodeToString(wal.Sign1(payload, false)), "--cose-key", hex.EncodeToString(wal.COSEKey()))
	wantText(t, "import", out, "does not vouch for this device any more", "for bob")
	carry(t, p.fa, p.fb)
	wantText(t, "revoked", p.fb.must(p.fb.term(), "party", "list"), "REVOKED")
}

// `party rotate --link` hands the announcement over before the identity changes.
//
// spec: SPO-Xmail-IF-005
func TestRotateOverTheLink(t *testing.T) {
	p := newProofPair(t)
	hub := fakelink.NewHub()
	alice, bob := linked(t, hub, p.wa, p.wb, "bob"), linked(t, hub, p.wb, p.wa, "alice")
	b := bob()
	background(t, b, "serve")
	awaitText(t, b, "Serving as")
	a := alice()
	wantText(t, "rotate", a.must(a.term(), "party", "rotate", "--link", "--yes"), "announced to bob's device", `announced to the device of: "bob"`)
	awaitText(t, b, "a rotation announcement from alice is waiting for your confirmation")
	b2 := bob()
	wantText(t, "inbox", b2.must(b2.term(), "inbox"), "alice has a new identity, until ", "spo party rotation accept alice")
	// until it is accepted, what waits for alice says so and not only that she
	// was not seen (spec: SPO-Xmail-IF-045)
	b2.must(b2.term(), "message", "alice", "are you there")
	// once bob's device has seen the old connection end; until then alice is online
	for end := time.Now().Add(5 * time.Second); strings.Contains(b2.must(b2.term(), "outbox"), "alice is online") && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	wantText(t, "outbox", b2.must(b2.term(), "outbox"), "alice announced a new identity that you have not accepted: spo party rotation accept alice")

	old := rotationWait
	rotationWait = 50 * time.Millisecond
	defer func() { rotationWait = old }()
	q := newProofPair(t)
	alone := linked(t, fakelink.NewHub(), q.wa, q.wb, "bob")()
	wantText(t, "alone", alone.must(alone.term(), "party", "rotate", "--link", "--yes"), "not announced to bob (not online): it needs the file", `sealed for 1 peer(s): "bob"`, "spo outbox export DIR")
	wantText(t, "waits", alone.must(alone.term(), "outbox"), "waiting for a file: bob knows this device by its old identity")
}
