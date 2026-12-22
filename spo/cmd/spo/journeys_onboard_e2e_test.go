package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The journeys of ADR 0016 as an operator who takes the obvious way meets them
// (docs/development/journey-findings.md). The ten journeys themselves are in
// journeys_e2e_test.go.

// J1-1: a person at a terminal who names no mode is asked which one, and a script
// gets offline, as before.
//
// spec: SPO-Xcustody-IF-012
func TestJourney01InitAsksForTheMode(t *testing.T) {
	ask := func(lines ...string) (string, string, error) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "w")
		term := &fakeTerm{secrets: []string{testPass, testPass, "@LASTGROUP"}, lines: lines}
		out, err := exec(t, term, "-C", dir, "init", "--network", "preview")
		return dir, out, err
	}
	// an empty answer is no answer: there is no default
	_, out, err := ask("", "lite", "light", "y")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "Which mode?", "air-gapped", "no sessions", "mode light", "third-party service")
	if _, out, err = ask("1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "mode offline", "With one computer and no backup, NOTHING can be recovered")
	if dir, out, err := ask("", "", ""); err == nil || exists(filepath.Join(dir, "workspace.spo")) {
		t.Errorf("no mode chosen, and yet: %v\n%s", err, out)
	}
	// no terminal for a line, and a script: not asked
	if _, out, err = ask(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "mode offline")
	o := filepath.Join(t.TempDir(), "s")
	pf, pfd := fdIn(t, testPass+"\n")
	defer pf.Close()
	_, rfd := fdOut(t)
	out, err = exec(t, &fakeTerm{lines: []string{"light"}}, "-C", o, "init", "--network", "preview", "--passphrase-fd", pfd, "--recovery-key-fd", rfd)
	if err != nil || strings.Contains(out, "Which mode?") || !strings.Contains(out, "mode offline") {
		t.Errorf("a script was asked: %v\n%s", err, out)
	}
}

// J2-1: a workspace that was offline first has an identity that cannot connect.
// Every message about it names the command that adds the node key, and after it
// and the peer's confirmation the two meet. Then a copy of her workspace is lost: the
// same command replaces the key, bob's running session takes the announcement and
// after his confirmation they meet again with no new card.
//
// spec: SPO-Xparty-INV-107, SPO-Xparty-IF-008, SPO-Xpeerlink-INV-208
func TestJourney02OfflineIdentityGetsANodeKey(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole journey of two operators, from their first command to the last")
	}
	standIns(t)
	derp := privateDERP(t)
	bob := newPeers(t, derp, "bob")[0]
	bob.identity()
	carol := newOperator(t, "carol", "offline")
	mustHave(t, carol.do("party", "init", "--label", "carol"), "FILE ONLY", "spo party rotate --tailcat")
	mustHave(t, carol.do("party", "show"), "spo party rotate --tailcat")
	old := first4(t, carol.do("party", "show"))
	carol.do("provider", "set", "koios", "--url", "http://"+koiosLoopback+"/api/v1", "--yes")
	carol.do("mode", "set", "light")
	carol.setting("\n[tailcat]\nderp_map_url = \"" + derp + "\"\n")
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	carol.do("party", "export", at("carol.id"))
	bob.answer([]string{old}, "party", "enroll", at("carol.id"), "--as", "carol", "--role", "signer")
	bob.do("party", "export", at("bob.id"))
	carol.answer([]string{bob.groups}, "party", "enroll", at("bob.id"), "--as", "bob", "--role", "signer")
	carol.refused("spo party rotate --tailcat", "party", "card", "export", at("no.card"), "--for", "bob")
	carol.refused("leave --link out", "party", "rotate", "--tailcat", "--link")

	out := carol.answer([]string{"y"}, "party", "rotate", "--tailcat")
	mustHave(t, out, "ADDS a tailcat node key", "(added)", "spo outbox export DIR")
	m := newFPRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no new fingerprint:\n%s", out)
	}
	carol.do("outbox", "export", at("out"))
	files, err := filepath.Glob(at("out/*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("%d announcements: %v", len(files), err)
	}
	bob.do(bob.g("inbox", "import", files[0])...)
	mustHave(t, bob.answer([]string{m[1][:19], "n"}, "party", "rotation", "accept", "carol"), "adds a tailcat node key", "Accepted.")
	carol.do("party", "card", "export", at("carol.card"), "--for", "bob")
	bob.do("party", "card", "import", at("carol.card"))
	bob.do("party", "card", "export", at("bob.card"), "--for", "carol")
	carol.do("party", "card", "import", at("bob.card"))
	a := bob.start("session")
	c := carol.start("session")
	c.waitFor(t, "bob is online")
	a.waitFor(t, "carol is online")
	before := carol.do("party", "show")
	if out, err := carol.try([]string{"y"}, "party", "rotate", "--tailcat"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("the node key was replaced beside a session: %v\n%s", err, out)
	}
	if carol.do("party", "show") != before {
		t.Fatal("the identity changed")
	}
	c.stop(t)

	out = carol.answer([]string{"y"}, "party", "rotate", "--tailcat", "--link")
	mustHave(t, out, "REPLACES the tailcat node key", `announced to the device of: "bob"`, "(replaced:", "no new link card is needed")
	if m = newFPRE.FindStringSubmatch(out); m == nil {
		t.Fatalf("no new fingerprint:\n%s", out)
	}
	a.waitFor(t, "a rotation announcement from carol")
	mustHave(t, bob.answer([]string{m[1][:19], "n"}, "party", "rotation", "accept", "carol"), "replaces its tailcat node key", "its new address came with the announcement")
	c = carol.start("session")
	c.waitFor(t, "bob is online")
	c.stop(t)
	a.stop(t)
}

// J2-2: one card each way and a phone call, and two operators who had nothing of
// each other are peers: identity, address, wallet proof and, from an owner, the
// public stake key.
//
// spec: SPO-Xpeerlink-INV-206, SPO-Xpeerlink-INV-207, SPO-Xpeerlink-OUT-205, SPO-Xparty-PR-001, SPO-Xparty-SEC-202
func TestJourney02OneCardEachWay(t *testing.T) {
	standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob := ps[0], ps[1]
	alice.wallet("apay")
	_, bobStake := bob.wallet("bpay")
	alice.identity()
	bob.identity()
	for _, o := range ps {
		o.do("party", "bind", "--key", o.name[:1]+"pay")
	}
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }

	mustHave(t, alice.do("party", "card", "export", at("alice.card")), "NOT sealed", "wallet proof   yes", "FIRST FOUR groups")
	card := bob.do("party", "card", "export", at("bob.card"), "--stake-key", "bpay")
	mustHave(t, card, bobStake, "public stake keys")
	raw, err := os.ReadFile(at("bob.card"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "PaymentSigningKey") || strings.Contains(string(raw), "StakeSigningKey") {
		t.Fatal("a card holds a signing key")
	}

	// a key shared by somebody who is not enrolled is not taken
	alice.refused("not from an enrolled party", "stake", "import-key", "bpay", at("bob.card"))
	// somebody else's groups enroll nobody
	if out, err := alice.try([]string{alice.groups}, "party", "enroll", at("bob.card"), "--as", "bob", "--role", "signer"); err == nil {
		t.Fatalf("enrolled on the wrong groups:\n%s", out)
	}
	// a card that was changed on the way is refused before anything is asked
	changed := changedCard(t, at("bob.card"), at("changed.card"))
	if out, err := alice.try([]string{bob.groups}, "party", "enroll", changed, "--as", "bob", "--role", "signer"); err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Fatalf("a changed card: %v\n%s", err, out)
	}
	mustHave(t, alice.do("party", "list"), "No party is enrolled")

	mustHave(t, alice.answer([]string{bob.groups}, "party", "enroll", at("bob.card"), "--as", "bob", "--role", "signer"),
		"the card holds: link address yes; wallet proof yes; public stake keys bpay", "Enrolled bob.", "Imported the link card of bob", "spo stake import-key bpay")
	bob.answer([]string{alice.groups}, "party", "enroll", at("alice.card"), "--as", "alice", "--role", "signer")
	for _, o := range []struct {
		o    *operator
		peer string
	}{{alice, "bob"}, {bob, "alice"}} {
		mustHave(t, o.o.do("party", "show", o.peer), "proven: the key signed for this device")
		mustHave(t, o.o.do("party", "card", "list"), `"`+o.peer+`"  card imported`)
	}
	// enrolling took no stake key in, and a signed card does not spare the groups
	notLeaked(t, alice.do("list"), "bpay")
	alice.refused("no terminal", "stake", "import-key", "bpay", at("bob.card"))
	if out, err := alice.try([]string{"aaaa aaaa aaaa aaaa"}, "stake", "import-key", "bpay", at("bob.card")); err == nil || strings.Contains(out, bobStake) {
		t.Fatalf("a key of a card on the wrong groups: %v\n%s", err, out)
	}
	notLeaked(t, alice.do("list"), "bpay")
	mustHave(t, alice.answer([]string{addressGroups(t, card)}, "stake", "import-key", "bpay", at("bob.card")), "From the link card of bob", bobStake)
	alice.refused("was imported before", "party", "card", "import", at("bob.card"))

	a, b := alice.start("session"), bob.start("session")
	a.waitFor(t, "bob is online")
	b.waitFor(t, "alice is online")
	alice.do("message", "bob", "one card each")
	b.waitFor(t, "    | one card each")
	b.stop(t)
	a.stop(t)

	// a card is taken for seven days
	moveClock(t, 8*24*time.Hour)
	alice.refused("older than 7 days", "party", "card", "import", at("bob.card"))
}

// changedCard is the card at from with one public stake key, address or proof
// byte changed, as somebody on the way could.
func changedCard(t *testing.T, from, to string) string {
	t.Helper()
	raw, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	body, err := base64.StdEncoding.DecodeString(f["body"].(string))
	if err != nil {
		t.Fatal(err)
	}
	f["body"] = base64.StdEncoding.EncodeToString(bytes.Replace(body, []byte(`"name":"bpay"`), []byte(`"name":"apay"`), 1))
	out, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return to
}

// J1-2 and J1-3: one command lists the names, and a name is taken with or
// without the suffix of an account. Two accounts cannot be told apart only by a
// suffix: the second is refused when it is made.
//
// spec: SPO-Xcustody-IF-013, SPO-Xcustody-IF-014
func TestJourney01ListAndShortNames(t *testing.T) {
	standIns(t)
	o := newOperator(t, "alice", "offline")
	mustHave(t, o.do("list"), "wallets          -", "pools            -", "parties          -")
	pay, stake := o.wallet("apay")
	o.identity()
	o.do("wallet", "new", "bare")
	out := o.do("list")
	mustHave(t, out, "wallets          apay, bare", "stake accounts   apay")
	for _, secret := range []string{pay, stake, "addr_test", "stake_test", "ed25519", "PaymentSigningKey"} {
		if strings.Contains(out, secret) {
			t.Errorf("list prints %q:\n%s", secret, out)
		}
	}
	for _, key := range []string{"apay", "apay.payment", "apay.staking", "bare", "bare.payment"} {
		o.do("party", "bind", "--key", key)
	}
	mustHave(t, o.do("party", "bind", "--key", "apay.staking"), "Bound this device")
	dir := t.TempDir()
	for i, key := range []string{"apay", "apay.staking"} {
		mustHave(t, o.do("stake", "export-key", key, filepath.Join(dir, string(rune('a'+i)))), stake)
	}
	// the names that could mean two things do not come to exist
	for _, args := range [][]string{{"wallet", "new", "apay"}, {"wallet", "new", "apay.payment"}, {"wallet", "new", "bare", "--stake"}} {
		o.refused("already exist", args...)
	}
	mustHave(t, o.do("wallet", "rename", "apay.payment", "apay2.staking"), "now named")
	mustHave(t, o.do("list"), "wallets          apay2, bare")
}

// J10-1: `spo lost` prints the steps for this workspace with its names, and
// changes nothing.
//
// spec: SPO-Xcustody-IF-015
func TestJourney10LostPrintsTheSteps(t *testing.T) {
	standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob := ps[0], ps[1]
	alice.wallet("apay")
	alice.identity()
	bob.identity()
	alice.do("party", "bind", "--key", "apay")
	mustHave(t, alice.do("lost"), "changes nothing", "spo workspace rotate --policy standard", "spo party proof revoke --key apay", "spo wallet send apay NEWWALLET ALLFUNDS", "NOTHING can be recovered")
	meet(alice, bob, "--role", "signer")
	before := alice.do("store", "verify")
	out := alice.do("lost")
	mustHave(t, out, "Phone your peers first: bob.", "spo party revoke NAME", "spo party rotate --link", "store restore BACKUPFILE")
	mustHave(t, alice.do("lost", "--peer", "bob"), "spo party revoke bob", "spo party enroll THEIR.card --as NEWNAME --role signer", "THEIR keys were on that device")
	alice.refused(`no party named "carol"; enrolled: bob`, "lost", "--peer", "carol")
	if after := alice.do("store", "verify"); after != before {
		t.Errorf("lost changed the workspace:\n%s\n%s", before, after)
	}
	mustHave(t, alice.do("party", "list"), "bob  active")
	alice.answer([]string{"y"}, "party", "revoke", "bob")
	alice.refused("bob is revoked already", "lost", "--peer", "bob")
}

// J2-3 and J3-2: the help of `party enroll` says what each role lets the peer
// do, and a queued message for a peer without a link card says so in the list
// too.
//
// spec: SPO-Xmail-IF-025
func TestJourney03OutboxSaysThereIsNoCard(t *testing.T) {
	standIns(t)
	ps := newPeers(t, "http://127.0.0.1:1/unused", "alice", "bob")
	alice, bob := ps[0], ps[1]
	alice.identity()
	bob.identity()
	mustHave(t, alice.do("party", "enroll", "--help"), "To only", "it may ask YOU for signatures", "your own other computer", "no right over your keys")
	id := filepath.Join(t.TempDir(), "bob.id")
	bob.do("party", "export", id)
	alice.answer([]string{bob.groups}, "party", "enroll", id, "--as", "bob", "--role", "signer")
	alice.do("message", "bob", "hello")
	out := alice.do("outbox")
	mustHave(t, out, "waiting: Your devices cannot connect yet: there is no link card of bob here")
	if strings.Contains(out, "has not been online") {
		t.Errorf("the list still waits for somebody who can never be met:\n%s", out)
	}
}
