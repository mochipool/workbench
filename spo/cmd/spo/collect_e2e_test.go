package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	dgov "github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// A pool whose cold key is on another computer votes and retires, and a co-owner's
// stake key signs its delegation over a session: each transaction is built once,
// signed by its holders and then sent. Nothing for the cold key reaches the outbox.
//
// spec: SPO-Xparty-PRE-301, SPO-Xparty-IF-301, SPO-Xparty-OUT-301, SPO-Xparty-INV-301, SPO-Xparty-SEC-301
func TestJourneyCollectVoteRetireDelegate(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole journey of two operators, from their first command to the last")
	}
	k := standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob, cold := ps[0], ps[1], newOperator(t, "cold", "offline")
	k.funded, _ = alice.wallet("apay")
	bob.wallet("bpay")
	alice.identity()
	bob.identity()
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n) }

	id := poolIDRE.FindString(cold.do("pool", "keys", "generate", "quartz"))
	cold.do("pool", "export-key", "quartz", at("quartz.vkey"))
	alice.do("pool", "import-key", "quartz", at("quartz.vkey"))
	meet(alice, bob, "--role", "coordinator", "--key-role", "stake", "--pool", id)
	alice.answer([]string{addressGroups(t, bob.do("stake", "export-key", "bpay", at("bpay.vkey")))}, "stake", "import-key", "bpay", at("bpay.vkey"))

	// ---- the vote: cold key by file, co-owner told
	pid, err := chain.ParsePoolBech32(id)
	if err != nil {
		t.Fatal(err)
	}
	action := dgov.ActionID{TxID: chain.TxID{0x11}, Index: 3}
	vf, err := native.Ledger{}.BuildVoteFile(dgov.Vote{Voter: dgov.Voter{Role: dgov.RolePool, Cred: dgov.Credential{Hash: pid}}, Action: action, Decision: dgov.No}, "")
	if err != nil {
		t.Fatal(err)
	}
	putPublic(t, alice.dir, ports.NamedRef{Name: "quartz_260101000001", Kind: ports.VotePoolFile}, vf.Envelope)
	vote := alice.g("vote", "submit", "apay", "quartz_260101000001.pool.vote")
	if out, err := alice.try([]string{"y"}, vote...); err == nil || !strings.Contains(err.Error(), "Pass --collect NAME") {
		t.Fatalf("a vote without the cold key: %v\n%s", err, out)
	}
	out := alice.answer([]string{"y"}, append(vote, "--collect", "ballot")...)
	mustHave(t, out, "Nothing was sent", "1 of 2 signed", "quartz.node", "spo tx witness export ballot quartz.node FILE")
	alice.refused("already exists", append(vote, "--collect", "ballot", "--yes")...)
	mustHave(t, alice.do("tx", "witness", "list"), "ballot", "1 of 2 signed")

	out = alice.do(alice.g("party", "request", "queue", "ballot")...)
	mustHave(t, out, "the cold key never signs over a session, and nothing was sent")
	if box := alice.do("outbox"); strings.Contains(box, "for bob") {
		t.Errorf("something was queued:\n%s", box)
	}
	alice.refused("signs by file", alice.g("tx", "witness", "assign", "ballot", "quartz.node", "bob")...)
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "tell", "ballot", "bob")...), "votes no as pool:", "for bob")

	alice.do("tx", "witness", "export", "ballot", "quartz.node", at("vote.witness"))
	mustHave(t, bob.do("tx", "witness", "show", at("vote.witness")), "WHAT ITS SIGNER IS WARNED OF", "COLD KEY of the pool\n   "+id, "Nothing was signed here")
	cold.refused("signs only when you name it", cold.g("tx", "witness", "sign", at("vote.witness"), "--key", "quartz")...)
	mustHave(t, cold.answer([]string{"y"}, cold.g("tx", "witness", "sign", at("vote.witness"), "--key", "quartz.node")...),
		"BEFORE YOU SIGN", "you sign with the COLD KEY of the pool\n   "+id, "Signed.")
	alice.refused("not every slot is signed", alice.g("tx", "witness", "send", "ballot")...)
	mustHave(t, alice.do(alice.g("tx", "witness", "import", "ballot", at("vote.witness"))...), "Every slot is signed")
	if out, err := alice.try([]string{"n"}, alice.g("tx", "witness", "send", "ballot")...); err == nil || len(k.submitted) != 0 {
		t.Fatalf("sent after a no: %v\n%s", err, out)
	}
	sent := regexp.MustCompile(`tx id\s+([0-9a-f]{64})`).FindStringSubmatch(alice.do(alice.g("tx", "witness", "status", "ballot")...))
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "ballot")...), "Submitted transaction "+sent[1])
	if len(k.submitted) != 1 {
		t.Fatalf("%d transactions were submitted", len(k.submitted))
	}
	mustHave(t, alice.do("tx", "witness", "list"), "No transaction waits for signatures")

	// ---- the retirement: given up once, then sent; its record waits for the block
	alice.describe("apay")
	alice.do(alice.g("pool", "retire-cert", "quartz")...)
	retire := alice.g("pool", "retire", "quartz", "apay", "--collect", "goodbye")
	alice.refused("Pass --collect NAME", alice.g("pool", "retire", "quartz", "apay")...)
	mustHave(t, alice.answer([]string{"y"}, retire...), "1 of 2 signed")
	mustHave(t, alice.do(alice.g("tx", "witness", "clear", "goodbye", "--yes")...), "Discarded goodbye")
	mustHave(t, alice.answer([]string{"y"}, retire...), "1 of 2 signed") // the certificate stayed
	alice.do("tx", "witness", "export", "goodbye", "quartz.node", at("retire.witness"))
	mustHave(t, cold.answer([]string{"y"}, cold.g("tx", "witness", "sign", at("retire.witness"), "--key", "quartz.node")...), "BEFORE YOU SIGN", "RETIRE")
	alice.do(alice.g("tx", "witness", "import", "goodbye", at("retire.witness"))...)
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "goodbye", "--no-wait")...), "Submitted transaction ", "retirement record of pool quartz")
	if len(k.submitted) != 2 {
		t.Fatalf("%d transactions were submitted", len(k.submitted))
	}

	// ---- the co-owner's delegation: his stake key signs over a session
	out = alice.answer([]string{"y"}, alice.g("stake", "delegate", "bpay", id, "--payer", "apay", "--allow-unverified", "--single-source", "--collect", "move")...)
	mustHave(t, out, "bpay.staking", "spo tx witness assign move bpay.staking PARTY")
	mustHave(t, alice.do(alice.g("tx", "witness", "assign", "move", "bpay", "bob")...), `is asked from "bob"`, "spo party request queue move")
	mustHave(t, alice.do(alice.g("party", "request", "queue", "move")...), "1 request(s) sealed into the outbox")
	a, b := alice.start("session"), bob.start("session")
	b.waitFor(t, "is pending. Read it with: spo party review")
	bob.answer([]string{"y"}, bob.g("party", "approve", reviewIDRE.FindStringSubmatch(bob.do("inbox"))[1])...)
	a.waitFor(t, "spo tx witness send move")
	b.stop(t)
	a.stop(t)
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "move")...), "Submitted transaction ")
	if len(k.submitted) != 3 {
		t.Errorf("%d transactions were submitted", len(k.submitted))
	}
}

// Two of three members pay out of a shared wallet: each makes the wallet from the
// same public keys and gets the same address, one builds the payment, and the second
// signature comes back as a file. The third member's key is refused in its place.
//
// spec: SPO-Xparty-PRE-302, SPO-Xparty-OUT-302, SPO-Xparty-SEC-302
func TestJourneySharedWalletPayment(t *testing.T) {
	k := standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob, carol := ps[0], ps[1], newOperator(t, "carol", "offline")
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n) }
	dest, _ := alice.wallet("amember")
	bob.wallet("bmember")
	carol.wallet("cmember")
	alice.do("wallet", "export-key", "amember", at("a.vkey"))
	bob.do("wallet", "export-key", "bmember", at("b.vkey"))
	carol.do("wallet", "export-key", "cmember", at("c.vkey"))

	addrRE := regexp.MustCompile(`addr_test1w[a-z0-9]+`)
	out := alice.do("wallet", "shared", "new", "coop", "--required", "2", "--member", "amember", "--member", "bob="+at("b.vkey"), "--member", "carol="+at("c.vkey"))
	mustHave(t, out, "2 of 3 members sign", "(key here)", "compare the whole address over the phone")
	addr := addrRE.FindString(out)
	out = bob.do("wallet", "shared", "new", "ours", "--required", "2", "--member", "carol="+at("c.vkey"), "--member", "alice="+at("a.vkey"), "--member", "bmember")
	if addr == "" || addrRE.FindString(out) != addr {
		t.Fatalf("two members have two addresses: %s and\n%s", addr, out)
	}
	alice.refused("already has an address", "wallet", "shared", "new", "coop", "--required", "1", "--member", "amember", "--member", "bob="+at("b.vkey"))
	k.funded = addr

	pay := alice.g("wallet", "shared", "send", "coop", dest, "5000000")
	alice.refused("name the 2 members", pay...)
	pay = append(pay, "--signer", "amember", "--signer", "bob")
	if out, err := alice.try([]string{"y"}, pay...); err == nil || !strings.Contains(err.Error(), "--collect NAME") {
		t.Fatalf("one signature: %v\n%s", err, out)
	}
	mustHave(t, alice.answer([]string{"y"}, append(pay, "--collect", "rent")...), "1 of 2 signed", "spo tx witness export rent bob FILE")
	alice.do("tx", "witness", "export", "rent", "bob", at("rent.witness"))
	carol.refused("", carol.g("tx", "witness", "sign", at("rent.witness"), "--key", "cmember")...)
	signed := bob.answer([]string{"y"}, bob.g("tx", "witness", "sign", at("rent.witness"), "--key", "bmember")...)
	mustHave(t, signed, "BEFORE YOU SIGN", "SHARED WALLET", "5.000000 ADA goes out to", "goes to your shared wallet ours", "Signed.")
	mustHave(t, strings.Join(strings.Fields(signed), " "), "the script of your SHARED WALLET ours, "+addr, "(2 of 3 keys sign; your key is a member)", "the fee is ",
		"it SPENDS 1000.000000 ADA of your SHARED WALLET ours, "+addr)
	alice.do(alice.g("tx", "witness", "import", "rent", at("rent.witness"))...)
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "rent")...), "SHARED WALLET", "Submitted transaction ")
	if len(k.submitted) != 1 {
		t.Errorf("%d transactions were submitted", len(k.submitted))
	}
}

// Bob pays out of the wallet that takes two of three, to a script that he opens alone
// and that lists Alice's key as well, and puts that script in the file he gives her.
// The review does not call that address the shared wallet, and names what goes there.
//
// spec: SPO-Xparty-SEC-303, SPO-Xparty-SEC-862
func TestAWitnessFileWithAnotherScriptIsNotTheSharedWallet(t *testing.T) {
	k := standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob, carol := ps[0], ps[1], newOperator(t, "carol", "offline")
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n) }
	member := map[string]sharedwallet.Member{}
	for o, name := range map[*operator]string{alice: "a", bob: "b", carol: "c"} {
		o.wallet(name + "member")
		o.do("wallet", "export-key", name+"member", at(name+".vkey"))
		b, err := os.ReadFile(at(name + ".vkey"))
		if err != nil {
			t.Fatal(err)
		}
		key, err := hex.DecodeString(regexp.MustCompile(`5820([0-9a-f]{64})`).FindStringSubmatch(string(b))[1])
		if err != nil {
			t.Fatal(err)
		}
		member[name] = sharedwallet.Member{Name: name, Key: [32]byte(key)}
	}
	script := func(m int, names ...string) (hexScript, addr string) {
		var ms []sharedwallet.Member
		for _, n := range names {
			ms = append(ms, member[n])
		}
		w, err := sharedwallet.New(m, ms)
		if err != nil {
			t.Fatal(err)
		}
		a, err := w.Address(0)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(w.Script().Encode()), string(a)
	}
	rent, rentAddr := script(2, "a", "b", "c")
	trap, trapAddr := script(1, "a", "b")
	mustHave(t, alice.do("wallet", "shared", "new", "rent", "--required", "2", "--member", "amember", "--member", "bob="+at("b.vkey"), "--member", "carol="+at("c.vkey")), rentAddr)
	bob.do("wallet", "shared", "new", "rent", "--required", "2", "--member", "bmember", "--member", "alice="+at("a.vkey"), "--member", "carol="+at("c.vkey"))
	k.funded = rentAddr

	bob.answer([]string{"y"}, bob.g("wallet", "shared", "send", "rent", trapAddr, "5000000", "--signer", "bmember", "--signer", "alice", "--collect", "bills")...)
	bob.do("tx", "witness", "export", "bills", "alice", at("bills.witness"))
	b, err := os.ReadFile(at("bills.witness"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(b), rent) != 1 {
		t.Fatalf("the script is not in the file as it was made: %s", b)
	}
	if err := os.WriteFile(at("bills.witness"), []byte(strings.Replace(string(b), rent, trap, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := alice.try([]string{"n"}, alice.g("tx", "witness", "sign", at("bills.witness"), "--key", "amember")...)
	out = strings.Join(strings.Fields(out), " ")
	mustHave(t, out, "BEFORE YOU SIGN", "it carries the script of "+trapAddr+", which is NOT a wallet of this workspace",
		"5.000000 ADA goes out to "+trapAddr, "your key is a member of your shared wallet rent, and the file does not carry its script", "the fee is ",
		"it SPENDS 1000.000000 ADA of your SHARED WALLET rent, "+rentAddr)
	if strings.Contains(out, "the script of your SHARED WALLET") {
		t.Errorf("the script is called the shared wallet:\n%s", out)
	}
}

// A pool with two owners changes its pledge: the new certificate is a re-registration,
// pays no second deposit, and the co-owner is asked again. His review begins with what
// the change is, against the pool as his own provider has it now.
//
// spec: SPO-05c-INV-001, SPO-Xparty-IF-010, SPO-Xparty-SEC-201
func TestJourneyPoolUpdateWithACoOwner(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a pool registration and its update by two devices over a relay")
	}
	alice, bob, k := coSigners(t)
	sign := func() (review string) {
		t.Helper()
		a, b := alice.start("session"), bob.start("session")
		b.waitFor(t, "is pending. Read it with: spo party review")
		id := reviewIDRE.FindStringSubmatch(bob.do("inbox"))[1]
		review = bob.do(bob.g("party", "review", id)...)
		mustHave(t, bob.answer([]string{"y"}, bob.g("party", "approve", id)...), "Signed.")
		a.waitFor(t, "The collection is complete: finish it with spo pool register quartz apay")
		b.stop(t)
		a.stop(t)
		return review
	}
	sign()
	first := alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay")...)
	mustHave(t, first, "deposit      500", "Submitted transaction ")

	// the pool is on the chain as it was registered
	raw, err := os.ReadFile("../../internal/adapters/koios/testdata/pool_info_registered.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	pid, err := chain.ParsePoolBech32(poolIDRE.FindString(first))
	if err != nil {
		t.Fatal(err)
	}
	rows[0]["pool_id_bech32"], rows[0]["pool_id_hex"] = pid.Bech32(), hex.EncodeToString(pid[:])
	rows[0]["pledge"], rows[0]["fixed_cost"], rows[0]["margin"] = "100000000", "200000000", 0.05
	k.mu.Lock()
	k.pool, _ = json.Marshal(rows)
	k.mu.Unlock()

	mustHave(t, alice.do("pool", "descriptor", "set", "quartz", "poolPledge=250000000"), "generate")
	alice.do(alice.g("pool", "cert", "generate", "quartz")...)
	mustHave(t, alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay", "--allow-pending", "--single-source")...),
		"re-registration", "waiting for 1 signature(s)")
	alice.do(alice.g("party", "request", "queue", "quartz")...)
	review := sign()
	mustHave(t, review[:strings.Index(review, "Whose money moves")], "the pledge was 100", "will be 250")
	out := alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay")...)
	mustHave(t, out, "re-registration", "Submitted transaction ")
	if strings.Contains(out, "deposit      500") {
		t.Errorf("a second deposit:\n%s", out)
	}
	if len(k.submitted) != 2 {
		t.Errorf("%d transactions were submitted", len(k.submitted))
	}
}
