package main

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	dgov "github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// A pool whose cold key is on another computer votes and retires, and a co-owner's
// stake key signs its delegation over a session: each transaction is built once,
// signed by its holders and then sent. Nothing for the cold key reaches the outbox.
//
// spec: SPO-Xparty-PRE-301, SPO-Xparty-IF-301, SPO-Xparty-OUT-301, SPO-Xparty-INV-301, SPO-Xparty-SEC-301
func TestJourneyCollectVoteRetireDelegate(t *testing.T) {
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
	if out, err := alice.try([]string{"y"}, vote...); err == nil {
		t.Fatalf("a vote without the cold key went out:\n%s", out)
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
