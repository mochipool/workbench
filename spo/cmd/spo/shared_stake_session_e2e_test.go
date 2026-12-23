package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// stakeClub is a shared wallet with a stake part, 2 of 3, of alice, bob and a third
// member whose key is elsewhere; alice calls it coop, bob ours. Bob let alice ask his
// device for it (--shared-wallet), and nothing else: no pool, not unscoped.
func stakeClub(t *testing.T) (k *chainMore, alice, bob *operator, addr string) {
	t.Helper()
	k = standInsMore(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob = ps[0], ps[1]
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n+".vkey") }
	for _, p := range ps {
		p.identity()
		p.wallet(p.name + "key")
		p.do("wallet", "export-key", p.name+"key", at(p.name))
	}
	bob.wallet("third")
	bob.do("wallet", "export-key", "third", at("third"))
	one := alice.do("wallet", "shared", "new", "coop", "--required", "2", "--stake", "--member", "alicekey", "--member", "bob="+at("bob"), "--member", "carol="+at("third"))
	two := bob.do("wallet", "shared", "new", "ours", "--required", "2", "--stake", "--member", "alice="+at("alice"), "--member", "bobkey", "--member", "third")
	m, n := sharedAddrRE.FindStringSubmatch(one), sharedAddrRE.FindStringSubmatch(two)
	if m == nil || n == nil || m[1] != n[1] {
		t.Fatalf("two members have two addresses:\n%s\n%s", one, two)
	}
	meet(alice, bob, "--role", "coordinator", "--key-role", "payment", "--shared-wallet", "ours")
	k.funded = m[1]
	return k, alice, bob, m[1]
}

// askBob gives bob's slot of the collection to his device, asks it in a session, and
// returns his review; he approves, and alice sends what is complete.
func askBob(t *testing.T, k *chainMore, alice, bob *operator, coll string, review ...string) txview.TxView {
	t.Helper()
	alice.do(alice.g("tx", "witness", "assign", coll, "bob", "bob")...)
	mustHave(t, alice.do(alice.g("party", "request", "queue", coll, "--purpose", "the "+coll)...), "1 request(s) sealed into the outbox")
	a, b := alice.start("session"), bob.start("session")
	b.waitFor(t, "is pending. Read it with: spo party review")
	m := reviewIDRE.FindStringSubmatch(bob.do("inbox"))
	if m == nil {
		t.Fatal("the inbox of bob names no request")
	}
	out := bob.do(bob.g("party", "review", m[1])...)
	shows(t, out, append([]string{"BEFORE YOU SIGN", "SHARED WALLET ours", "2 of 3 keys sign"}, review...)...)
	if strings.Contains(out, "coop") || strings.Contains(out, "FOLDED") {
		t.Errorf("the review:\n%s", out)
	}
	mustHave(t, bob.answer([]string{"y"}, bob.g("party", "approve", m[1])...), "Signed.")
	a.waitFor(t, "The collection is complete: send it with spo tx witness send "+coll)
	b.stop(t)
	a.stop(t)
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", coll)...), "Submitted transaction ")
	v, _ := k.lastView(t, 1)
	return v
}

// A shared wallet with a stake part registers and delegates its votes over a session:
// alice proposes and signs, bob reads on his own computer that it registers the stake
// address of his wallet with a deposit and gives its votes to always-abstain, and signs.
//
// spec: SPO-Xparty-SEC-606, SPO-Xparty-PR-608, SPO-Xparty-INV-609, SPO-Xparty-OUT-602
func TestJourneySharedStakeDelegationOverASession(t *testing.T) {
	k, alice, bob, addr := stakeClub(t)
	k.newcomer = true
	mustHave(t, alice.answer([]string{"y"}, alice.g("wallet", "shared", "delegate", "coop", "--drep", "always-abstain", "--signer", "alicekey", "--signer", "bob", "--collect", "stk")...), "1 of 2 signed")
	v := askBob(t, k, alice, bob, "stk", "it REGISTERS the stake address of your shared wallet ours", "deposit of 2.000000 ADA",
		"it gives the voting power of your shared wallet ours to always-abstain")
	if len(v.Certificates) != 2 || v.Certificates[0].Tag != 7 || v.Certificates[1].Tag != 9 || !strings.HasPrefix(v.Certificates[0].Credential, "script:") ||
		len(v.Outputs) != 1 || v.Outputs[0].Address != addr {
		t.Errorf("%+v %+v", v.Certificates, v.Outputs)
	}
}

// The rewards of a shared wallet are withdrawn into it over a session.
//
// spec: SPO-Xparty-SEC-606, SPO-Xparty-SEC-607, SPO-Xparty-PR-608, SPO-Xparty-INV-609
func TestJourneySharedClaimRewardsOverASession(t *testing.T) {
	k, alice, bob, addr := stakeClub(t)
	k.rewards, k.drep = "7000000", "drep_always_abstain"
	mustHave(t, alice.answer([]string{"y"}, alice.g("wallet", "shared", "claim-rewards", "coop", "--signer", "alicekey", "--signer", "bob", "--collect", "rew")...), "1 of 2 signed")
	v := askBob(t, k, alice, bob, "rew", "it WITHDRAWS 7.000000 ADA of rewards", "into the wallet's own address and nowhere else")
	if len(v.Withdrawals) != 1 || v.Withdrawals[0].Lovelace != 7_000_000 || len(v.Certificates) != 0 || len(v.Outputs) != 1 || v.Outputs[0].Address != addr {
		t.Errorf("%+v %+v", v.Withdrawals, v.Outputs)
	}
}

// The stake address of a shared wallet is deregistered over a session, and the deposit
// returns to the wallet.
//
// spec: SPO-Xparty-SEC-606, SPO-Xparty-SEC-607, SPO-Xparty-PR-608, SPO-Xparty-INV-609
func TestJourneySharedDeregistrationOverASession(t *testing.T) {
	k, alice, bob, addr := stakeClub(t)
	mustHave(t, alice.answer([]string{"y"}, alice.g("wallet", "shared", "deregister", "coop", "--signer", "alicekey", "--signer", "bob", "--single-source", "--collect", "end")...), "1 of 2 signed")
	v := askBob(t, k, alice, bob, "end", "it ENDS the stake registration of your shared wallet ours", "The deposit of 2.000000 ADA returns to the wallet's own address")
	if len(v.Certificates) != 1 || v.Certificates[0].Tag != 8 || len(v.Outputs) != 1 || v.Outputs[0].Address != addr ||
		v.Outputs[0].Lovelace+v.Fee != 1_002_000_000 {
		t.Errorf("%+v %+v fee %d", v.Certificates, v.Outputs, v.Fee)
	}
}
