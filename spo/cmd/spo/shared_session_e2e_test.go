package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Two of three members pay out of their shared wallet without a file: alice proposes
// and signs, bob and carol are asked in a session, each reads on their own computer
// what leaves which wallet, carol says no, bob signs, and alice sends it.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-INV-605, SPO-Xparty-PRE-601, SPO-Xparty-OUT-601
func TestJourneySharedWalletOverASession(t *testing.T) {
	k := standInsMore(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob", "carol")
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n+".vkey") }
	for _, p := range ps {
		p.identity()
		p.wallet(p.name + "key")
		p.do("wallet", "export-key", p.name+"key", at(p.name))
	}
	var addr string
	for i, p := range ps {
		args := []string{"wallet", "shared", "new", []string{"coop", "ours", "club"}[i], "--required", "2"}
		for _, m := range ps {
			if m == p {
				args = append(args, "--member", p.name+"key")
			} else {
				args = append(args, "--member", m.name+"="+at(m.name))
			}
		}
		m := sharedAddrRE.FindStringSubmatch(p.do(args...))
		if m == nil || addr != "" && m[1] != addr {
			t.Fatalf("%s has another address: %v, not %s", p.name, m, addr)
		}
		addr = m[1]
	}
	alice, bob, carol := ps[0], ps[1], ps[2]
	meet(alice, bob, "--role", "coordinator", "--key-role", "payment", "--shared-wallet", "ours")
	meet(alice, carol, "--role", "coordinator", "--key-role", "payment", "--shared-wallet", "club")
	k.funded = addr
	dest, _ := alice.wallet("shop")

	pay := alice.g("wallet", "shared", "send", "coop", dest, "30000000")
	alice.refused("at least the 2 members", append(pay, "--signer", "bob", "--collect", "few")...)
	mustHave(t, alice.answer([]string{"y"}, append(pay, "--collect", "rent")...), "1 of 2 signed (any 2 of the 3 members asked)")
	alice.do(alice.g("tx", "witness", "assign", "rent", "bob", "bob")...)
	alice.do(alice.g("tx", "witness", "assign", "rent", "carol", "carol")...)
	mustHave(t, alice.do(alice.g("party", "request", "queue", "rent", "--purpose", "the rent")...), "2 request(s) sealed into the outbox")

	a, b, c := alice.start("session"), bob.start("session"), carol.start("session")
	b.waitFor(t, "is pending. Read it with: spo party review")
	c.waitFor(t, "is pending. Read it with: spo party review")
	id := func(p *operator) string {
		m := reviewIDRE.FindStringSubmatch(p.do("inbox"))
		if m == nil {
			t.Fatalf("the inbox of %s names no request", p.name)
		}
		return m[1]
	}
	watch := alice.start("tx", "witness", "status", "rent", "--watch")
	watch.waitFor(t, "Waiting for signatures.")
	carol.do(carol.g("party", "refuse", id(carol), "--reason", "too much")...)
	a.waitFor(t, "refusal to sign from carol")
	review := bob.do(bob.g("party", "review", id(bob))...)
	shows(t, review, "BEFORE YOU SIGN", "SHARED WALLET ours, "+addr, "2 of 3 keys sign", "IN PLAIN WORDS  Payment", "Sends 30 ADA to an address with no name here", "goes out to "+dest, "goes back to the shared wallet ours", "the fee of")
	if i := strings.Index(review, "Whose money moves"); i < 0 || !strings.Contains(review[:i], "SHARED WALLET ours") {
		t.Errorf("the review does not begin with the wallet:\n%s", review)
	}
	if strings.Contains(review, "coop") {
		t.Errorf("the wallet has the name that alice gives it:\n%s", review)
	}
	mustHave(t, bob.answer([]string{"y"}, bob.g("party", "approve", id(bob))...), "leaves the shared wallet ours", "Signed.")
	a.waitFor(t, "The collection is complete: send it with spo tx witness send rent")
	a.waitFor(t, "[x] bob (pays bob): signed")
	watch.waitFor(t, "Signatures: 2 of 2 (any 2 of these 3 people), complete")
	for _, s := range []*bg{c, b, a} {
		s.stop(t)
	}

	mustHave(t, alice.do("tx", "witness", "status", "rent"), "2 of 2 signed (any 2 of the 3 members asked)", "not needed any more", "The shared wallet has the 2 signatures that it asks for.")
	mustHave(t, alice.do("inbox"), "no signature is missing: send it with spo tx witness send rent")
	alice.refused("no other is needed", alice.g("party", "request", "queue", "rent")...)
	mustHave(t, alice.answer([]string{"y"}, alice.g("tx", "witness", "send", "rent")...), "Submitted transaction ")
	v, _ := k.lastView(t, 1)
	if len(v.Outputs) != 2 || v.Outputs[0].Address != dest || v.Outputs[0].Lovelace != 30_000_000 || v.Outputs[1].Address != addr ||
		v.Outputs[1].Lovelace+v.Fee != 970_000_000 {
		t.Errorf("outputs %+v, fee %d", v.Outputs, v.Fee)
	}
}
