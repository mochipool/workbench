//go:build linux

package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// field moves the cursor of a form down to a field and types into it.
func (p *ptyTUI) field(name, text string) {
	p.t.Helper()
	for range 40 {
		if strings.Contains(p.screen(), "> "+name) {
			p.typeText(text)
			return
		}
		p.send(keyDown)
		time.Sleep(60 * time.Millisecond)
	}
	p.t.Fatalf("no field %q in the form:\n%s", name, p.screen())
}

// submit runs the form that is open, answers its questions in order, each by the
// words it asks with, and waits for the words of the outcome.
func (p *ptyTUI) submit(outcome string, asked ...[2]string) {
	p.t.Helper()
	p.send(keyCtrlR)
	for _, q := range asked {
		p.wait(q[0])
		p.typeText(q[1])
		p.send(keyEnter)
	}
	p.wait(outcome)
	p.t.Log("after " + outcome + "\n" + p.screen())
}

// Journeys 2, 5, 9 and 10 with nothing but the TUI on both sides: one card each way
// and four groups typed, a message written while the peer is away and delivered when
// it comes, a wallet proof asked for and given, and the peer shut out.
//
// spec: SPO-Xmail-IF-032, SPO-Xmail-IF-049
func TestPTYPeersFromTheCardToTheRevoke(t *testing.T) {
	if testing.Short() {
		t.Skip("long: two processes on pseudo-terminals over a relay")
	}
	k := standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob := ps[0], ps[1]
	k.funded, _ = bob.wallet("bpay")
	alice.identity()
	bob.identity()
	t.Setenv("SPO_PTY_CHAIN", k.funded)
	ip := ownAddress(t)
	t.Setenv("NO_PROXY", ip)
	t.Setenv("no_proxy", ip)
	cards := t.TempDir()
	pass := [2]string{"Passphrase:", testPass}

	a := startSpo(t, 40, 130, "-C", alice.dir)
	b := startSpo(t, 40, 130, "-C", bob.dir)

	// 2: a card each way, and what was read over the phone
	for _, x := range []struct {
		p    *ptyTUI
		card string
	}{{a, "alice.card"}, {b, "bob.card"}} {
		x.p.wait("session off")
		x.p.send("4")
		x.p.wait("Peers")
		x.p.send("e")
		x.p.wait("spo party card export")
		x.p.typeText(filepath.Join(cards, x.card))
		x.p.submit("+ done", pass)
		x.p.send(keyEsc)
	}
	for _, x := range []struct {
		p                  *ptyTUI
		card, name, groups string
	}{{a, "bob.card", "bob", bob.groups}, {b, "alice.card", "alice", alice.groups}} {
		x.p.send("4")
		x.p.send("a")
		x.p.wait("spo party enroll")
		x.p.typeText(filepath.Join(cards, x.card))
		x.p.field("--as", x.name)
		x.p.field("--role", "signer")
		x.p.submit("Imported the link card of "+x.name, pass, [2]string{"groups", x.groups})
		x.p.send(keyEsc)
	}

	// 5: bob is away; what alice writes waits, and goes when he comes
	a.send("1")
	a.session(alice.genesis)
	a.send("4")
	a.wait("bob")
	a.send(keyEnter)
	a.wait("Conversation with bob")
	a.typeText("are you there")
	a.send(keyEnter)
	a.wait("[waiting")
	b.send("1")
	b.session(bob.genesis)
	a.wait("[delivered]")
	b.send("2")
	b.wait("are you there")

	// 9: a proof of the wallet, asked for from the list and answered from the inbox
	a.send(keyEsc)
	a.wait("i details")
	a.send("c")
	a.wait("$ spo party challenge")
	a.submit("+ done", pass)
	b.wait("1 TO DECIDE")
	t.Log("bob is asked\n" + b.screen())
	b.send("2")
	b.wait("proof")
	b.send(keyEnter)
	b.wait("spo party prove")
	b.field("--key", "bpay")
	b.submit("+ done", pass)
	a.send("4")
	a.wait("a wallet proof from bob: proven")
	for end := time.Now().Add(ptyWait); strings.Contains(a.screen(), "not proven") && time.Now().Before(end); { // the list follows the mail
		time.Sleep(50 * time.Millisecond)
	}
	if s := a.screen(); strings.Contains(s, "not proven") {
		t.Errorf("the list does not show the proof:\n%s", s)
	}
	t.Log("alice sees\n" + a.screen())

	// 10: bob's computer is stolen
	a.send("x")
	a.wait("$ spo party revoke")
	a.submit("+ done", pass, [2]string{"[y/N]", "y"})
	a.send("4")
	a.wait("No peer yet.") // the list has those who can be written to
	t.Log("alice sees\n" + a.screen())

	for _, p := range []*ptyTUI{a, b} {
		p.send(keyEsc)
		p.send("q")
		p.wait("Quit? The session ends with it")
		p.send("y")
		p.exited()
		p.checkRestored()
		p.noSecretAnywhere(testPass)
	}
}
