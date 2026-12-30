//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
)

// form opens the form of a command from the search and fills it: values without a
// name are the arguments, in order, the others go to the field they name.
func (p *ptyTUI) form(command string, args []string, fields ...[2]string) {
	p.t.Helper()
	p.wait("session off")
	p.send("/")
	p.typeText(command)
	p.wait(command)
	p.send(keyEnter)
	p.wait("$ spo " + command)
	for _, a := range args {
		p.typeText(a)
		p.send(keyDown)
	}
	for _, f := range fields {
		p.field(f[0], f[1])
	}
}

// back leaves a finished command for the menu, with no search open.
func (p *ptyTUI) back() {
	p.t.Helper()
	p.send(keyEsc)
	p.wait("up/down move")
}

// readAndSay reads what is above a question to its end, and answers yes.
func (p *ptyTUI) readAndSay(question string) {
	p.t.Helper()
	p.wait(question)
	for range 20 {
		p.send(keyPgDn)
		time.Sleep(60 * time.Millisecond) // every page is drawn
	}
	p.typeText("y")
	p.send(keyEnter)
}

func (p *ptyTUI) quit(secrets ...string) {
	p.t.Helper()
	p.send("q")
	p.exited()
	p.checkRestored()
	p.noSecretAnywhere(append(secrets, testPass)...)
}

// Journey 8 in the TUI of both computers: the online one writes the state of the chain
// to the transfer file, the one with the cold key registers the pool into it, and the
// online one sends it.
//
// spec: SPO-Xmail-IF-032
func TestPTYColdKeyByFile(t *testing.T) {
	k := standIns(t)
	hot, cold := newPeers(t, "http://127.0.0.1:1/unused", "hot")[0], newOperator(t, "cold", "offline")
	pay, _ := cold.wallet("apay")
	cold.ownPool()
	cold.do("stake", "delegation-cert", "quartz", "apay")
	cold.describe("apay")
	k.funded = pay
	t.Setenv("SPO_PTY_CHAIN", pay)
	carry := func(from, to *operator) {
		b, err := os.ReadFile(filepath.Join(from.dir, cli.TransferFileName))
		if err == nil {
			err = os.WriteFile(filepath.Join(to.dir, cli.TransferFileName), b, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}

	h := startSpo(t, 40, 130, "-C", hot.dir)
	c := startSpo(t, 40, 130, "-C", cold.dir)
	h.form("offline new", nil)
	h.submit("+ done", [2]string{"Passphrase:", testPass})
	h.back()
	h.form("offline add", []string{"apay.payment"}, [2]string{"--address", pay})
	h.submit("+ done", [2]string{"Passphrase:", testPass})
	h.back()
	carry(hot, cold)

	c.form("pool cert generate", []string{"quartz"}, [2]string{"--shelley-genesis", cold.genesis})
	c.submit("+ done", [2]string{"Passphrase:", testPass})
	c.back()
	c.form("pool register", []string{"quartz", "apay"}, [2]string{"--shelley-genesis", cold.genesis})
	c.submit("Build this transaction", [2]string{"Passphrase:", testPass})
	c.readAndSay("Build this transaction") // nothing is signed yet
	c.wait("Cold-key passphrase")
	c.typeText(testColdPass)
	c.send(keyEnter)
	c.readAndSay("Sign and queue this transaction?")
	c.wait("Queued transaction ")
	t.Log("cold\n" + c.screen())
	c.back()
	c.quit(testColdPass)
	carry(cold, hot)
	h.quit()
	doc := cold.do("pool", "metadata", "show", "quartz") // the operator puts it on the web server
	web := filepath.Join(t.TempDir(), "meta.json")
	if err := os.WriteFile(web, []byte(doc[strings.Index(doc, "{"):]), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SPO_PTY_METADATA", web)
	h = startSpo(t, 40, 130, "-C", hot.dir)

	h.form("offline execute", nil)
	h.submit("[y/N]", [2]string{"Passphrase:", testPass})
	h.readAndSay("[y/N]")
	h.wait("Submitted transaction ")
	t.Log("hot\n" + h.screen())
	h.back()
	h.quit()
}

// Journey 14 in the TUI of two members: both make the wallet of three from the public
// keys and see one address, one builds a payment, the other reads and signs its file,
// and the first sends it.
//
// spec: SPO-Xmail-IF-032
func TestPTYSharedWalletPayment(t *testing.T) {
	k := standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob, carol := ps[0], ps[1], newOperator(t, "carol", "offline")
	stick := t.TempDir()
	at := func(n string) string { return filepath.Join(stick, n) }
	dest, _ := alice.wallet("amember")
	bob.wallet("bmember")
	carol.wallet("cmember")
	for o, n := range map[*operator]string{alice: "a", bob: "b", carol: "c"} {
		o.do("wallet", "export-key", n+"member", at(n+".vkey"))
	}
	pass := [2]string{"Passphrase:", testPass}

	// the address, for the stand-in chain to hold money at, is known once both agree
	address := func(p *ptyTUI, name string, members ...string) string {
		p.form("wallet shared new", []string{name}, [2]string{"--member", strings.Join(members, "\r") + "\r"}, [2]string{"--required", "2"})
		p.submit("+ done", pass)
		for _, w := range strings.Fields(p.screen()) {
			if strings.HasPrefix(w, "addr_test1w") {
				return w
			}
		}
		t.Fatalf("no address:\n%s", p.screen())
		return ""
	}
	a := startSpo(t, 40, 160, "-C", alice.dir)
	addr := address(a, "coop", "amember", "bob="+at("b.vkey"), "carol="+at("c.vkey"))
	a.back()
	a.quit()
	k.funded = addr
	t.Setenv("SPO_PTY_CHAIN", addr)
	a, b := startSpo(t, 40, 160, "-C", alice.dir), startSpo(t, 40, 160, "-C", bob.dir)
	if other := address(b, "ours", "carol="+at("c.vkey"), "alice="+at("a.vkey"), "bmember"); other != addr {
		t.Fatalf("two members have two addresses: %s and %s", addr, other)
	}
	b.back()

	a.form("wallet shared send", []string{"coop", dest, "5000000"}, [2]string{"--collect", "rent"},
		[2]string{"--shelley-genesis", alice.genesis}, [2]string{"--signer", "amember\rbob\r"})
	a.submit("[y/N]", pass)
	a.wait("IN PLAIN WORDS")
	a.wait("Sends 5 ADA from coop to")
	t.Log("alice is asked\n" + a.screen())
	a.readAndSay("[y/N]")
	a.wait("1 of 2 signed")
	t.Log("alice\n" + a.screen())
	a.back()
	a.form("tx witness export", []string{"rent", "bob", at("rent.witness")})
	a.submit("+ done", pass)
	a.back()

	b.form("tx witness sign", []string{at("rent.witness")}, [2]string{"--key", "bmember"}, [2]string{"--shelley-genesis", bob.genesis})
	b.submit("SHARED WALLET", pass)
	b.readAndSay("[y/N]")
	b.wait("Signed.")
	t.Log("bob\n" + b.screen())
	b.back()
	b.quit()

	a.form("tx witness import", []string{"rent", at("rent.witness")}, [2]string{"--shelley-genesis", alice.genesis})
	a.submit("+ done", pass)
	a.back()
	a.form("tx witness send", []string{"rent"}, [2]string{"--shelley-genesis", alice.genesis})
	a.submit("[y/N]", pass)
	a.readAndSay("[y/N]")
	a.wait("Submitted transaction ")
	t.Log("alice\n" + a.screen())
	a.back()
	a.quit()
}
