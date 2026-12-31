//go:build linux || darwin

package main

import (
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
	"github.com/mochipool/workbench/spo/internal/platform/workflow"
)

// Every task of every workflow is a command of the tree, with flags and arguments that
// it takes; so is every flag with which a task goes on after a refusal.
//
// spec: SPO-Xmail-IF-741
func TestEveryWorkflowStepIsACommand(t *testing.T) {
	answers := workflow.Values{
		"pool": "p", "wallet": "w", "pledge": "1000", "cost": "170", "margin": "2.5", "relay": "relay.example.com:3001,192.0.2.7:3002", "ticker": "TEST",
		"title": "A pool", "about": "It makes blocks", "home": "https://example.com", "metaurl": "https://example.com/p.json",
		"recipient": "/k", "out": "/o", "epoch": "500", "poolid": "pool1x", "cold": "/c", "vrf": "/v", "to": "w2", "amount": "12.5", "target": "p",
		"action": "gov_action1x", "decision": "yes", "votefile": "p_1.pool.vote", "drep": "always-abstain", "drepname": "d", "backup": "/b", "card": "/card.svg",
		"theircard": "/t.svg", "person": "bob", "role": "signer, coordinator",
	}
	for id, a := range map[string]string{"pledge": "5", "relay": "relay.example.com:1", "ticker": "NEW", "title": "x", "about": "y", "home": "https://a.example", "metaurl": "https://b.example", "cost": "340", "margin": "1"} {
		answers["new-"+id] = a
	}
	tree := buildRoot(newDeps(io.Discard, io.Discard, nil))
	for _, c := range workflow.Contexts {
		for _, w := range c.Workflows {
			r := workflow.Start(w, nil)
			for _, s := range w.Steps {
				for _, in := range [][]workflow.Input{w.Asks, s.Task.Asks} {
					if err := r.Answer(in, answers); err != nil {
						t.Errorf("%s, %s: %v", w.ID, s.Task.ID, err)
					}
					for _, i := range in {
						if i.Class != "" && !slices.Contains(uihint.Classes, i.Class) {
							t.Errorf("%s: no class %q", i.ID, i.Class)
						}
					}
				}
				line := s.Task.Command(r.Values)
				cmd, rest, err := tree.Find(line.Path)
				if err != nil || len(rest) > 0 || cmd.RunE == nil {
					t.Errorf("%s, %s: no command %q", w.ID, s.Task.ID, strings.Join(line.Path, " "))
					continue
				}
				if err := cmd.ParseFlags(line.Flags); err != nil {
					t.Errorf("%s, %s: %v", w.ID, s.Task.ID, err)
				}
				if err := cmd.ValidateArgs(line.Args); err != nil && !s.Task.Guided {
					t.Errorf("%s, %s: %v", w.ID, s.Task.ID, err)
				}
				for _, a := range s.Task.Accepts {
					if cmd.Flags().Lookup(strings.TrimPrefix(a.Flag, "--")) == nil {
						t.Errorf("%s has no flag %s", cmd.CommandPath(), a.Flag)
					}
				}
			}
		}
	}
}

// The commands of the registration, one after the other as the engine gives them, end
// in a signed transaction: each finds what the ones before it made.
//
// spec: SPO-Xmail-IF-741
func TestTheRegistrationWorkflowEndsInATransaction(t *testing.T) {
	alice := newOperator(t, "alice", "offline")
	r := workflow.Start(workflow.Find("register"), nil)
	answers := workflow.Values{"pool": "quartz", "wallet": "apay", "pledge": "100", "cost": "200", "margin": "5", "relay": "relay.example.org:3001",
		"ticker": "QRTZ", "title": "Quartz", "about": "A pool for tests", "home": "https://example.org", "metaurl": "https://example.org/p.json"}
	if err := r.Answer(r.Missing(), answers); err != nil {
		t.Fatal(err)
	}
	for _, s := range r.W.Steps {
		if err := r.Answer(s.Task.Asks, answers); err != nil {
			t.Fatal(err)
		}
		if s.Task.ID == "stake" { // it would spend what the snapshot below holds
			continue
		}
		c := s.Task.Command(r.Values)
		args := append(append(slices.Clone(c.Path), c.Flags...), c.Args...)
		if cmd, _, err := buildRoot(newDeps(io.Discard, io.Discard, nil)).Find(c.Path); err == nil && cmd.Flags().Lookup("shelley-genesis") != nil {
			args = alice.g(args...)
		}
		var lines []string
		if s.Task.ID == "register" {
			lines = []string{"y", "y"}
		}
		out := alice.answer(lines, args...)
		switch s.Task.ID {
		case "wallet":
			for _, m := range addrLine.FindAllStringSubmatch(out, -1) {
				if m[1] == "Payment address" {
					poolSnapshot(t, filepath.Join(alice.dir, cli.TransferFileName), m[2])
				}
			}
		case "register":
			mustHave(t, out, "Queued transaction ")
		}
	}
}

// The registration of a pool in the real program, on a new workspace without a party
// identity: the home offers contexts and no commands, the passphrase is asked once,
// the steps follow each other, and after leaving it goes on where it stopped.
//
// spec: SPO-Xmail-IF-740, SPO-Xmail-IF-741, SPO-Xmail-IF-742, SPO-Xmail-SEC-740
func TestPTYAPoolIsSetUpByAWorkflow(t *testing.T) {
	dir := copyWorkspace(t)
	p := startTUI(t, dir, 40, 110)
	p.wait("Look after a pool")
	if s := p.screen(); strings.Contains(s, "descriptor") || strings.Contains(s, "catalyst") {
		t.Errorf("the home lists commands:\n%s", s)
	}
	p.send("j") // off the row that opens the workspace
	p.send(keyEnter)
	p.wait("Register a new pool")
	p.send(keyEnter)
	p.wait("Passphrase:")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("Pool name")
	p.typeText("fresh")
	p.send(keyDown)
	p.send("\x15")
	p.typeText("purse")
	p.send(keyCtrlR)
	p.wait("Makes a payment key and a stake key")
	p.send(keyEnter)
	p.wait("Created wallet purse") // the wallet, and no question for the passphrase
	p.wait("enter go on")
	p.send(keyEnter)
	// offline there is nothing to look at: the step refuses, and may be passed over
	p.wait("exit 1")
	p.send(keyEnter)
	p.wait("this step did not finish")
	p.send("x")
	p.wait("> Register the stake key")
	p.send("x")
	p.wait("> Make the pool's cold key")
	p.send(keyEnter)
	for _, step := range []struct {
		line string
		cold bool // the cold key has a passphrase of its own, which is always asked
	}{{"spo pool keys generate fresh", true}, {"spo pool vrf generate fresh", false}, {"spo pool kes generate fresh", false}, {"spo pool opcert issue fresh", true}} {
		p.wait(step.line)
		if step.cold {
			p.wait("Cold-key passphrase")
			p.typeText(testColdPass)
			p.send(keyEnter)
			if step.line == "spo pool keys generate fresh" { // the first cold key sets it
				p.wait("Repeat it")
				p.typeText(testColdPass)
				p.send(keyEnter)
			}
		}
		p.wait("enter go on")
		if s := p.screen(); strings.Contains(s, "failed") {
			t.Fatalf("the step failed:\n%s", s)
		}
		p.send(keyEnter)
	}
	p.wait("Write the pool's settings")
	p.wait("Pledge (ada)")
	p.typeText("1000")
	p.send(keyEsc)
	p.wait("> Write the pool's settings")
	p.send(keyEsc)
	p.wait("Bring in a pool by its id")
	// started again, it knows what is done, and asks for no passphrase to know it
	p.send(keyEnter)
	p.wait("Pool name")
	p.typeText("fresh")
	p.send(keyDown)
	p.send("\x15")
	p.typeText("purse")
	p.send(keyCtrlR)
	p.wait("> Put ada in the wallet")
	p.wait("Make the wallet  done before")
	p.send(keyEsc)
	p.wait("Bring in a pool by its id")
	p.send("q")
	p.exited()
	p.checkRestored()
	p.noSecretAnywhere(testPass)
}

// Bringing in a pool from its folders opens the guide of the import, and leaving the
// guide leads back to the workflow.
//
// spec: SPO-Xmail-IF-741
func TestPTYFoldersAreBroughtInByAWorkflow(t *testing.T) {
	p := startTUI(t, copyWorkspace(t), 40, 110)
	p.wait("Look after a pool")
	p.send("/")
	p.typeText("from its folders")
	p.wait("Bring in a pool")
	p.send(keyEnter)
	p.wait("Passphrase:")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("enter go on")
	p.send(keyEnter)
	p.wait("Guided import")
	p.send(keyEsc)
	p.wait("> Choose the folders")
	p.send(keyEsc)
	p.wait("Look after a pool")
	p.send("q")
	p.exited()
	p.checkRestored()
	p.noSecretAnywhere(testPass)
}
