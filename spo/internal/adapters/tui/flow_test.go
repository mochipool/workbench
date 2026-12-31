package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/workflow"
)

// flowView0 is a workspace with a wallet, and a pool whose first keys are made.
func flowView0() uidesk.View {
	v := calmView()
	v.Glance.Held = map[string][]string{
		"main":   {workflow.Wallet, workflow.StakeKey},
		"quartz": {workflow.Pool, workflow.ColdKey, workflow.VRFKey},
	}
	return v
}

// The root offers at most five contexts and no command; every command is found by the
// search, and so is every workflow.
//
// spec: SPO-Xmail-IF-740
func TestTheRootOffersContexts(t *testing.T) {
	r := newDeskRig(t, false)
	n := 0
	for _, e := range r.m.entries() {
		if e.n != nil {
			t.Errorf("a command on the root: %s", e.label)
		}
		if e.home == nil {
			n++
		}
	}
	if n == 0 || n > 5 {
		t.Errorf("%d entries", n)
	}
	r.press("/")
	r.typ("renew")
	if es := r.m.entries(); len(es) == 0 || es[0].label != "Renew the KES keys" {
		t.Errorf("the search: %v", labels(es))
	}
	r.press("esc", "/")
	r.typ("pool register")
	r.press("enter")
	if r.m.screen != scForm || r.m.form.node.pathString() != "pool register" {
		t.Error("the command is not reached by the search")
	}
}

// A workflow opens the workspace, asks what it needs, runs a step only when the
// operator goes on, stops where a constraint does not hold, and ends the keeping of the
// credential when it is left.
//
// spec: SPO-Xmail-IF-741, SPO-Xmail-SEC-740
func TestAWorkflowRunsItsSteps(t *testing.T) {
	r := newDeskRig(t, false)
	r.set(flowView0())
	r.m.startFlow(workflow.Find(workflow.RenewKeys), nil)
	r.until("the passphrase is asked", func() bool { return r.m.desk.prompt() != nil })
	if r.m.screen != scFlow {
		t.Fatalf("screen %v", r.m.screen)
	}
	r.typ("xq") // typed into the question, not taken as keys
	r.press("enter")
	r.until("the pool is asked", func() bool { return r.m.screen == scForm })
	if got := r.m.form.fields[0].text.String(); got != "quartz" {
		t.Errorf("the only pool is not offered: %q", got)
	}
	r.press("ctrl+r")
	if r.m.screen != scFlow || r.m.run != nil || r.did() != "" {
		t.Fatalf("it ran before it was started: %q", r.did())
	}
	r.press("enter")
	r.until("the key is made", func() bool { return r.m.run != nil && r.m.run.done })
	if r.did() != "kes generate quartz" {
		t.Errorf("ran %q", r.did())
	}
	// the records still show no key that waits: the next step is refused
	r.press("enter")
	r.until("the constraint", func() bool { return r.m.flow.stage == flBlocked })
	if s := ansi.Strip(r.m.render()); !strings.Contains(s, "no new KES key that waits") {
		t.Errorf("no reason on:\n%s", s)
	}
	r.press("esc")
	if r.m.flow != nil || r.m.screen != scMenu {
		t.Error("the workflow is not left")
	}
}
