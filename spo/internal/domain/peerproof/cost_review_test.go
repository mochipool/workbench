package peerproof_test

import (
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
)

// Review R13: a peer's script is bounded before it is evaluated, and a kept
// verdict stands only for the evidence it was made of.
//
// spec: SPO-Xparty-INV-106
func TestReviewJudgingAScriptIsBoundedAndKept(t *testing.T) {
	subs := []nativescript.Script{sigOf(1)}
	for range peerproof.MaxJudgedParts {
		subs = append(subs, group(nativescript.All, 0))
	}
	got, err := peerproof.Assess(ch, scriptAnswer(group(nativescript.All, 0, subs...), 1), now+5, slot100, 0)
	if err != nil || got.Standing != peerproof.StandingNotProven || !strings.Contains(got.StandingText(), "too large to judge") {
		t.Fatalf("parts: %v %v %q", err, got.Standing, got.StandingText())
	}
	var many []nativescript.Script
	for i := range peerproof.MaxJudgedKeys + 1 {
		k := sigOf(1)
		if i > 0 {
			k.Key = nativescript.KeyHash{byte(i)}
		}
		many = append(many, k)
	}
	got, err = peerproof.Assess(ch, scriptAnswer(group(nativescript.Any, 0, many...), 1), now+5, slot100, 0)
	if err != nil || got.Standing != peerproof.StandingNotProven || !strings.Contains(got.StandingText(), "too large to judge") {
		t.Fatalf("keys: %v %v %q", err, got.Standing, got.StandingText())
	}

	two := scriptAnswer(group(nativescript.AtLeast, 2, sigOf(1), sigOf(2)), 1)
	first, err := peerproof.Assess(ch, two, now+5, slot100, 0)
	if err != nil || first.Judged == nil || first.Standing != peerproof.StandingPartial {
		t.Fatalf("%v %+v", err, first)
	}
	// A marker no judgement gives shows that the kept verdict was taken.
	kept := *first.Judged
	kept.Why = "kept"
	again, err := peerproof.AssessKept(ch, two, now+5, slot100, 0, &kept)
	if err != nil || again.Why != "kept" {
		t.Errorf("judged again: %v %q", err, again.Why)
	}
	other, err := peerproof.AssessKept(ch, two, now+5, peerproof.SlotReading{Slot: 101, Known: true}, 0, &kept)
	if err != nil || other.Why == "kept" {
		t.Errorf("a verdict for another slot was taken: %v %q", err, other.Why)
	}
}
