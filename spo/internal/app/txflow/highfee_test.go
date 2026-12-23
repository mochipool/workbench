package txflow

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// shownSummary is a confirmer that keeps what it was shown and approves.
type shownSummary struct{ got *txport.TxSummary }

func (c shownSummary) Confirm(_ context.Context, s txport.TxSummary) (bool, error) {
	*c.got = s
	return true, nil
}

// A fee above the limit of a transaction without a Plutus script is said on a
// line of its own to the person who confirms, and refused when nobody is asked.
// A Plutus transaction may pay more: a person sees its fee without the warning,
// and nobody unasked pays it either. A fee at the limit passes both ways. The
// UTxOs left out because they hold a reference script are said too.
//
// spec: SPO-Xchain-PR-991, SPO-Xchain-PRE-992, SPO-Xledger-OUT-997
func TestAHighFeeIsSaidAndNotPaidUnasked(t *testing.T) {
	built := func(fee uint64, plutus bool) Built {
		b := Built{Balanced: txbuild.Balanced{Spec: txbuild.BodySpec{Fee: txbuild.HighFee}}}
		b.Balanced.Spec.Fee += chain.Lovelace(fee)
		if plutus {
			b.Balanced.Spec.Plutus = &txbuild.PlutusAttachment{}
		}
		return b
	}
	var shown txport.TxSummary
	ask := Pipeline{Confirmer: shownSummary{&shown}}
	skip := Pipeline{Approval: ApprovalSkip}

	if _, err := ask.Confirm(context.Background(), Input{}, built(1, false)); err != nil {
		t.Fatal(err)
	}
	if len(shown.Warnings) != 1 || !strings.Contains(shown.Warnings[0], "far more than a transaction needs without a Plutus script") {
		t.Fatalf("warnings %q", shown.Warnings)
	}
	if _, err := ask.Confirm(context.Background(), Input{}, built(1, true)); err != nil || len(shown.Warnings) != 0 {
		t.Fatalf("a Plutus transaction: %q %v", shown.Warnings, err)
	}
	if _, err := ask.Confirm(context.Background(), Input{}, built(0, false)); err != nil || len(shown.Warnings) != 0 {
		t.Fatalf("at the limit: %q %v", shown.Warnings, err)
	}
	for _, plutus := range []bool{false, true} {
		skipped, err := skip.Confirm(context.Background(), Input{}, built(1, plutus))
		if !errors.Is(err, txbuild.ErrHighFeeUnconfirmed) || skipped || !strings.Contains(err.Error(), "nothing was signed") {
			t.Fatalf("plutus %v, unasked: %v %v", plutus, skipped, err)
		}
	}
	if skipped, err := skip.Confirm(context.Background(), Input{}, built(0, false)); err != nil || !skipped {
		t.Fatalf("at the limit, unasked: %v %v", skipped, err)
	}

	in := Input{Draft: txbuild.Draft{HeldBack: 2}}
	if _, err := ask.Confirm(context.Background(), in, built(0, false)); err != nil {
		t.Fatal(err)
	}
	if len(shown.Warnings) != 1 || !strings.Contains(shown.Warnings[0], "2 UTxO(s) of the paying address hold a reference script") {
		t.Fatalf("held back: %q", shown.Warnings)
	}
}
