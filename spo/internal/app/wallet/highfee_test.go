package wallet

import (
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// highFees is the fake ledger with a fee of 3 ADA for every body, as parameters
// of a lying provider within the plausibility bounds could give.
type highFees struct{ *fakeLedger }

func (highFees) EstimateFee(chain.ProtocolParameters, txbuild.TxBody, uint) (chain.Lovelace, error) {
	return 3_000_000, nil
}

// `wallet send` builds its own transaction and asks itself: a fee above the
// limit is said on a line of its own to the person who confirms, and with --yes
// (nobody asked) nothing is signed. A UTxO that holds a reference script is not
// spent, and the summary says so.
//
// spec: SPO-Xchain-PR-991, SPO-Xchain-PRE-992, SPO-Xledger-PRE-996, SPO-Xledger-OUT-997
func TestAPaymentWithAHighFeeIsSaidAndNotPaidUnasked(t *testing.T) {
	r := newRig(t)
	r.uc.Fees = highFees{r.ledger}
	if _, err := r.run("5000000"); err != nil {
		t.Fatal(err)
	}
	if len(r.conf.got.Warnings) != 1 || !strings.Contains(r.conf.got.Warnings[0], "the fee of 3.000000 ADA is far more") {
		t.Fatalf("warnings %q", r.conf.got.Warnings)
	}

	r = newRig(t)
	r.uc.Fees = highFees{r.ledger}
	r.uc.Approval = ApprovalSkip
	if _, err := r.run("5000000"); !errors.Is(err, txbuild.ErrHighFeeUnconfirmed) {
		t.Fatalf("unasked: %v", err)
	}
	for _, c := range []string{"witness", "assemble", "enqueue"} {
		if r.l.count(c) != 0 {
			t.Errorf("%s ran: %v", c, r.l.calls)
		}
	}

	r = newRig(t)
	held := chain.Utxo{TxID: chain.TxID{3}, Lovelace: 9_000_000, HasReferenceScript: true}
	r.chain.utxos = append(r.chain.utxos, held)
	res, err := r.run("5000000")
	if err != nil || res.Inputs != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if len(r.conf.got.Warnings) != 1 || !strings.Contains(r.conf.got.Warnings[0], "1 UTxO(s) of the paying address hold a reference script") {
		t.Fatalf("warnings %q", r.conf.got.Warnings)
	}
	r = newRig(t)
	r.chain.utxos = []chain.Utxo{held}
	if _, err := r.run("5000000"); !errors.Is(err, txbuild.ErrOnlyReferenceScripts) {
		t.Fatalf("only a reference script: %v", err)
	}
}
