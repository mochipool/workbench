package airgap

import (
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
)

// feeViewer stands for the transaction decoder: every transaction has the
// fee given, or fails to decode with err.
type feeViewer struct {
	reviewport.TxViewer
	fee uint64
	err error
}

func (v feeViewer) BodyOf(tx []byte) ([]byte, error) {
	if v.err != nil {
		return nil, v.err
	}
	return tx, nil
}

func (v feeViewer) View([]byte) (txview.TxView, error) { return txview.TxView{Fee: v.fee}, nil }

// The fee of a queued transaction is read from the transaction: the summary
// shows it, a high one is warned of, and nobody asked means a high fee, or one
// that could not be read, is refused with nothing submitted.
//
// spec: SPO-Xchain-PRE-982, SPO-Xchain-PR-991, SPO-Xchain-PRE-992
func TestExecuteReadsTheFeeOfTheQueuedTransaction(t *testing.T) {
	r := prepared(t)
	before := r.readText()

	// An ordinary fee: shown, no warning, and --yes submits.
	uc, sub, conf := r.executor()
	if _, err := uc.Run(bg, 1); err != nil {
		t.Fatal(err)
	}
	if len(conf.asked) != 1 || conf.asked[0].Fee == nil || *conf.asked[0].Fee != 170_000 || len(conf.asked[0].Warnings) != 0 {
		t.Errorf("summary %+v", conf.asked)
	}
	if len(sub.sent) != 1 {
		t.Fatal("not submitted")
	}

	// A high fee is warned of when someone is asked ...
	r = prepared(t)
	before = r.readText()
	uc, sub, conf = r.executor()
	uc.Viewer = feeViewer{fee: 2_500_000}
	conf.answer = false
	if _, err := uc.Run(bg, 1); !errors.Is(err, ErrDeclined) {
		t.Fatal(err)
	}
	if len(conf.asked) != 1 || *conf.asked[0].Fee != 2_500_000 || !strings.Contains(strings.Join(conf.asked[0].Warnings, " "), "2.500000 ADA") {
		t.Errorf("high fee summary %+v", conf.asked)
	}
	// ... and refused when nobody is.
	uc.Approval = ApprovalSkip
	res, err := uc.Run(bg, 1)
	if !errors.Is(err, txbuild.ErrHighFeeUnconfirmed) || len(sub.sent) != 0 || res.Fee == nil || *res.Fee != 2_500_000 {
		t.Errorf("high fee with --yes: %+v %v sent=%d", res, err, len(sub.sent))
	}

	// A transaction that cannot be decoded: said, and refused when nobody is asked.
	uc.Viewer = feeViewer{err: errors.New("not a transaction")}
	uc.Approval = ApprovalAsk
	if _, err := uc.Run(bg, 1); !errors.Is(err, ErrDeclined) {
		t.Fatal(err)
	}
	last := conf.asked[len(conf.asked)-1]
	if last.Fee != nil || !strings.Contains(strings.Join(last.Unchecked, " "), "the fee was not read: the signed transaction could not be decoded (not a transaction)") {
		t.Errorf("undecoded summary %+v", last)
	}
	uc.Approval = ApprovalSkip
	if _, err := uc.Run(bg, 1); !errors.Is(err, ErrFeeNotRead) || len(sub.sent) != 0 {
		t.Errorf("undecoded with --yes: %v", err)
	}
	uc.Viewer = nil
	if _, err := uc.Run(bg, 1); !errors.Is(err, ErrFeeNotRead) || len(sub.sent) != 0 {
		t.Errorf("no viewer with --yes: %v", err)
	}
	if r.readText() != before {
		t.Error("a refused execute changed the file")
	}
}

// The snapshot of an older spo or of the upstream scripts does not say that a
// UTxO holds a reference script; execute takes it as written and says which
// ones hold one on the chain.
//
// spec: SPO-Xledger-INV-981
func TestExecuteWarnsOfAReferenceScriptTheSnapshotDoesNotName(t *testing.T) {
	r := prepared(t)
	uc, sub, conf := r.executor()
	live := utxo(hashA, 1, 20_000_000)
	live.HasReferenceScript = true
	uc.Utxos = utxos{src: "koios", by: map[string][]chain.Utxo{payAddr: {live, utxo(hashB, 0, 5_000_000)}}}
	if _, err := uc.Run(bg, 1); err != nil {
		t.Fatal(err)
	}
	if len(sub.sent) != 1 || len(conf.asked) != 1 || !strings.Contains(strings.Join(conf.asked[0].Warnings, " "), hashA+"#1 hold(s) a reference script on the chain") {
		t.Errorf("warnings %+v", conf.asked)
	}
}
