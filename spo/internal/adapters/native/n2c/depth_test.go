package n2c

import (
	"context"
	"strings"
	"testing"

	pcommon "github.com/blinklabs-io/gouroboros/protocol/common"
	lsq "github.com/blinklabs-io/gouroboros/protocol/localstatequery"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// at makes the fake node's tip the block number n, with the point hash h.
func (n *fakeNode) at(blockNo uint64, h byte) {
	n.set("chain-point", pcommon.NewPoint(20*blockNo, fill(h, 32)))
	n.set("chain-block-no", []any{uint8(1), blockNo})
}

func look(t *testing.T, c *Client) chain.TxStatus {
	t.Helper()
	r, err := c.TxStatus(context.Background(), ports.TxStatusQuery{ID: chain.TxID(fill(0x11, 32)), Outputs: 1})
	st, ok := r.Get()
	if err != nil || !ok || st.State != chain.TxInBlock {
		t.Fatalf("%+v %v", r, err)
	}
	return st
}

func depthNode(t *testing.T) *fakeNode {
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("utxo-by-txin", "81"+"a1"+txin(0x11, "00")+"82"+addrHex(0xbb)+"1a001e8480")
	n.at(100, 0xa1)
	return n
}

// One look states no depth; watching counts the blocks since the first sight,
// as a lower bound.
//
// spec: SPO-Xconfirm-INV-102, SPO-Xconfirm-INV-003
func TestTxStatusCountsDepthWhileWatched(t *testing.T) {
	n := depthNode(t)
	c := n.dial(t)
	if st := look(t, c); st.HaveConfirmations {
		t.Fatalf("a first look states a depth: %+v", st)
	}
	n.at(103, 0xa4)
	st := look(t, c)
	if !st.HaveConfirmations || !st.AtLeast || st.Confirmations != 4 {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(st.Text(), "at least 4 confirmation(s)") {
		t.Errorf("text: %s", st.Text())
	}
}

// A rollback past the block of the first sight starts the count again: the
// node refuses the kept point.
//
// spec: SPO-Xconfirm-INV-102
func TestTxStatusDepthStartsAgainAfterARollback(t *testing.T) {
	n := depthNode(t)
	c := n.dial(t)
	look(t, c)
	n.OnAcquire(func(target lsq.AcquireTarget) error {
		if p, ok := target.(lsq.AcquireSpecificPoint); ok && p.Point.Slot == 2000 {
			return lsq.ErrAcquireFailurePointNotOnChain
		}
		return nil
	})
	n.at(110, 0xb1)
	if st := look(t, c); st.HaveConfirmations {
		t.Fatalf("a depth carried across a rollback: %+v", st)
	}
	// The connection is still usable and the count runs from the new sight.
	n.at(111, 0xb2)
	if st := look(t, c); st.Confirmations != 2 || !st.HaveConfirmations {
		t.Fatalf("%+v", st)
	}
}

// A tip that moved back, and a block number the node does not give, state no
// depth and leave the presence reading.
//
// spec: SPO-Xconfirm-INV-102
func TestTxStatusDepthIsUnstatedWhenItCannotBeRead(t *testing.T) {
	n := depthNode(t)
	c := n.dial(t)
	look(t, c)
	n.at(99, 0xc1)
	if st := look(t, c); st.HaveConfirmations {
		t.Fatalf("%+v", st)
	}
	n.fail("chain-block-no", context.DeadlineExceeded)
	r, _ := c.TxStatus(context.Background(), ports.TxStatusQuery{ID: chain.TxID(fill(0x11, 32)), Outputs: 1})
	if st, ok := r.Get(); ok && st.HaveConfirmations {
		t.Fatalf("%+v", st)
	}
}
