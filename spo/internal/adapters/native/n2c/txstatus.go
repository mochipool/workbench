package n2c

import (
	"context"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

var _ chainport.TxStatusReader = (*Client)(nil)

const (
	// defaultProbeOutputs is how many output indexes are looked up when the
	// caller does not know the transaction's output count; maxProbeOutputs caps
	// a stated count (a query carries one reference per output).
	defaultProbeOutputs = 8
	maxProbeOutputs     = 64
)

// TxStatus implements chainport.TxStatusReader on the node socket
// (SPO-Xconfirm-IF-004). The node protocol has no "where is transaction X"
// query, so this is built from what it does offer:
//
//   - inclusion: GetUTxOByTxIn on the transaction's own outputs (indexes 0 to
//     Outputs-1, or the first 8 when the count is not given). An output in the
//     node's UTxO set was created by a transaction that is in a block, so this
//     PROVES presence: Value, TxInBlock. The query carries no block height: the
//     height and the depth come from the blocks themselves (follow.go), unless
//     the caller asks for one confirmation, which presence is.
//
//   - mempool: local-tx-monitor HasTx. A transaction in the mempool and in no
//     block is Value, TxInMempool.
//
//   - absence, only when the caller gives the transaction's inputs: a
//     transaction that is in a block has spent every one of its inputs, so an
//     input that is still unspent at the node's tip proves the transaction is
//     not in the chain. With that and a mempool that does not hold it, the
//     reading is None. (The caller gives no inputs for a transaction with
//     collateral: one that failed phase 2 is in a block with its inputs
//     unspent.)
//
//   - otherwise the blocks since the node's immutable tip are searched
//     (follow.go): the transaction is in one of them, or Unknown.
//
// The limit, and why "no unspent output" alone is Unknown: an output that has
// been spent is not in the UTxO set, so a transaction that was never included
// and one that was included and whose probed outputs were spent since (a
// chained payment, or more outputs than were probed) look the same. Without
// the inputs, or when every input is spent too (by this transaction or by
// another), and no recent block holds it, the reading is Unknown with that reason.
// A failed query is Unknown (SPO-Xconfirm-INV-001, INV-006).
func (c *Client) TxStatus(ctx context.Context, q chainport.TxStatusQuery) (chain.Reading[chain.TxStatus], error) {
	n := q.Outputs
	if n <= 0 {
		n = defaultProbeOutputs
	}
	if n > maxProbeOutputs {
		n = maxProbeOutputs
	}
	refs := make([]chain.OutRef, n)
	for i := range refs {
		refs[i] = chain.OutRef{TxID: q.ID, Index: uint32(i)}
	}
	got, err := c.ResolveUtxos(ctx, refs)
	if err != nil {
		return chain.Reading[chain.TxStatus]{}, err
	}
	failed := ""
	for _, r := range refs {
		rd := got[r]
		if _, ok := rd.Get(); ok {
			return c.blockOf(ctx, q.ID, refs, q.Depth)
		}
		if rd.IsUnknown() && failed == "" {
			failed = rd.Why()
		}
	}
	mem, err := c.InMempool(ctx, q.ID)
	if err != nil {
		return chain.Reading[chain.TxStatus]{}, err
	}
	if held, ok := mem.Get(); ok && held {
		if q.Depth != 1 {
			c.anchor(ctx) // read its block when it comes
		}
		return chain.Value(chain.TxStatus{State: chain.TxInMempool}), nil
	}
	if failed != "" {
		return chain.Unknown[chain.TxStatus]("the node could not look up the outputs of the transaction: " + failed), nil
	}
	if mem.IsUnknown() {
		return chain.Unknown[chain.TxStatus]("the node could not be asked about its mempool: " + mem.Why()), nil
	}
	if len(q.Inputs) > 0 {
		ins, err := c.ResolveUtxos(ctx, q.Inputs)
		if err != nil {
			return chain.Reading[chain.TxStatus]{}, err
		}
		inFailed := ""
		for _, r := range q.Inputs {
			rd := ins[r]
			if _, ok := rd.Get(); ok {
				if q.Depth != 1 {
					c.anchor(ctx)
				}
				return chain.None[chain.TxStatus](), nil // an unspent input: not in a block
			}
			if rd.IsUnknown() && inFailed == "" {
				inFailed = rd.Why()
			}
		}
		if inFailed != "" {
			return chain.Unknown[chain.TxStatus]("the node could not look up the inputs of the transaction: " + inFailed), nil
		}
		return c.searched(ctx, q.ID, "every input of the transaction is spent on the node and none of its first outputs is unspent: it was included and its outputs spent since, or another transaction spent the inputs")
	}
	return c.searched(ctx, q.ID, fmt.Sprintf(
		"none of the first %d outputs is unspent on the node and its mempool does not hold the transaction: it is not included yet, was dropped, or was included and its outputs are spent", n))
}

// searched looks for the transaction in the blocks since the immutable tip when
// the outputs say nothing. In none of them is no statement that the transaction
// is not on the chain: it may be in an older block (SPO-Xconfirm-INV-743).
func (c *Client) searched(ctx context.Context, id chain.TxID, why string) (chain.Reading[chain.TxStatus], error) {
	at, found, n, err := c.locate(ctx, id, true)
	switch {
	case ctx.Err() != nil:
		return chain.Reading[chain.TxStatus]{}, ctx.Err()
	case err != nil:
		return chain.Unknown[chain.TxStatus](why + " (the node cannot tell these apart, and its recent blocks could not be read: " + err.Error() + ")"), nil
	case found:
		return at.Status(), nil
	}
	return chain.Unknown[chain.TxStatus](fmt.Sprintf("not found in the last %d blocks; an older block is not looked at. %s", n, why)), nil
}
