package n2c

import (
	"context"
	"errors"

	pcommon "github.com/blinklabs-io/gouroboros/protocol/common"
	"github.com/blinklabs-io/gouroboros/protocol/localstatequery"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// Confirmation depth on the node socket (issue #55).
//
// Node-to-client has no query for the block that holds a transaction: an output
// of the UTxO set carries neither a block number nor a slot. What it does have
// is the block number of the acquired ledger state (GetChainBlockNo), its point
// (GetChainPoint), and the acquisition of a given point, which the node refuses
// when the point is not on its chain. So the depth is counted while the
// transaction is watched:
//
//   - the first time an output of the transaction is seen, the client keeps the
//     point and the block number h0 of that ledger state. The transaction is in
//     a block at or before h0;
//   - on a later look, at block number h with the output still there, the node
//     is asked to acquire the kept point. If it does, the chain still contains
//     it, and so the block that holds the transaction, which therefore has at
//     least h-h0+1 confirmations;
//   - if it does not (a rollback, or a point the node can no longer acquire),
//     the count starts again from this look. It is never carried across a
//     rollback.
//
// A single look (spo tx status) states no depth.

// maxSightings bounds the memory of a long-lived client.
const maxSightings = 256

// sighting is the ledger state a transaction was first seen in.
type sighting struct {
	point   pcommon.Point
	blockNo uint64
}

var errGone = errors.New("no output of the transaction is in this ledger state")

// watchedDepth gives the least number of confirmations of the transaction whose
// outputs are refs, and false when none can be stated: on the first look, after
// the chain left the kept point, or when the node did not answer. Only a
// cancellation is an error: a depth that cannot be read is no depth, and says
// nothing about the presence the caller already found.
//
// spec: SPO-Xconfirm-INV-102
func (c *Client) watchedDepth(ctx context.Context, id chain.TxID, refs []chain.OutRef) (uint64, bool, error) {
	ins, err := txIns(refs)
	if err != nil {
		return 0, false, nil
	}
	var depth uint64
	var stated bool
	// run and not do: after a refused acquisition there is nothing to release,
	// and a release then is a protocol error.
	err = c.run(ctx, "confirmation depth", func() (err error) {
		q := c.conn.LocalStateQuery().Client
		if err := q.AcquireVolatileTip(); err != nil {
			return err
		}
		now, err := observe(q, ins)
		if rerr := q.Release(); rerr != nil && err == nil {
			err = rerr
		}
		if err != nil {
			return err
		}
		prev, ok := c.seen[id]
		if ok && now.blockNo >= prev.blockNo {
			switch err := q.Acquire(&prev.point); {
			case err == nil:
				depth, stated = now.blockNo-prev.blockNo+1, true
				return q.Release()
			case !errors.Is(err, localstatequery.ErrAcquireFailurePointNotOnChain) && !errors.Is(err, localstatequery.ErrAcquireFailurePointTooOld):
				return err
			}
		}
		if c.seen == nil || len(c.seen) >= maxSightings {
			c.seen = map[chain.TxID]sighting{}
		}
		c.seen[id] = now
		return nil
	})
	if ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	if err != nil {
		return 0, false, nil
	}
	return depth, stated, nil
}

// observe reads, in one ledger state, that an output of the transaction is
// there and which state this is.
func observe(q *localstatequery.Client, ins txInputs) (sighting, error) {
	res, err := q.GetUTxOByTxIn(ins)
	if err != nil {
		return sighting{}, err
	}
	if len(res.Results) == 0 {
		return sighting{}, errGone
	}
	n, err := q.GetChainBlockNo()
	if err != nil {
		return sighting{}, err
	}
	p, err := q.GetChainPoint()
	if err != nil {
		return sighting{}, err
	}
	if n <= 0 || len(p.Hash) == 0 {
		return sighting{}, errGone
	}
	return sighting{point: *p, blockNo: uint64(n)}, nil
}
