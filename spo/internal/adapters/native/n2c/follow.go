package n2c

import (
	"context"
	"errors"
	"fmt"
	"sync"

	ouroboros "github.com/blinklabs-io/gouroboros"
	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/protocol/chainsync"
	pcommon "github.com/blinklabs-io/gouroboros/protocol/common"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// Confirmation depth on the node socket (issue #55, SPO-Xconfirm-INV-740).
//
// No query of node-to-client names the block that holds a transaction. The
// blocks themselves do: local chain-sync sends them from any point the node
// still has. The scan starts at the immutable tip, the newest block that no
// rollback can remove (2160 blocks back on mainnet), whose point the node gives
// for an acquired immutable ledger state. So a scan is bounded, and what it says
// is exact: the transaction is in block h of the last N, or in none of them.
//
// Each look reads on from where the last one ended. Chain-sync itself says when
// the chain left a block that was read (a rollback), and the run is cut back to
// what is still on the chain; nothing is counted across it.
//
// A scan has a connection of its own, closed when it reaches the tip: at the tip
// the server holds the answer back until the next block, and the mini-protocol
// has no way to take a request back.

var errNoIntersection = errors.New("n2c: the node no longer has any of the blocks read before")

// catchUp brings c.recent to the node's tip. With full, or without a run, it
// starts at the immutable tip; a run that the chain has left is started again
// there. The caller holds followM.
func (c *Client) catchUp(ctx context.Context, full bool) error {
	if c.recent != nil && (!full || c.fromImmutable) {
		err := c.scan(ctx, c.recent)
		if err == nil || !(errors.Is(err, errNoIntersection) || errors.Is(err, chain.ErrTooManyBlocks)) {
			return err
		}
		c.recent = nil
	}
	base, err := c.pointOf(ctx, true)
	if err != nil {
		return err
	}
	c.recent, c.fromImmutable = chain.NewRecentBlocks(base), true
	return c.scan(ctx, c.recent)
}

// anchor starts an empty run at the node's present tip, so that the block of a
// transaction that is not in a block yet is read as it arrives, without the
// blocks before it. A failure leaves no run; the next look starts at the
// immutable tip.
func (c *Client) anchor(ctx context.Context) {
	c.followM.Lock()
	defer c.followM.Unlock()
	if c.recent != nil {
		return
	}
	if p, err := c.pointOf(ctx, false); err == nil && p != (chain.BlockPoint{}) {
		c.recent, c.fromImmutable = chain.NewRecentBlocks(p), false
	}
}

// pointOf is the point of the node's tip, or of its immutable tip.
func (c *Client) pointOf(ctx context.Context, immutable bool) (chain.BlockPoint, error) {
	var p chain.BlockPoint
	// run and not do: a refused acquisition leaves nothing to release.
	err := c.run(ctx, "chain point", func() error {
		q := c.conn.LocalStateQuery().Client
		acquire := q.AcquireVolatileTip
		if immutable {
			acquire = q.AcquireImmutableTip
		}
		if err := acquire(); err != nil {
			return err
		}
		got, err := q.GetChainPoint()
		if rerr := q.Release(); err == nil {
			err = rerr
		}
		if err != nil {
			return err
		}
		p, err = fromPoint(*got)
		return err
	})
	return p, err
}

func fromPoint(p pcommon.Point) (chain.BlockPoint, error) {
	switch len(p.Hash) {
	case 0:
		return chain.BlockPoint{}, nil // origin
	case 32:
		return chain.BlockPoint{Slot: p.Slot, Hash: [32]byte(p.Hash)}, nil
	}
	return chain.BlockPoint{}, errors.New("the node gave a point whose hash is not 32 bytes")
}

func toPoint(p chain.BlockPoint) pcommon.Point {
	if p == (chain.BlockPoint{}) {
		return pcommon.NewPointOrigin()
	}
	return pcommon.NewPoint(p.Slot, append([]byte(nil), p.Hash[:]...))
}

// scan reads blocks from the newest point of r that is on the node's chain to
// the node's tip, into r. What was read before a failure stays in r and is on
// the chain it was read from: the next scan goes on from there.
func (c *Client) scan(ctx context.Context, r *chain.RecentBlocks) error {
	limit := c.cfg.ScanTimeout
	if limit <= 0 {
		limit = DefaultScanTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	var (
		mu    sync.Mutex // the callbacks run on the library's receive path
		ended bool
	)
	done := make(chan error, 1)
	finish := func(err error) error { // with mu held
		if !ended {
			ended = true
			done <- err
		}
		return chainsync.ErrStopSyncProcess
	}
	atTip := func(tip chainsync.Tip) bool {
		p, err := fromPoint(tip.Point)
		return err == nil && p == r.Tip()
	}
	conn, errCh, err := c.open(ctx, ouroboros.WithChainSyncConfig(chainsync.NewConfig(
		chainsync.WithRollForwardRawFunc(func(_ chainsync.CallbackContext, blockType uint, block []byte, tip chainsync.Tip) error {
			mu.Lock()
			defer mu.Unlock()
			if ended {
				return chainsync.ErrStopSyncProcess
			}
			b, err := recentBlock(blockType, block)
			if err == nil {
				err = r.Add(b)
			}
			if err != nil {
				return finish(err)
			}
			if atTip(tip) {
				return finish(nil)
			}
			return nil
		}),
		chainsync.WithRollBackwardFunc(func(_ chainsync.CallbackContext, p pcommon.Point, tip chainsync.Tip) error {
			mu.Lock()
			defer mu.Unlock()
			if ended {
				return chainsync.ErrStopSyncProcess
			}
			at, err := fromPoint(p)
			if err != nil {
				return finish(err)
			}
			if !r.RollBack(at) {
				return finish(errNoIntersection)
			}
			if atTip(tip) {
				return finish(nil)
			}
			return nil
		}),
		// The server has nothing more: the run ends at its tip.
		chainsync.WithAwaitReplyFunc(func(chainsync.CallbackContext) error {
			mu.Lock()
			defer mu.Unlock()
			_ = finish(nil)
			return nil
		}),
	)))
	if err != nil {
		return err
	}
	failed := make(chan error, 1)
	go func() {
		for err := range errCh {
			select {
			case failed <- err:
			default:
			}
		}
		close(failed)
	}()
	defer func() {
		// Closing makes the callbacks end; r is not written after scan returns.
		mu.Lock()
		ended = true
		mu.Unlock()
		_ = closeConn(conn, c.timeout)
	}()

	points := make([]pcommon.Point, 0, 32)
	mu.Lock()
	for _, p := range r.Points() {
		points = append(points, toPoint(p))
	}
	mu.Unlock()
	synced := make(chan error, 1)
	go func() { synced <- conn.ChainSync().Client.Sync(points) }()
	for {
		select {
		case err := <-synced:
			if errors.Is(err, chainsync.ErrIntersectNotFound) {
				return errNoIntersection
			}
			if err != nil {
				return fmt.Errorf("n2c chain-sync: %w", err)
			}
			synced = nil
		case err := <-done:
			return err
		case err := <-failed:
			if err == nil {
				err = ErrClosed
			}
			return fmt.Errorf("n2c chain-sync: %w", err)
		case <-ctx.Done():
			return fmt.Errorf("n2c chain-sync: %w", ctx.Err())
		}
	}
}

// recentBlock takes from a block what a depth needs. The parts used are those
// every era since Shelley has at the same place: [header, bodies, witnesses,
// auxiliary data, indexes of transactions whose scripts failed], with a header
// [[height, slot, ...], signature]. A block of another shape is an error, not a
// block without transactions.
func recentBlock(blockType uint, raw []byte) (chain.RecentBlock, error) {
	bad := func(why string, args ...any) (chain.RecentBlock, error) {
		return chain.RecentBlock{}, fmt.Errorf("n2c: a block of type %d: "+why, append([]any{blockType}, args...)...)
	}
	if blockType < ledger.BlockTypeShelley {
		return bad("the Byron era is not read")
	}
	var parts, header, body, txs []cbor.RawMessage
	if _, err := cbor.Decode(raw, &parts); err != nil || len(parts) < 4 {
		return bad("not the known shape")
	}
	if _, err := cbor.Decode(parts[0], &header); err != nil || len(header) != 2 {
		return bad("not the known header")
	}
	if _, err := cbor.Decode(header[0], &body); err != nil || len(body) < 2 {
		return bad("not the known header body")
	}
	var b chain.RecentBlock
	if _, err := cbor.Decode(body[0], &b.Height); err != nil {
		return bad("no height")
	}
	if _, err := cbor.Decode(body[1], &b.Point.Slot); err != nil {
		return bad("no slot")
	}
	b.Point.Hash = [32]byte(lcommon.Blake2b256Hash(parts[0]))
	if _, err := cbor.Decode(parts[1], &txs); err != nil {
		return bad("no list of transactions")
	}
	failed := map[uint64]bool{}
	if len(parts) > 4 {
		var idx []uint64
		if _, err := cbor.Decode(parts[4], &idx); err != nil {
			return bad("no list of failed transactions")
		}
		for _, i := range idx {
			failed[i] = true
		}
	}
	for i, tx := range txs {
		id := chain.TxID(lcommon.Blake2b256Hash(tx))
		if failed[uint64(i)] {
			b.Failed = append(b.Failed, id)
		} else {
			b.Txs = append(b.Txs, id)
		}
	}
	return b, nil
}

// locate finds the block of a transaction among the blocks since the immutable
// tip. searched is how many blocks were read, up to the node's tip.
func (c *Client) locate(ctx context.Context, id chain.TxID, full bool) (at chain.Found, found bool, searched uint64, err error) {
	c.followM.Lock()
	defer c.followM.Unlock()
	if err := c.catchUp(ctx, full); err != nil {
		return chain.Found{}, false, 0, err
	}
	at, found = c.recent.Find(id)
	return at, found, c.recent.Len(), nil
}

// blockOf is the status of a transaction that has an unspent output on the node,
// as deep as it can be stated:
//
//   - its block is one of those read: height, slot and depth are exact;
//   - it is in none of the N blocks read, and its output is there in the ledger
//     state of the last of them: it is in a block before them, so at least N+1
//     confirmations;
//   - the blocks cannot be read, or the chain moved between the two questions:
//     in a block, and no depth.
//
// want is the depth the caller asks for; 0 is as much as can be said, 1 needs no
// block to be read.
//
// spec: SPO-Xconfirm-INV-740, SPO-Xconfirm-INV-742
func (c *Client) blockOf(ctx context.Context, id chain.TxID, refs []chain.OutRef, want uint64) (chain.Reading[chain.TxStatus], error) {
	plain := chain.Value(chain.TxStatus{State: chain.TxInBlock})
	if want == 1 {
		return plain, nil
	}
	at, found, n, err := c.locate(ctx, id, false)
	if err == nil && !found && (want == 0 || n+1 < want) {
		at, found, n, err = c.locate(ctx, id, true)
	}
	switch {
	case ctx.Err() != nil:
		return chain.Reading[chain.TxStatus]{}, ctx.Err()
	case err != nil:
		return plain, nil
	case found:
		return at.Status(), nil
	}
	ok, err := c.unspentAtTip(ctx, refs)
	if ctx.Err() != nil {
		return chain.Reading[chain.TxStatus]{}, ctx.Err()
	}
	if err != nil || !ok {
		return plain, nil
	}
	return chain.Value(chain.TxStatus{State: chain.TxInBlock, Confirmations: n + 1, HaveConfirmations: true, AtLeast: true}), nil
}

// unspentAtTip says whether one of the outputs is in the ledger state of the
// last block read.
func (c *Client) unspentAtTip(ctx context.Context, refs []chain.OutRef) (bool, error) {
	ins, err := txIns(refs)
	if err != nil {
		return false, err
	}
	c.followM.Lock()
	tip := toPoint(c.recent.Tip())
	c.followM.Unlock()
	var there bool
	err = c.run(ctx, "outputs at a block", func() error {
		q := c.conn.LocalStateQuery().Client
		if err := q.Acquire(&tip); err != nil {
			return err // refused: nothing to release
		}
		res, err := q.GetUTxOByTxIn(ins)
		if rerr := q.Release(); err == nil {
			err = rerr
		}
		if err == nil {
			there = len(res.Results) > 0
		}
		return err
	})
	return there, err
}
