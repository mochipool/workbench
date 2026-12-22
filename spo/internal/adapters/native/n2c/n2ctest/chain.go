package n2ctest

import (
	"sync"

	"github.com/blinklabs-io/gouroboros/cbor"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/protocol/chainsync"
	pcommon "github.com/blinklabs-io/gouroboros/protocol/common"
	lsq "github.com/blinklabs-io/gouroboros/protocol/localstatequery"
)

// Block is a block of the fake node's chain. Its bytes have the parts a depth is
// read from (header with height and slot, transaction bodies, indexes of failed
// transactions) and nothing else of a block.
type Block struct {
	Height, Slot uint64
	Txs          [][]byte // transaction bodies
	Failed       []uint64 // indexes of those whose scripts failed
	Fork         byte     // makes two blocks of one height different
}

const conwayBlock = 7

func (b Block) header() []byte {
	body := []any{b.Height, b.Slot, []byte{b.Fork}}
	raw, err := cbor.Encode([]any{body, []byte("signature")})
	if err != nil {
		panic(err)
	}
	return raw
}

// Bytes is the block as chain-sync carries it.
func (b Block) Bytes() []byte {
	txs, failed := []cbor.RawMessage{}, b.Failed
	for _, t := range b.Txs {
		txs = append(txs, t)
	}
	if failed == nil {
		failed = []uint64{}
	}
	raw, err := cbor.Encode([]any{cbor.RawMessage(b.header()), txs, []any{}, map[int]int{}, failed})
	if err != nil {
		panic(err)
	}
	return raw
}

// Point is the block's point.
func (b Block) Point() pcommon.Point {
	h := lcommon.Blake2b256Hash(b.header())
	return pcommon.NewPoint(b.Slot, h[:])
}

// SetChain gives the node a chain: chain-sync serves it, the point of the
// immutable tip is its first block and that of the tip its last, and a ledger
// state can be acquired at its blocks only. Calling it again with other blocks
// is the node changing chain. Without a chain, chain-sync finds no intersection.
func (n *Node) SetChain(blocks ...Block) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.chain = blocks
}

func (n *Node) refusesPoint(target lsq.AcquireTarget) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := target.(lsq.AcquireSpecificPoint)
	if !ok || n.chain == nil || n.index(p.Point) >= 0 {
		return nil
	}
	return lsq.ErrAcquireFailurePointNotOnChain
}

func (n *Node) acquiredPoint() (pcommon.Point, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.chain == nil {
		return pcommon.Point{}, false
	}
	switch t := n.acquired.(type) {
	case lsq.AcquireImmutableTip:
		return n.chain[0].Point(), true
	case lsq.AcquireSpecificPoint:
		return t.Point, true
	}
	return pcommon.Point{}, false // the registered reply, which the sync check also reads
}

// index is the place of a point in the chain, or -1. The caller holds mu.
func (n *Node) index(p pcommon.Point) int {
	for i, b := range n.chain {
		if q := b.Point(); q.Slot == p.Slot && string(q.Hash) == string(p.Hash) {
			return i
		}
	}
	return -1
}

func (n *Node) tip() chainsync.Tip {
	if len(n.chain) == 0 {
		return chainsync.Tip{}
	}
	b := n.chain[len(n.chain)-1]
	return chainsync.Tip{Point: b.Point(), BlockNumber: b.Height}
}

// chainSync serves the chain to one connection.
func (n *Node) chainSync() chainsync.Config {
	var (
		mu    sync.Mutex
		at    pcommon.Point // the last block sent, or the intersection
		first bool          // the intersection is announced as a rollback first
	)
	return chainsync.NewConfig(
		chainsync.WithFindIntersectFunc(func(_ chainsync.CallbackContext, points []pcommon.Point) (pcommon.Point, chainsync.Tip, error) {
			n.mu.Lock()
			defer n.mu.Unlock()
			for _, p := range points {
				if n.index(p) >= 0 {
					mu.Lock()
					at, first = p, true
					mu.Unlock()
					return p, n.tip(), nil
				}
			}
			return pcommon.Point{}, n.tip(), chainsync.ErrIntersectNotFound
		}),
		chainsync.WithRequestNextFunc(func(ctx chainsync.CallbackContext) error {
			n.mu.Lock()
			i, tip := n.index(at), n.tip()
			var next *Block
			if i >= 0 && i+1 < len(n.chain) {
				next = &n.chain[i+1]
			}
			n.mu.Unlock()
			mu.Lock()
			defer mu.Unlock()
			if first {
				first = false
				return ctx.Server.RollBackward(at, tip)
			}
			if next == nil {
				return ctx.Server.AwaitReply() // and the next block never comes
			}
			at = next.Point()
			return ctx.Server.RollForward(conwayBlock, next.Bytes(), tip)
		}),
	)
}
