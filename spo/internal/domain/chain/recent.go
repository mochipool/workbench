package chain

import (
	"errors"
	"fmt"
)

// BlockPoint names a block of the chain: its slot and its header hash.
type BlockPoint struct {
	Slot uint64
	Hash [32]byte
}

// RecentBlock is what is kept of a block: where it is and which transactions it
// holds. Failed are those whose scripts failed (phase 2): they are in the block,
// but only their collateral was taken.
type RecentBlock struct {
	Point  BlockPoint
	Height uint64
	Txs    []TxID
	Failed []TxID
}

// MaxRecentBlocks bounds the memory of a RecentBlocks and the length of one
// scan: twice the blocks a rollback can reach on the public networks (k is 2160
// on mainnet and preprod, 432 on preview).
const MaxRecentBlocks = 4320

// ErrTooManyBlocks: a scan would keep more than MaxRecentBlocks.
var ErrTooManyBlocks = fmt.Errorf("more than %d blocks to read", MaxRecentBlocks)

// RecentBlocks is an unbroken run of blocks of a provider's chain, from a base
// (a block that is not itself in the run) forward, as chain synchronisation
// delivers them. It is what a confirmation depth is read from: the block that
// holds a transaction is found, not guessed (SPO-Xconfirm-INV-740).
type RecentBlocks struct {
	base   BlockPoint
	blocks []RecentBlock
	at     map[TxID]int // index into blocks
	failed map[TxID]bool
}

// NewRecentBlocks is an empty run after base.
func NewRecentBlocks(base BlockPoint) *RecentBlocks {
	return &RecentBlocks{base: base, at: map[TxID]int{}, failed: map[TxID]bool{}}
}

// Add puts the next block at the end. A height that does not follow the last
// one, or a run that would grow past MaxRecentBlocks, is refused.
func (r *RecentBlocks) Add(b RecentBlock) error {
	if n := len(r.blocks); n > 0 && b.Height != r.blocks[n-1].Height+1 {
		return fmt.Errorf("block %d does not follow block %d", b.Height, r.blocks[n-1].Height)
	}
	if b.Height == 0 && len(r.blocks) > 0 {
		return errors.New("a block without a height")
	}
	if len(r.blocks) >= MaxRecentBlocks {
		return ErrTooManyBlocks
	}
	r.blocks = append(r.blocks, b)
	i := len(r.blocks) - 1
	for _, id := range b.Txs {
		r.at[id] = i
	}
	for _, id := range b.Failed {
		r.at[id], r.failed[id] = i, true
	}
	return nil
}

// RollBack drops every block after p, which must be the base or a block of the
// run. False means p is neither: the run says nothing about the chain any more.
func (r *RecentBlocks) RollBack(p BlockPoint) bool {
	keep := -1
	if p != r.base {
		for i := len(r.blocks) - 1; ; i-- {
			if i < 0 {
				return false
			}
			if r.blocks[i].Point == p {
				keep = i
				break
			}
		}
	}
	for _, b := range r.blocks[keep+1:] {
		for _, id := range b.Txs {
			delete(r.at, id)
		}
		for _, id := range b.Failed {
			delete(r.at, id)
			delete(r.failed, id)
		}
	}
	r.blocks = r.blocks[:keep+1]
	return true
}

// Tip is the last block of the run, or the base when it is empty.
func (r *RecentBlocks) Tip() BlockPoint {
	if n := len(r.blocks); n > 0 {
		return r.blocks[n-1].Point
	}
	return r.base
}

// Len is the number of blocks in the run.
func (r *RecentBlocks) Len() uint64 { return uint64(len(r.blocks)) }

// Points are points to find the intersection with a provider's chain, the newest
// first and thinning out toward the base, which is the last: after a rollback the
// provider names the newest one it still has.
func (r *RecentBlocks) Points() []BlockPoint {
	var out []BlockPoint
	for back := 0; back < len(r.blocks); {
		out = append(out, r.blocks[len(r.blocks)-1-back].Point)
		if back < 10 {
			back++
		} else {
			back *= 2
		}
	}
	return append(out, r.base)
}

// Found is where a transaction is in the run.
type Found struct {
	Height, Slot uint64
	// Depth counts blocks from the one that holds the transaction to the end of
	// the run, that block being one.
	Depth uint64
	// ScriptFailed: the block holds the transaction as one whose scripts failed.
	ScriptFailed bool
}

// Find looks a transaction up.
func (r *RecentBlocks) Find(id TxID) (Found, bool) {
	i, ok := r.at[id]
	if !ok {
		return Found{}, false
	}
	b := r.blocks[i]
	return Found{Height: b.Height, Slot: b.Point.Slot, Depth: uint64(len(r.blocks) - i), ScriptFailed: r.failed[id]}, true
}

// Status is the reading of a transaction that is in a block of the run. One
// whose scripts failed is not "in a block" to a caller that waits for its
// effect, so it is Unknown, with what happened.
func (f Found) Status() Reading[TxStatus] {
	if f.ScriptFailed {
		return Unknown[TxStatus](fmt.Sprintf("block %d holds the transaction as one whose script failed: its collateral was taken and nothing else of it was applied", f.Height))
	}
	return Value(TxStatus{State: TxInBlock, BlockHeight: f.Height, HaveBlockHeight: true, Slot: f.Slot, HaveSlot: true,
		Confirmations: f.Depth, HaveConfirmations: true})
}
