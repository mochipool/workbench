package chain

import (
	"errors"
	"testing"
)

func recentPoint(n byte) BlockPoint { return BlockPoint{Slot: uint64(n) * 2, Hash: [32]byte{n}} }

func recentRun(t *testing.T, n byte) *RecentBlocks {
	t.Helper()
	r := NewRecentBlocks(recentPoint(0))
	for i := byte(1); i <= n; i++ {
		if err := r.Add(RecentBlock{Point: recentPoint(i), Height: 100 + uint64(i), Txs: []TxID{{i}}}); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// The block that holds the transaction is one confirmation, and each block after
// it one more; a rollback takes the transaction's block, and its place, away.
//
// spec: SPO-Xconfirm-INV-740, SPO-Xconfirm-INV-003
func TestRecentBlocksFindAndRollBack(t *testing.T) {
	r := recentRun(t, 5)
	for i, want := range map[byte]uint64{5: 1, 4: 2, 1: 5} {
		f, ok := r.Find(TxID{i})
		if !ok || f.Depth != want || f.Height != 100+uint64(i) || f.Slot != uint64(i)*2 {
			t.Errorf("tx %d: %+v %v", i, f, ok)
		}
	}
	if _, ok := r.Find(TxID{9}); ok {
		t.Error("a transaction of no block was found")
	}
	if !r.RollBack(recentPoint(3)) || r.Len() != 3 || r.Tip() != recentPoint(3) {
		t.Fatalf("after a rollback: %d blocks, tip %v", r.Len(), r.Tip())
	}
	if _, ok := r.Find(TxID{4}); ok {
		t.Error("a transaction of a block that was rolled back is still found")
	}
	if f, ok := r.Find(TxID{1}); !ok || f.Depth != 3 {
		t.Errorf("%+v %v", f, ok)
	}
	// The transaction comes back in another block.
	if err := r.Add(RecentBlock{Point: BlockPoint{Slot: 50, Hash: [32]byte{50}}, Height: 104, Txs: []TxID{{4}}}); err != nil {
		t.Fatal(err)
	}
	if f, _ := r.Find(TxID{4}); f.Depth != 1 || f.Slot != 50 {
		t.Errorf("%+v", f)
	}
	if r.RollBack(BlockPoint{Slot: 1}) {
		t.Error("a rollback to an unknown point was taken")
	}
	if !r.RollBack(recentPoint(0)) || r.Len() != 0 || r.Tip() != recentPoint(0) {
		t.Error("a rollback to the base")
	}
}

// A block that does not follow, and a run past its bound, are refused.
func TestRecentBlocksRefusals(t *testing.T) {
	r := recentRun(t, 2)
	if err := r.Add(RecentBlock{Point: recentPoint(9), Height: 104}); err == nil {
		t.Error("a gap was accepted")
	}
	r = NewRecentBlocks(BlockPoint{})
	for i := uint64(1); i <= MaxRecentBlocks; i++ {
		if err := r.Add(RecentBlock{Point: BlockPoint{Slot: i}, Height: i}); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Add(RecentBlock{Point: BlockPoint{Slot: 1 << 20}, Height: MaxRecentBlocks + 1}); !errors.Is(err, ErrTooManyBlocks) {
		t.Errorf("%v", err)
	}
	p := r.Points()
	if len(p) > 40 || p[0] != r.Tip() || p[len(p)-1] != (BlockPoint{}) {
		t.Errorf("%d points", len(p))
	}
}

// A transaction whose script failed is in a block and had no effect: not a
// statement that it is included.
//
// spec: SPO-Xconfirm-INV-741
func TestRecentBlocksScriptFailed(t *testing.T) {
	r := NewRecentBlocks(BlockPoint{})
	if err := r.Add(RecentBlock{Height: 7, Failed: []TxID{{1}}}); err != nil {
		t.Fatal(err)
	}
	f, ok := r.Find(TxID{1})
	if !ok || !f.ScriptFailed || !f.Status().IsUnknown() {
		t.Errorf("%+v", f)
	}
}
