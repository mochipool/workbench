package n2c

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/blinklabs-io/gouroboros/cbor"
	pcommon "github.com/blinklabs-io/gouroboros/protocol/common"
	lsq "github.com/blinklabs-io/gouroboros/protocol/localstatequery"
	"golang.org/x/crypto/blake2b"

	"github.com/mochipool/workbench/spo/internal/adapters/native/n2c/n2ctest"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// The chains here are hand-made blocks served by the library's chain-sync
// server; docs/development/real-service-tests.md says what a real node showed.

func bodyOf(n int) []byte { b, _ := cbor.Encode(map[int]int{2: n}); return b }

func idOf(n int) chain.TxID { return chain.TxID(blake2b.Sum256(bodyOf(n))) }

// blocks is a chain of n blocks from height 100; txs says which block holds which
// body.
func blocks(n int, fork byte, txs map[uint64]int) []n2ctest.Block {
	var out []n2ctest.Block
	for i := range uint64(n) {
		b := n2ctest.Block{Height: 100 + i, Slot: 2000 + 20*i}
		if i > 2 {
			b.Fork = fork
		}
		if v, ok := txs[b.Height]; ok {
			b.Txs = [][]byte{bodyOf(1000 + int(i)), bodyOf(v)}
		}
		out = append(out, b)
	}
	return out
}

// depthNode holds an unspent output of transaction id (or none), and no mempool.
func depthNode(t *testing.T, unspent *chain.TxID) *fakeNode {
	n := startFakeNode(t)
	n.set("current-era", 6)
	utxo := "81a0"
	if unspent != nil {
		utxo = "81a1" + "82" + "5820" + unspent.String() + "00" + "82" + addrHex(0xbb) + "1a001e8480"
	}
	n.setRaw("utxo-by-txin", utxo)
	n.set("chain-point", pcommon.NewPoint(1, fill(1, 32))) // without a chain; SetChain takes over
	return n
}

func ask(t *testing.T, c *Client, q chainport.TxStatusQuery) chain.Reading[chain.TxStatus] {
	t.Helper()
	r, err := c.TxStatus(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func inBlock(t *testing.T, r chain.Reading[chain.TxStatus]) chain.TxStatus {
	t.Helper()
	st, ok := r.Get()
	if !ok || st.State != chain.TxInBlock {
		t.Fatalf("not in a block: %+v", r)
	}
	return st
}

// One look finds the block and states its height, slot and exact depth; a later
// look reads on from there.
//
// spec: SPO-Xconfirm-INV-740, SPO-Xconfirm-INV-003
func TestTxStatusFindsTheBlockAndItsDepth(t *testing.T) {
	id := idOf(1)
	n := depthNode(t, &id)
	n.SetChain(blocks(6, 0, map[uint64]int{103: 1})...)
	c := n.dial(t)
	st := inBlock(t, ask(t, c, chainport.TxStatusQuery{ID: id, Outputs: 1}))
	if st.AtLeast || !st.HaveConfirmations || st.Confirmations != 3 || st.BlockHeight != 103 || st.Slot != 2060 {
		t.Fatalf("%+v", st)
	}
	n.SetChain(blocks(9, 0, map[uint64]int{103: 1})...)
	if st := inBlock(t, ask(t, c, chainport.TxStatusQuery{ID: id, Outputs: 1})); st.Confirmations != 6 {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(st.Text(), "block 103") {
		t.Error(st.Text())
	}
}

// A rollback takes the depth with it: the transaction is found again in the block
// the new chain has it in, and in none when the new chain has it in none.
//
// spec: SPO-Xconfirm-INV-740
func TestTxStatusDepthAcrossARollback(t *testing.T) {
	id := idOf(1)
	n := depthNode(t, &id)
	n.SetChain(blocks(8, 1, map[uint64]int{104: 1})...)
	c := n.dial(t)
	if st := inBlock(t, ask(t, c, chainport.TxStatusQuery{ID: id, Outputs: 1})); st.Confirmations != 4 {
		t.Fatalf("%+v", st)
	}
	n.SetChain(blocks(9, 2, map[uint64]int{108: 1})...)
	if st := inBlock(t, ask(t, c, chainport.TxStatusQuery{ID: id, Outputs: 1})); st.Confirmations != 1 || st.BlockHeight != 108 {
		t.Fatalf("%+v", st)
	}
	n.setRaw("utxo-by-txin", "81a0")
	n.SetChain(blocks(12, 3, nil)...)
	r := ask(t, c, chainport.TxStatusQuery{ID: id, Outputs: 1})
	if !r.IsUnknown() || !strings.Contains(r.Why(), "not found in the last 11 blocks") {
		t.Fatalf("%+v %s", r, r.Why())
	}
}

// Older than the immutable tip: in none of the blocks read and its output there
// all the same, so at least one block more than were read.
//
// spec: SPO-Xconfirm-INV-742
func TestTxStatusOlderThanTheBlocksRead(t *testing.T) {
	id := idOf(1)
	n := depthNode(t, &id)
	n.SetChain(blocks(6, 0, nil)...)
	st := inBlock(t, ask(t, n.dial(t), chainport.TxStatusQuery{ID: id, Outputs: 1}))
	if !st.AtLeast || st.Confirmations != 6 || st.HaveBlockHeight {
		t.Fatalf("%+v", st)
	}
}

// A transaction whose outputs are all spent, which the UTxO set cannot tell from
// one that was never included, is found in its block.
//
// spec: SPO-Xconfirm-INV-743, SPO-Xconfirm-INV-006
func TestTxStatusFindsATransactionWhoseOutputsAreSpent(t *testing.T) {
	n := depthNode(t, nil)
	n.SetChain(blocks(6, 0, map[uint64]int{102: 1})...)
	c := n.dial(t)
	if st := inBlock(t, ask(t, c, chainport.TxStatusQuery{ID: idOf(1)})); st.Confirmations != 4 {
		t.Fatalf("%+v", st)
	}
	r := ask(t, c, chainport.TxStatusQuery{ID: idOf(2)})
	if r.IsNone() || !r.IsUnknown() || !strings.Contains(r.Why(), "not found in the last 5 blocks") {
		t.Fatalf("%+v", r)
	}
}

// A transaction whose script failed is in a block, and is not reported as
// included: nothing it was made for happened.
//
// spec: SPO-Xconfirm-INV-741
func TestTxStatusScriptFailed(t *testing.T) {
	n := depthNode(t, nil)
	bs := blocks(5, 0, map[uint64]int{102: 1})
	bs[2].Failed = []uint64{1}
	n.SetChain(bs...)
	r := ask(t, n.dial(t), chainport.TxStatusQuery{ID: idOf(1)})
	if !r.IsUnknown() || !strings.Contains(r.Why(), "script failed") {
		t.Fatalf("%+v", r)
	}
}

// Blocks that cannot be read leave the presence reading without a depth, and a
// wait for one confirmation reads no block at all.
//
// spec: SPO-Xconfirm-INV-740, SPO-Xconfirm-INV-744
func TestTxStatusWithoutBlocks(t *testing.T) {
	id := idOf(1)
	n := depthNode(t, &id) // no chain: chain-sync finds no intersection
	c := n.dial(t)
	if st := inBlock(t, ask(t, c, chainport.TxStatusQuery{ID: id, Outputs: 1})); st.HaveConfirmations {
		t.Fatalf("%+v", st)
	}
	before := n.Accepted()
	n.SetChain(blocks(6, 0, map[uint64]int{103: 1})...)
	if st := inBlock(t, ask(t, c, chainport.TxStatusQuery{ID: id, Outputs: 1, Depth: 1})); st.HaveConfirmations || n.Accepted() != before {
		t.Fatalf("%+v, %d connections", st, n.Accepted()-before)
	}
}

// A transaction seen before it is in a block is followed from there: the blocks
// before are not read.
//
// spec: SPO-Xconfirm-INV-744
func TestTxStatusFollowsFromBeforeTheBlock(t *testing.T) {
	id, in := idOf(1), chain.OutRef{TxID: chain.TxID{9}}
	n := depthNode(t, nil)
	var included atomic.Bool
	n.SetFn("utxo-by-txin", func(q any) any {
		has := in.TxID
		if included.Load() {
			has = id
		}
		for _, x := range q.(*lsq.ShelleyUtxoByTxinQuery).TxIns {
			if chain.TxID(x.Id()) == has {
				return "81a1" + "82" + "5820" + has.String() + "00" + "82" + addrHex(0xbb) + "1a001e8480"
			}
		}
		return "81a0"
	})
	six := blocks(6, 0, nil)
	n.SetChain(six...)
	n.set("chain-point", six[5].Point())
	c := n.dial(t)
	q := chainport.TxStatusQuery{ID: id, Outputs: 1, Inputs: []chain.OutRef{in}, Depth: 3}
	if r := ask(t, c, q); !r.IsNone() {
		t.Fatalf("%+v", r)
	}
	included.Store(true)
	n.SetChain(blocks(9, 0, map[uint64]int{107: 1})...)
	if st := inBlock(t, ask(t, c, q)); st.Confirmations != 2 || st.AtLeast || st.BlockHeight != 107 {
		t.Fatalf("%+v", st)
	}
	if c.fromImmutable || c.recent.Len() != 3 {
		t.Errorf("%d blocks were read, from the immutable tip: %v", c.recent.Len(), c.fromImmutable)
	}
}

// The parts of a block are taken from where every era since Shelley has them, and
// another shape is an error.
func TestRecentBlockRefusals(t *testing.T) {
	good := n2ctest.Block{Height: 5, Slot: 9, Txs: [][]byte{bodyOf(1), bodyOf(2)}, Failed: []uint64{0}}
	b, err := recentBlock(7, good.Bytes())
	if err != nil || b.Height != 5 || b.Point.Slot != 9 || len(b.Txs) != 1 || b.Txs[0] != idOf(2) || len(b.Failed) != 1 || b.Failed[0] != idOf(1) {
		t.Fatalf("%+v %v", b, err)
	}
	if p := good.Point(); string(p.Hash) != string(b.Point.Hash[:]) {
		t.Error("the hash is not that of the header")
	}
	if _, err := recentBlock(1, good.Bytes()); err == nil {
		t.Error("a Byron block")
	}
	for _, raw := range [][]byte{nil, {0x80}, {0x84, 0x80, 0x80, 0x80, 0x80}, {0xff}} {
		if _, err := recentBlock(7, raw); err == nil {
			t.Errorf("%x was read", raw)
		}
	}
}
