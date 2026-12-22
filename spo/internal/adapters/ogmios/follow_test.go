package ogmios

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/platform/wsock/wsocktest"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// follower is an Ogmios that also synchronises a chain over a WebSocket. The
// shapes are those Ogmios 7.0.0 and 6.14.0 gave on a private network
// (docs/development/real-service-tests.md).
type follower struct {
	*rig
	mu      sync.Mutex
	blocks  []fblock
	unspent map[int]string // block index -> transaction with an unspent output from there on
	refuse  int            // HTTP status that refuses the upgrade
	talks   int
	key     string
}

type fblock struct {
	height, slot int
	fork         string // one hex digit
	txs, failed  []string
}

func (b fblock) id() string    { return fmt.Sprintf("%063x%s", b.height, b.fork) }
func (b fblock) point() string { return fmt.Sprintf(`{"slot":%d,"id":"%s"}`, b.slot, b.id()) }
func (b fblock) tip() string {
	return fmt.Sprintf(`{"slot":%d,"id":"%s","height":%d}`, b.slot, b.id(), b.height)
}
func (b fblock) json() string {
	var txs []string
	for _, id := range b.txs {
		txs = append(txs, `{"id":"`+id+`","spends":"inputs"}`)
	}
	for _, id := range b.failed {
		txs = append(txs, `{"id":"`+id+`","spends":"collaterals"}`)
	}
	return fmt.Sprintf(`{"type":"praos","era":"conway","id":"%s","ancestor":"00","height":%d,"slot":%d,"transactions":[%s]}`, b.id(), b.height, b.slot, strings.Join(txs, ","))
}

func fchain(from, to int, fork string, txs map[int]string) []fblock {
	var out []fblock
	for h := from; h <= to; h++ {
		b := fblock{height: h, slot: 2 * h, fork: fork}
		if id, ok := txs[h]; ok {
			b.txs = []string{id}
		}
		out = append(out, b)
	}
	return out
}

func newFollower(t *testing.T) *follower {
	t.Helper()
	f := &follower{rig: newRig(t), unspent: map[int]string{}}
	inner := f.srv
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !wsocktest.Asked(r) {
			f.serve(w, r)
			return
		}
		f.mu.Lock()
		f.talks++
		f.key = r.Header.Get(keyHeader)
		refuse := f.refuse
		f.mu.Unlock()
		if refuse != 0 {
			http.Error(w, "refused "+r.Header.Get(keyHeader), refuse)
			return
		}
		c, err := wsocktest.Upgrade(w, r)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		f.converse(c)
	}))
	inner.Close()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *follower) set(blocks ...fblock) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blocks = blocks
}

func (f *follower) converse(c *wsocktest.Conn) {
	at, acquired := -1, -1
	for {
		msg, err := c.Read()
		if err != nil {
			return
		}
		var rq struct {
			ID     string
			Method string
			Params struct {
				Points []json.RawMessage
				Point  json.RawMessage
			}
		}
		if err := json.Unmarshal(msg, &rq); err != nil {
			f.t.Errorf("%s: %v", msg, err)
			return
		}
		f.mu.Lock()
		index := func(p json.RawMessage) int {
			for i, b := range f.blocks {
				if strings.Contains(string(p), b.id()) {
					return i
				}
			}
			return -1
		}
		tip := f.blocks[len(f.blocks)-1]
		var res, fail string
		switch rq.Method {
		case "queryNetwork/tip":
			res = tip.point()
		case "findIntersection":
			at = -1
			for _, p := range rq.Params.Points {
				if at = index(p); at >= 0 {
					break
				}
			}
			if at >= 0 {
				res = fmt.Sprintf(`{"intersection":%s,"tip":%s}`, f.blocks[at].point(), tip.tip())
			} else {
				fail = fmt.Sprintf(`{"code":1000,"message":"No intersection found.","data":{"tip":%s}}`, tip.tip())
			}
		case "nextBlock":
			if at++; at < len(f.blocks) {
				res = fmt.Sprintf(`{"direction":"forward","block":%s,"tip":%s}`, f.blocks[at].json(), tip.tip())
			} else {
				f.t.Error("a block after the tip was asked for: a real Ogmios would hold the answer back")
				f.mu.Unlock()
				return
			}
		case "acquireLedgerState":
			if acquired = index(rq.Params.Point); acquired >= 0 {
				res = `{"acquired":"ledgerState"}`
			} else {
				fail = `{"code":2000,"message":"Failed to acquire requested point."}`
			}
		case "queryLedgerState/utxo":
			var rows []string
			for i, id := range f.unspent {
				if acquired >= i {
					rows = append(rows, `{"transaction":{"id":"`+id+`"},"index":0}`)
				}
			}
			res = "[" + strings.Join(rows, ",") + "]"
		default:
			f.t.Errorf("%s over the WebSocket", rq.Method)
		}
		f.mu.Unlock()
		out := `{"jsonrpc":"2.0","method":"` + rq.Method + `","id":"` + rq.ID + `",`
		if fail != "" {
			out += `"error":` + fail + `}`
		} else {
			out += `"result":` + res + `}`
		}
		if err := c.Write([]byte(out)); err != nil {
			return
		}
	}
}

// status asks for the transaction, whose output the HTTP side always shows.
func (f *follower) status(c *Client, depth uint64) chain.Reading[chain.TxStatus] {
	f.t.Helper()
	r, err := c.TxStatus(bg, chainport.TxStatusQuery{ID: txID(f.t, tTx), Outputs: 1, Depth: depth})
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *follower) seen() *follower {
	f.result(mUtxo, `[{"transaction":{"id":"`+tTx+`"},"index":0,"address":"a","value":{"ada":{"lovelace":1}}}]`)
	return f
}

// The chain is followed from the tip a wait begins at, and the block that holds
// the transaction is found as it comes: height, slot and exact depth.
//
// spec: SPO-Xconfirm-INV-745, SPO-Xconfirm-INV-003, SPO-Xconfirm-PRE-740
func TestFollowFindsTheBlock(t *testing.T) {
	f := newFollower(t).seen()
	f.set(fchain(10, 12, "a", nil)...)
	c := f.client()
	if err := c.Follow(bg); err != nil {
		t.Fatal(err)
	}
	f.set(fchain(10, 15, "a", map[int]string{14: tTx})...)
	st, ok := f.status(c, 3).Get()
	if !ok || st.AtLeast || st.Confirmations != 2 || st.BlockHeight != 14 || st.Slot != 28 {
		t.Fatalf("%+v", st)
	}
	f.set(fchain(10, 16, "a", map[int]string{14: tTx})...)
	if st, _ := f.status(c, 3).Get(); st.Confirmations != 3 {
		t.Fatalf("%+v", st)
	}
	// One confirmation, and a look that waits for none, open no conversation.
	n := f.talks
	for _, d := range []uint64{0, 1} {
		if st, ok := f.status(c, d).Get(); !ok || st.HaveConfirmations {
			t.Errorf("%+v", st)
		}
	}
	if f.talks != n {
		t.Error("a conversation for a depth nobody waits for")
	}
}

// After a rollback the transaction is where the new chain has it.
//
// spec: SPO-Xconfirm-INV-745, SPO-Xconfirm-INV-740
func TestFollowAcrossARollback(t *testing.T) {
	f := newFollower(t).seen()
	f.set(fchain(10, 12, "a", nil)...)
	c := f.client()
	if err := c.Follow(bg); err != nil {
		t.Fatal(err)
	}
	f.set(fchain(10, 16, "a", map[int]string{13: tTx})...)
	if st, _ := f.status(c, 9).Get(); st.Confirmations != 4 {
		t.Fatalf("%+v", st)
	}
	f.set(append(fchain(10, 12, "a", nil), fchain(13, 17, "b", map[int]string{17: tTx})...)...)
	if st, _ := f.status(c, 9).Get(); st.Confirmations != 1 || st.BlockHeight != 17 {
		t.Fatalf("%+v", st)
	}
	// A chain that has none of the blocks read: no depth is carried over, and the
	// count starts at the new tip.
	f.set(fchain(10, 20, "c", nil)...)
	f.unspent[0] = tTx
	if st, ok := f.status(c, 9).Get(); !ok || st.HaveConfirmations {
		t.Fatalf("a depth across a chain that was left: %+v", st)
	}
	if st, _ := f.status(c, 9).Get(); !st.AtLeast || st.Confirmations != 1 {
		t.Fatalf("%+v", st)
	}
}

// Already in a block when the wait began: at least as deep as the blocks read
// since, when its output is there in the ledger state of the last of them.
//
// spec: SPO-Xconfirm-INV-742, SPO-Xconfirm-INV-745
func TestFollowOlderThanTheStart(t *testing.T) {
	f := newFollower(t).seen()
	f.set(fchain(10, 12, "a", nil)...)
	c := f.client()
	f.unspent[1] = tTx
	if err := c.Follow(bg); err != nil {
		t.Fatal(err)
	}
	f.set(fchain(10, 15, "a", nil)...)
	if st, _ := f.status(c, 9).Get(); !st.AtLeast || st.Confirmations != 4 || st.HaveBlockHeight {
		t.Fatalf("%+v", st)
	}
	// In a block after the last one read: nothing is said about the depth.
	delete(f.unspent, 1)
	if st, ok := f.status(c, 9).Get(); !ok || st.HaveConfirmations {
		t.Fatalf("%+v", st)
	}
}

// spec: SPO-Xconfirm-INV-741
func TestFollowScriptFailed(t *testing.T) {
	f := newFollower(t).seen()
	f.set(fchain(10, 12, "a", nil)...)
	c := f.client()
	if err := c.Follow(bg); err != nil {
		t.Fatal(err)
	}
	f.set(append(fchain(10, 12, "a", nil), fblock{height: 13, slot: 26, fork: "a", failed: []string{tTx}})...)
	if r := f.status(c, 2); !r.IsUnknown() || !strings.Contains(r.Why(), "script failed") {
		t.Fatalf("%+v", r)
	}
}

// An endpoint that speaks no WebSocket, or refuses the key, cannot be followed,
// and says so; the key goes with the upgrade and never into the error.
//
// spec: SPO-Xconfirm-PRE-740
func TestFollowRefused(t *testing.T) {
	for status, want := range map[int]string{404: "HTTP 404", 401: "refused the API key"} {
		f := newFollower(t).seen()
		f.set(fchain(10, 12, "a", nil)...)
		f.refuse = status
		c := f.client(func(c *Config) { c.Token = secret.Take([]byte(tKey)) })
		err := c.Follow(bg)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), tKey) {
			t.Errorf("%d: %v", status, err)
		}
		if f.key != tKey {
			t.Errorf("the upgrade carried the key %q", f.key)
		}
		// The status itself still reads, without a depth.
		if st, ok := f.status(c, 3).Get(); !ok || st.HaveConfirmations {
			t.Errorf("%+v", st)
		}
	}
}

func TestRecentBlockRefusals(t *testing.T) {
	good := fblock{height: 3, slot: 6, fork: "a", txs: []string{tTx}}.json()
	if b, err := recentBlock(json.RawMessage(good)); err != nil || b.Height != 3 || b.Point.Slot != 6 || len(b.Txs) != 1 {
		t.Fatalf("%+v %v", b, err)
	}
	for _, r := range [][2]string{{"praos", "bft"}, {`"height":3`, `"height":-3`}, {`"height":3,`, ``}, {`"slot":6`, `"slot":"6"`}, {tTx, "00"}, {`"inputs"`, `"both"`}, {`"id":"` + tTx + `",`, ``}} {
		if b, err := recentBlock(json.RawMessage(strings.Replace(good, r[0], r[1], 1))); err == nil {
			t.Errorf("%s: %+v", r[1], b)
		}
	}
}
