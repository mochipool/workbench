package ogmios

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/platform/wsock"
)

// Confirmation depth over Ogmios (issue #55, SPO-Xconfirm-INV-745).
//
// Ogmios offers chain synchronisation (findIntersection, nextBlock), and with it
// the block that holds a transaction, but only within one conversation, which is
// a WebSocket: over HTTP every request is a conversation of its own and starts at
// the origin. The endpoint is the same one, upgraded.
//
// A synchronisation starts from a point the client names, and Ogmios has no query
// for the point of an older block. So the blocks are followed from the tip as it
// is when a wait begins, before the transaction is submitted; a single look has
// nothing to start from and states no depth.
//
// Each look opens a conversation, reads on from the newest block read before that
// is still on the chain, and ends it at the tip: a provider closes idle ones.
// Everything a look states comes from one conversation, so from one server, also
// behind an address that shares its requests out over several.

const (
	codeNoIntersection = 1000
	// maxFollowRestarts bounds the tries to start at a tip that a fork keeps moving.
	maxFollowRestarts = 3
)

var errNoIntersection = errors.New("the endpoint's chain has none of the blocks read before")

// point is Ogmios' point or tip: {"slot":..,"id":..,"height":..}, or "origin".
type point struct {
	p chain.BlockPoint
}

func (o *point) UnmarshalJSON(b []byte) error {
	if string(b) == `"origin"` {
		*o = point{}
		return nil
	}
	var v struct {
		Slot *uintVal `json:"slot"`
		ID   string   `json:"id"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	h, err := hex.DecodeString(v.ID)
	if err != nil || len(h) != 32 || v.Slot == nil {
		return errors.New("not a point of the chain")
	}
	o.p = chain.BlockPoint{Slot: uint64(*v.Slot), Hash: [32]byte(h)}
	return nil
}

func pointParam(p chain.BlockPoint) any {
	if p == (chain.BlockPoint{}) {
		return "origin"
	}
	return map[string]any{"slot": p.Slot, "id": hex.EncodeToString(p.Hash[:])}
}

// talk is one conversation.
type talk struct {
	c  *Client
	ws *wsock.Conn
}

func (c *Client) talk(ctx context.Context) (*talk, error) {
	h := http.Header{"Cache-Control": {"no-cache"}}
	if err := c.authorize(h); err != nil {
		return nil, err
	}
	ws, err := wsock.Dial(ctx, c.hc, c.url, h, c.maxBody)
	if err != nil {
		var se *wsock.StatusError
		if errors.As(err, &se) {
			err = &statusError{method: "over a WebSocket", status: se.Status, keyed: c.token != nil, body: prefix(c.redact(se.Body))}
		}
		return nil, err
	}
	return &talk{c, ws}, nil
}

// ask makes one call of the conversation. Requests are answered in order, one at
// a time.
func (t *talk) ask(method string, params, out any) error {
	id, payload, err := t.c.request(method, params)
	if err != nil {
		return err
	}
	if err := t.ws.Write(payload); err != nil {
		return fmt.Errorf("ogmios %s: %w", method, err)
	}
	msg, err := t.ws.Read()
	if err != nil {
		return fmt.Errorf("ogmios %s: %w", method, err)
	}
	raw, err := t.c.decodeResponse(method, id, http.StatusOK, t.c.redact(msg))
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := unmarshal(raw, out); err != nil {
		return fmt.Errorf("ogmios %s: the result does not have the documented shape: %s", method, prefix([]byte(err.Error())))
	}
	return nil
}

// intersect finds the newest of the points that is on the endpoint's chain.
func (t *talk) intersect(points []chain.BlockPoint) (at, tip chain.BlockPoint, err error) {
	ps := make([]any, 0, len(points))
	for _, p := range points {
		ps = append(ps, pointParam(p))
	}
	var res struct {
		Intersection *point `json:"intersection"`
		Tip          *point `json:"tip"`
	}
	err = t.ask("findIntersection", map[string]any{"points": ps}, &res)
	var re *rpcError
	switch {
	case errors.As(err, &re) && re.code == codeNoIntersection:
		return at, tip, errNoIntersection
	case err != nil:
		return at, tip, err
	case res.Intersection == nil || res.Tip == nil:
		return at, tip, errors.New("ogmios findIntersection: the answer names no intersection and tip")
	}
	return res.Intersection.p, res.Tip.p, nil
}

// catchUp reads on to the endpoint's tip, into r.
func (t *talk) catchUp(r *chain.RecentBlocks) error {
	at, tip, err := t.intersect(r.Points())
	if err != nil {
		return err
	}
	if !r.RollBack(at) {
		return errors.New("ogmios findIntersection: the answer names a point that was not asked for")
	}
	for r.Tip() != tip {
		var res struct {
			Direction string          `json:"direction"`
			Block     json.RawMessage `json:"block"`
			Point     *point          `json:"point"`
			Tip       *point          `json:"tip"`
		}
		if err := t.ask("nextBlock", nil, &res); err != nil {
			return err
		}
		if res.Tip == nil {
			return errors.New("ogmios nextBlock: the answer names no tip")
		}
		tip = res.Tip.p
		switch {
		case res.Direction == "forward":
			b, err := recentBlock(res.Block)
			if err != nil {
				return err
			}
			if err := r.Add(b); err != nil {
				return fmt.Errorf("ogmios nextBlock: %w", err)
			}
		case res.Direction == "backward" && res.Point != nil:
			if !r.RollBack(res.Point.p) {
				return errNoIntersection
			}
		default:
			return errors.New("ogmios nextBlock: the answer is neither forward nor backward")
		}
	}
	return nil
}

func recentBlock(raw json.RawMessage) (chain.RecentBlock, error) {
	bad := func(why string) (chain.RecentBlock, error) {
		return chain.RecentBlock{}, errors.New("ogmios nextBlock: " + why)
	}
	var b struct {
		Type   string   `json:"type"`
		Height *uintVal `json:"height"`
		Txs    []struct {
			ID     string `json:"id"`
			Spends string `json:"spends"`
		} `json:"transactions"`
	}
	var at point
	if err := json.Unmarshal(raw, &b); err != nil || b.Type != "praos" || b.Height == nil {
		return bad("the block is not a praos block with a height and a list of transactions")
	}
	if err := json.Unmarshal(raw, &at); err != nil {
		return bad("the block has no slot and id")
	}
	out := chain.RecentBlock{Point: at.p, Height: uint64(*b.Height)}
	for _, tx := range b.Txs {
		id, err := chain.ParseTxID(tx.ID)
		if err != nil {
			return bad("a transaction has no id")
		}
		switch tx.Spends {
		case "inputs":
			out.Txs = append(out.Txs, id)
		case "collaterals":
			out.Failed = append(out.Failed, id)
		default:
			return bad("a transaction does not say what it spends")
		}
	}
	return out, nil
}

// Follow starts to follow the chain at the endpoint's tip, unless it is followed
// already. An error says why this endpoint cannot be followed, so that no depth
// can be stated: it speaks no WebSocket, or refuses the key.
func (c *Client) Follow(ctx context.Context) error {
	if _, err := c.checkNetwork(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, c.long)
	defer cancel()
	c.followM.Lock()
	defer c.followM.Unlock()
	if c.recent != nil {
		return nil
	}
	return c.beginRun(ctx)
}

// beginRun begins a run at the tip. The caller holds followM.
func (c *Client) beginRun(ctx context.Context) error {
	t, err := c.talk(ctx)
	if err != nil {
		return err
	}
	defer t.ws.Close()
	for range maxFollowRestarts {
		var tip point
		if err = t.ask("queryNetwork/tip", nil, &tip); err != nil {
			return err
		}
		if tip.p == (chain.BlockPoint{}) {
			return errors.New("ogmios queryNetwork/tip: the chain has no block yet")
		}
		if _, _, err = t.intersect([]chain.BlockPoint{tip.p}); err == nil {
			c.recent = chain.NewRecentBlocks(tip.p)
			return nil
		}
		if !errors.Is(err, errNoIntersection) {
			return err
		}
	}
	return err
}

// blockOf states where a transaction is as deep as one conversation can show it:
// its block, when it is one of those read; or, when it is in none of the N read
// and one of its outputs is unspent in the ledger state of the last of them, a
// block before them, so at least N+1 confirmations. False: neither.
//
// spec: SPO-Xconfirm-INV-745, SPO-Xconfirm-INV-742
func (c *Client) blockOf(ctx context.Context, id chain.TxID, outputs []chain.OutRef) (chain.Reading[chain.TxStatus], bool, error) {
	var none chain.Reading[chain.TxStatus]
	ctx, cancel := context.WithTimeout(ctx, c.long)
	defer cancel()
	c.followM.Lock()
	defer c.followM.Unlock()
	if c.recent == nil {
		if err := c.beginRun(ctx); err != nil {
			return none, false, err
		}
	}
	t, err := c.talk(ctx)
	if err != nil {
		return none, false, err
	}
	defer t.ws.Close()
	if err := t.catchUp(c.recent); err != nil {
		if errors.Is(err, errNoIntersection) || errors.Is(err, chain.ErrTooManyBlocks) {
			c.recent = nil // the next look starts again
		}
		return none, false, err
	}
	if at, ok := c.recent.Find(id); ok {
		return at.Status(), true, nil
	}
	if len(outputs) == 0 {
		return none, false, nil
	}
	if err := t.ask("acquireLedgerState", map[string]any{"point": pointParam(c.recent.Tip())}, nil); err != nil {
		return none, false, err
	}
	refs := make([]any, 0, len(outputs))
	for _, r := range outputs {
		refs = append(refs, refParam(r.TxID, r.Index))
	}
	var rows []txRef
	if err := t.ask("queryLedgerState/utxo", map[string]any{"outputReferences": refs}, &rows); err != nil {
		return none, false, err
	}
	for _, row := range rows {
		if ref, err := row.outRef(); err != nil || ref.TxID != id {
			return none, false, errors.New("ogmios queryLedgerState/utxo: the answer has an output that was not asked for")
		}
	}
	if len(rows) == 0 {
		return none, false, nil
	}
	return chain.Value(chain.TxStatus{State: chain.TxInBlock, Confirmations: c.recent.Len() + 1, HaveConfirmations: true, AtLeast: true}), true, nil
}
