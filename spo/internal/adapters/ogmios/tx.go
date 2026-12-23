package ogmios

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

var (
	_ chainport.TxSubmitter    = (*Client)(nil)
	_ chainport.TxStatusReader = (*Client)(nil)
	_ txport.TxEvaluator       = (*Client)(nil)
)

const (
	// defaultProbeOutputs is how many output indexes are looked up when the
	// caller does not know the transaction's output count; maxProbeOutputs caps
	// a stated count. As in the node adapter.
	defaultProbeOutputs = 8
	maxProbeOutputs     = 64

	codeScriptFailed = 3010
	// codeUnexpectedMempool is the one submission error that is no rejection:
	// the node refused for a reason Ogmios does not interpret, which includes
	// "already in the mempool or in a block".
	codeUnexpectedMempool = 3997
)

// errSubmitOutcomeUnknown is wrapped by the errors of Submit that leave open
// whether the transaction was taken.
var errSubmitOutcomeUnknown = chain.NewOutcomeUnknown("ogmios submitTransaction: the outcome is unknown: the transaction may have been accepted; query its transaction id before resubmitting")

func cborParams(tx []byte) map[string]any {
	return map[string]any{"transaction": map[string]any{"cbor": hex.EncodeToString(tx)}}
}

// submitRefuses says whether a JSON-RPC error of submitTransaction is a definite
// refusal: a request Ogmios did not take (the reserved codes of an invalid
// request, except the internal error -32603) or a rejection of the ledger (3000
// to 3999, except the uninterpreted 3997).
func submitRefuses(code int) bool {
	switch code {
	case -32700, -32600, -32601, -32602:
		return true
	}
	return code >= 3000 && code <= 3999 && code != codeUnexpectedMempool
}

// Submit implements chainport.TxSubmitter: submitTransaction, one attempt. The
// network of the endpoint is checked first; when that fails nothing is sent. A
// ledger rejection, or a gateway's 4xx other than 408, 425 and 429, is a definite
// refusal. A transport failure, a cancellation after the request left, any other
// status or error, or an answer without a transaction id leaves the outcome
// unknown (SPO-Xconfirm-PR-008).
func (c *Client) Submit(ctx context.Context, signedTx []byte) (chain.TxID, error) {
	const method = "submitTransaction"
	if len(signedTx) == 0 {
		return chain.TxID{}, errors.New("ogmios submitTransaction: empty transaction")
	}
	if _, err := c.checkNetwork(ctx); err != nil {
		return chain.TxID{}, fmt.Errorf("ogmios submitTransaction: the transaction was not sent: %w", err)
	}
	raw, err := c.call(ctx, method, cborParams(signedTx), callOpts{long: true})
	if err != nil {
		var re *rpcError
		var se *statusError
		switch {
		case errors.Is(err, errNotSent),
			errors.As(err, &re) && submitRefuses(re.code),
			errors.As(err, &se) && chain.SubmitStatusRefuses(se.status):
			return chain.TxID{}, err
		}
		return chain.TxID{}, fmt.Errorf("%w: %v", errSubmitOutcomeUnknown, err)
	}
	var res struct {
		Transaction struct {
			ID string `json:"id"`
		} `json:"transaction"`
	}
	if err := unmarshal(raw, &res); err != nil {
		return chain.TxID{}, fmt.Errorf("%w: the answer has not the documented shape: %s", errSubmitOutcomeUnknown, prefix(raw))
	}
	id, err := chain.ParseTxID(res.Transaction.ID)
	if err != nil {
		return chain.TxID{}, fmt.Errorf("%w: the answer names no transaction id: %s", errSubmitOutcomeUnknown, prefix(raw))
	}
	return id, nil
}

// TxStatus implements chainport.TxStatusReader. Ogmios cannot look a transaction up
// by its id, so this is the reading the node adapter makes (SPO-Xconfirm-IF-004)
// without the mempool, which only a stateful connection can be asked about. The
// transaction's outputs and inputs are looked up in one request, so in one
// ledger state:
//
//   - an unspent output of it: Value, in a block. Height and depth are stated only
//     to a caller that waits for more than one confirmation (follow.go);
//   - an unspent input of it: None. A transaction in a block has spent all its
//     inputs (the caller gives none for a transaction with collateral). It may
//     still wait in a mempool: None is "not seen in the chain";
//   - neither: Unknown. It may not be included yet, or be included with its
//     outputs spent since.
func (c *Client) TxStatus(ctx context.Context, q chainport.TxStatusQuery) (chain.Reading[chain.TxStatus], error) {
	n := q.Outputs
	if n <= 0 {
		n = defaultProbeOutputs
	}
	n = min(n, maxProbeOutputs)
	refs := make([]chain.OutRef, 0, n+len(q.Inputs))
	for i := range n {
		refs = append(refs, chain.OutRef{TxID: q.ID, Index: uint32(i)})
	}
	refs = append(refs, q.Inputs...)
	if len(refs) > maxResolveRefs {
		return chain.Unknown[chain.TxStatus](fmt.Sprintf("the transaction has more inputs than the %d references one request looks up", maxResolveRefs)), nil
	}
	got, err := c.lookup(ctx, refs)
	if err != nil {
		return unknown[chain.TxStatus](ctx, err)
	}
	for _, r := range refs[:n] {
		if _, ok := got[r]; ok {
			return c.deep(ctx, q, refs[:n])
		}
	}
	for _, r := range q.Inputs {
		if _, ok := got[r]; ok {
			return chain.None[chain.TxStatus](), nil
		}
	}
	if q.Depth > 1 {
		if st, ok, err := c.blockOf(ctx, q.ID, nil); err == nil && ok {
			return st, nil
		} else if ctx.Err() != nil {
			return chain.Unknown[chain.TxStatus]("cancelled"), ctx.Err()
		}
	}
	return chain.Unknown[chain.TxStatus](fmt.Sprintf(
		"none of the first %d outputs is unspent at the Ogmios endpoint and no input is known to be: the transaction is not included yet, was dropped, or was included and its outputs are spent (Ogmios cannot tell these apart)", n)), nil
}

// deep is the status of a transaction with an unspent output: with its depth when
// the caller waits for one and the chain is followed, without it otherwise.
func (c *Client) deep(ctx context.Context, q chainport.TxStatusQuery, outputs []chain.OutRef) (chain.Reading[chain.TxStatus], error) {
	if q.Depth > 1 {
		if st, ok, err := c.blockOf(ctx, q.ID, outputs); err == nil && ok {
			return st, nil
		} else if ctx.Err() != nil {
			return chain.Unknown[chain.TxStatus]("cancelled"), ctx.Err()
		}
	}
	return chain.Value(chain.TxStatus{State: chain.TxInBlock}), nil
}

// EvaluateTx implements txport.TxEvaluator: evaluateTransaction. Error 3010 is a
// script that failed; any other failure, an unknown purpose and an answer
// without a redeemer are Unknown, never zero units.
func (c *Client) EvaluateTx(ctx context.Context, tx []byte) (chain.Reading[[]txport.EvaluatedRedeemer], error) {
	const method = "evaluateTransaction"
	unk := func(why string) (chain.Reading[[]txport.EvaluatedRedeemer], error) {
		return chain.Unknown[[]txport.EvaluatedRedeemer]("ogmios " + method + ": " + why), nil
	}
	if len(tx) == 0 {
		return unk("empty transaction")
	}
	var rows []struct {
		Validator struct {
			Index   *uintVal `json:"index"`
			Purpose string   `json:"purpose"`
		} `json:"validator"`
		Budget struct {
			Memory *uintVal `json:"memory"`
			CPU    *uintVal `json:"cpu"`
		} `json:"budget"`
	}
	if err := c.query(ctx, method, cborParams(tx), &rows, true); err != nil {
		var re *rpcError
		if errors.As(err, &re) && re.code == codeScriptFailed {
			return chain.Unknown[[]txport.EvaluatedRedeemer]("a script failed"), fmt.Errorf("%w: %v", txport.ErrScriptFailed, err)
		}
		return unknown[[]txport.EvaluatedRedeemer](ctx, err)
	}
	if len(rows) == 0 {
		return unk("the answer evaluates no redeemer")
	}
	out := make([]txport.EvaluatedRedeemer, 0, len(rows))
	for i, r := range rows {
		tag, ok := map[string]txbuild.RedeemerTag{
			"spend": txbuild.RedeemSpending, "mint": txbuild.RedeemMinting, "publish": txbuild.RedeemCertify,
			"withdraw": txbuild.RedeemRewarding, "vote": txbuild.RedeemVoting, "propose": txbuild.RedeemProposing,
		}[r.Validator.Purpose]
		if !ok || r.Validator.Index == nil || *r.Validator.Index > 0xffffffff || r.Budget.Memory == nil || r.Budget.CPU == nil {
			return unk(fmt.Sprintf("result %d is not a redeemer with a purpose, an index and a budget", i))
		}
		out = append(out, txport.EvaluatedRedeemer{Tag: tag, Index: uint32(*r.Validator.Index),
			Units: txbuild.ExUnits{Mem: uint64(*r.Budget.Memory), Steps: uint64(*r.Budget.CPU)}})
	}
	return chain.Value(out), nil
}
