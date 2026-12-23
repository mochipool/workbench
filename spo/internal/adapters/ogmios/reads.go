package ogmios

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/governanceport"
)

var (
	_ chainport.TipReader                = (*Client)(nil)
	_ chainport.TipTimeReader            = (*Client)(nil)
	_ chainport.SyncChecker              = (*Client)(nil)
	_ governanceport.EpochReader         = (*Client)(nil)
	_ chainport.ProtocolParametersReader = (*Client)(nil)
	_ chainport.UtxoReader               = (*Client)(nil)
	_ chainport.UtxoResolver             = (*Client)(nil)
)

// maxResolveRefs bounds one resolution: a transaction body has at most a few
// hundred inputs, so more is refused, not split.
const maxResolveRefs = 500

// tipSlot is the slot of queryLedgerState/tip: the ledger state the other reads
// answer from, not the network's tip, which can be ahead of it.
func (c *Client) tipSlot(ctx context.Context) (uint64, error) {
	const method = "queryLedgerState/tip"
	var raw json.RawMessage
	if err := c.query(ctx, method, nil, &raw, false); err != nil {
		return 0, err
	}
	var p struct {
		Slot *uintVal `json:"slot"`
		ID   string   `json:"id"`
	}
	if err := unmarshal(raw, &p); err != nil || p.Slot == nil || p.ID == "" {
		return 0, fmt.Errorf("ogmios %s: the ledger is at no point of the chain: %s", method, prefix(raw)) // "origin", or malformed
	}
	return uint64(*p.Slot), nil
}

// Tip implements chainport.TipReader: queryLedgerState/tip and /epoch.
func (c *Client) Tip(ctx context.Context) (chain.Tip, error) {
	slot, err := c.tipSlot(ctx)
	if err != nil {
		return chain.Tip{}, err
	}
	epoch, err := c.Epoch(ctx)
	if err != nil {
		return chain.Tip{}, err
	}
	return chain.Tip{Slot: slot, Epoch: epoch}, nil
}

// Epoch implements governanceport.EpochReader: queryLedgerState/epoch, a number.
func (c *Client) Epoch(ctx context.Context) (uint64, error) {
	const method = "queryLedgerState/epoch"
	var e *uintVal
	if err := c.query(ctx, method, nil, &e, false); err != nil {
		return 0, err
	}
	if e == nil {
		return 0, fmt.Errorf("ogmios %s: the answer has no epoch", method)
	}
	return uint64(*e), nil
}

// TipTime implements chainport.TipTimeReader. Ogmios states a tip as a slot; its
// time follows from the era summaries (start slot, start time relative to the
// system start, slot length) and the start time of the genesis.
func (c *Client) TipTime(ctx context.Context) (time.Time, error) {
	start, err := c.checkNetwork(ctx)
	if err != nil {
		return time.Time{}, err
	}
	slot, err := c.tipSlot(ctx)
	if err != nil {
		return time.Time{}, err
	}
	const method = "queryLedgerState/eraSummaries"
	type bound struct {
		Time struct {
			Seconds *uintVal `json:"seconds"`
		} `json:"time"`
		Slot *uintVal `json:"slot"`
	}
	var eras []struct {
		Start  bound  `json:"start"`
		End    *bound `json:"end"`
		Params struct {
			SlotLength struct {
				Milliseconds *uintVal `json:"milliseconds"`
			} `json:"slotLength"`
		} `json:"parameters"`
	}
	if err := c.query(ctx, method, nil, &eras, false); err != nil {
		return time.Time{}, err
	}
	const maxSeconds, maxMillis = 1 << 32, 1 << 20 // 136 years; 17 minutes a slot
	for i, e := range eras {
		sec, from, ms := e.Start.Time.Seconds, e.Start.Slot, e.Params.SlotLength.Milliseconds
		if sec == nil || from == nil || ms == nil || (e.End != nil && e.End.Slot == nil) {
			return time.Time{}, fmt.Errorf("ogmios %s: era %d has no start, end or slot length", method, i)
		}
		if slot < uint64(*from) || (e.End != nil && slot >= uint64(*e.End.Slot)) {
			continue
		}
		n := slot - uint64(*from)
		if *sec > maxSeconds || *ms == 0 || *ms > maxMillis || n > maxSeconds {
			return time.Time{}, fmt.Errorf("ogmios %s: era %d has a start or slot length out of range", method, i)
		}
		ms64 := int64(n) * int64(*ms)
		return start.Add(time.Duration(*sec) * time.Second).Add(time.Duration(ms64/1000) * time.Second).
			Add(time.Duration(ms64%1000) * time.Millisecond), nil
	}
	return time.Time{}, fmt.Errorf("ogmios %s: no era holds the tip's slot %d", method, slot)
}

// Synced implements chainport.SyncChecker: the time of the ledger tip is within
// chain.TipFreshnessWindow of this machine's clock.
func (c *Client) Synced(ctx context.Context) (bool, error) {
	t, err := c.TipTime(ctx)
	if err != nil {
		return false, err
	}
	return time.Since(t).Abs() <= chain.TipFreshnessWindow, nil
}

// ProtocolParameters implements chainport.ProtocolParametersReader:
// queryLedgerState/protocolParameters, and /epoch for the epoch they are read
// in. A field that is absent is an error: no default is invented. So is a
// non-zero minUtxoDepositConstant, which the minimum output rule here has no
// term for. Raw is Ogmios' document, not cardano-cli's (concern N5): a use case
// that looks for a member it does not have refuses.
func (c *Client) ProtocolParameters(ctx context.Context) (chain.ProtocolParameters, error) {
	const method = "queryLedgerState/protocolParameters"
	type size struct {
		Bytes *uintVal `json:"bytes"`
	}
	var raw json.RawMessage
	if err := c.query(ctx, method, nil, &raw, false); err != nil {
		return chain.ProtocolParameters{}, err
	}
	var p struct {
		FeeCoefficient *uintVal `json:"minFeeCoefficient"`
		FeeConstant    *adaOnly `json:"minFeeConstant"`
		RefScripts     *struct {
			Base json.RawMessage `json:"base"`
		} `json:"minFeeReferenceScripts"`
		UtxoCoefficient *uintVal `json:"minUtxoDepositCoefficient"`
		UtxoConstant    *adaOnly `json:"minUtxoDepositConstant"`
		MaxTx           size     `json:"maxTransactionSize"`
		MaxValue        size     `json:"maxValueSize"`
		StakeDeposit    *adaOnly `json:"stakeCredentialDeposit"`
		PoolDeposit     *adaOnly `json:"stakePoolDeposit"`
		EMax            *uintVal `json:"stakePoolRetirementEpochBound"`
		MinPoolCost     *adaOnly `json:"minStakePoolCost"`
		GovDeposit      *adaOnly `json:"governanceActionDeposit"`
		DRepDeposit     *adaOnly `json:"delegateRepresentativeDeposit"`
		Version         struct {
			Major *uintVal `json:"major"`
			Minor *uintVal `json:"minor"`
		} `json:"version"`
	}
	fail := func(why string) (chain.ProtocolParameters, error) {
		return chain.ProtocolParameters{}, fmt.Errorf("ogmios %s: %s", method, why)
	}
	if err := unmarshal(raw, &p); err != nil {
		return fail("the result does not have the documented shape: " + prefix([]byte(err.Error())))
	}
	var miss []string
	num := func(name string, v *uintVal) uint64 {
		if v == nil {
			miss = append(miss, name)
			return 0
		}
		return uint64(*v)
	}
	ada := func(name string, v *adaOnly) chain.Lovelace {
		l, ok := v.get()
		if !ok {
			miss = append(miss, name)
		}
		return l
	}
	out := chain.ProtocolParameters{
		TxFeePerByte:        chain.Lovelace(num("minFeeCoefficient", p.FeeCoefficient)),
		TxFeeFixed:          ada("minFeeConstant", p.FeeConstant),
		CoinsPerUTxOByte:    chain.Lovelace(num("minUtxoDepositCoefficient", p.UtxoCoefficient)),
		StakeAddressDeposit: ada("stakeCredentialDeposit", p.StakeDeposit),
		StakePoolDeposit:    ada("stakePoolDeposit", p.PoolDeposit),
		DRepDeposit:         ada("delegateRepresentativeDeposit", p.DRepDeposit),
		GovActionDeposit:    ada("governanceActionDeposit", p.GovDeposit),
		MaxTxSize:           num("maxTransactionSize", p.MaxTx.Bytes),
		MaxValueSize:        num("maxValueSize", p.MaxValue.Bytes),
		ProtocolMajor:       num("version.major", p.Version.Major),
		ProtocolMinor:       num("version.minor", p.Version.Minor),
		MinPoolCost:         ada("minStakePoolCost", p.MinPoolCost),
		PoolRetireMaxEpoch:  num("stakePoolRetirementEpochBound", p.EMax),
		Raw:                 append(json.RawMessage(nil), raw...),
	}
	constant := ada("minUtxoDepositConstant", p.UtxoConstant)
	if p.RefScripts == nil || len(p.RefScripts.Base) == 0 {
		miss = append(miss, "minFeeReferenceScripts.base")
	} else {
		r, err := decimal(p.RefScripts.Base)
		if err != nil {
			return fail("minFeeReferenceScripts.base: " + err.Error())
		}
		out.MinFeeRefScriptCostPerByte = r
	}
	if len(miss) > 0 {
		return fail("missing " + strings.Join(miss, ", "))
	}
	if constant != 0 {
		return fail(fmt.Sprintf("minUtxoDepositConstant is %d lovelace; the minimum of an output is computed here without a constant", constant))
	}
	epoch, err := c.Epoch(ctx)
	if err != nil {
		return chain.ProtocolParameters{}, err
	}
	out.Epoch = epoch
	return out, nil
}

// output is one entry of queryLedgerState/utxo.
type output struct {
	ref     chain.OutRef
	address string
	utxo    chain.Utxo
}

// utxo asks queryLedgerState/utxo. The answer lists the outputs of the ledger's
// UTxO set that match; an entry twice, or one that does not decode, is an error
// for the whole answer.
func (c *Client) utxo(ctx context.Context, params map[string]any) ([]output, error) {
	const method = "queryLedgerState/utxo"
	var rows []struct {
		txRef
		Address   string          `json:"address"`
		Value     value           `json:"value"`
		DatumHash *string         `json:"datumHash"`
		Datum     json.RawMessage `json:"datum"`
		Script    json.RawMessage `json:"script"`
	}
	if err := c.query(ctx, method, params, &rows, true); err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, fmt.Errorf("ogmios %s: the answer is null, not a list", method)
	}
	out := make([]output, 0, len(rows))
	seen := make(map[chain.OutRef]bool, len(rows))
	for i, r := range rows {
		bad := func(err error) ([]output, error) {
			return nil, fmt.Errorf("ogmios %s: output %d: %w", method, i, err)
		}
		ref, err := r.outRef()
		if err != nil {
			return bad(err)
		}
		if seen[ref] {
			return bad(fmt.Errorf("%s twice", ref))
		}
		seen[ref] = true
		if r.Address == "" {
			return bad(errors.New("no address"))
		}
		lov, assets, err := r.Value.split()
		if err != nil {
			return bad(err)
		}
		u := chain.Utxo{TxID: ref.TxID, Index: ref.Index, Lovelace: lov, Assets: assets,
			HasInlineDatum:     len(r.Datum) > 0 && !isNull(r.Datum),
			HasReferenceScript: len(r.Script) > 0 && !isNull(r.Script)}
		if r.DatumHash != nil && !u.HasInlineDatum {
			u.HasDatumHash, u.DatumHash = true, strings.ToLower(*r.DatumHash)
		}
		out = append(out, output{ref: ref, address: r.Address, utxo: u})
	}
	return out, nil
}

// Utxos implements chainport.UtxoReader: queryLedgerState/utxo by address. The
// result is not paged. An output at another address than the one asked for makes
// the whole answer an error.
func (c *Client) Utxos(ctx context.Context, addr chain.Address) ([]chain.Utxo, error) {
	if addr == "" { // an empty filter would ask for the whole UTxO set
		return nil, errors.New("ogmios utxo: empty address")
	}
	rows, err := c.utxo(ctx, map[string]any{"addresses": []string{string(addr)}})
	if err != nil {
		return nil, err
	}
	out := make([]chain.Utxo, 0, len(rows))
	for _, r := range rows {
		if r.address != string(addr) {
			return nil, fmt.Errorf("ogmios utxo: the answer has output %s of another address", r.ref)
		}
		out = append(out, r.utxo)
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i].TxID, out[j].TxID; a != b {
			return string(a[:]) < string(b[:])
		}
		return out[i].Index < out[j].Index
	})
	return out, nil
}

// lookup asks for outputs by reference, in one request and so of one ledger
// state, and returns those that are unspent. refs has no duplicates.
func (c *Client) lookup(ctx context.Context, refs []chain.OutRef) (map[chain.OutRef]output, error) {
	asked := make(map[chain.OutRef]bool, len(refs))
	params := make([]map[string]any, 0, len(refs))
	for _, r := range refs {
		if !asked[r] {
			asked[r] = true
			params = append(params, refParam(r.TxID, r.Index))
		}
	}
	rows, err := c.utxo(ctx, map[string]any{"outputReferences": params})
	if err != nil {
		return nil, err
	}
	out := make(map[chain.OutRef]output, len(rows))
	for _, r := range rows {
		if !asked[r.ref] {
			return nil, fmt.Errorf("ogmios utxo: the answer has output %s, which was not asked for", r.ref)
		}
		out[r.ref] = r
	}
	return out, nil
}

// ResolveUtxos implements chainport.UtxoResolver: queryLedgerState/utxo by output
// reference. Ogmios answers from the whole UTxO set of the ledger state, so a
// reference that a well-formed answer lacks is not in it: the output is spent
// or never existed (None), the reading the node adapter makes of the same
// query. A failed query, or an answer with an output nobody asked for, makes
// every reference Unknown.
func (c *Client) ResolveUtxos(ctx context.Context, refs []chain.OutRef) (map[chain.OutRef]chain.Reading[chain.ResolvedUtxo], error) {
	out := make(map[chain.OutRef]chain.Reading[chain.ResolvedUtxo], len(refs))
	if len(refs) == 0 { // an empty filter would ask for the whole UTxO set
		return out, nil
	}
	if len(refs) > maxResolveRefs {
		return nil, fmt.Errorf("ogmios utxo: %d references is more than the %d one call resolves", len(refs), maxResolveRefs)
	}
	got, err := c.lookup(ctx, refs)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	for _, r := range refs {
		o, ok := got[r]
		switch {
		case err != nil:
			out[r] = chain.Unknown[chain.ResolvedUtxo](err.Error())
		case !ok:
			out[r] = chain.None[chain.ResolvedUtxo]()
		default:
			out[r] = chain.Value(chain.ResolvedUtxo{Address: chain.Address(o.address), Lovelace: o.utxo.Lovelace, Assets: o.utxo.Assets})
		}
	}
	return out, nil
}
