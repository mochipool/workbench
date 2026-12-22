package ogmios

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

var (
	_ chainport.RewardAccountReader   = (*Client)(nil)
	_ chainport.PoolStateReader       = (*Client)(nil)
	_ chainport.DRepStateReader       = (*Client)(nil)
	_ chainport.OpCertCounterReader   = (*Client)(nil)
	_ chainport.OpCertCounterEnforcer = (*Client)(nil)
)

const mainnetMagic = 764824073

// RewardAccount implements chainport.RewardAccountReader:
// queryLedgerState/rewardAccountSummaries for the one credential, and
// /governanceProposals for the deposits that return to it.
//
//   - one entry for this credential gives Value. stakePool and
//     delegateRepresentative are optional members: absent means not delegated;
//   - an empty list is Unknown: a real Ogmios (7.0.0) lists an account only once
//     it delegates to a pool or a DRep, so a registered account that does neither
//     is left out exactly as one that is not registered
//     (docs/development/real-service-tests.md);
//   - a failure, an entry for another credential, more than one, or one without
//     rewards or deposit: Unknown with the reason.
//
// The list is the shape of Ogmios 6.13 and later. Earlier releases answer an
// object keyed by the hash alone, which does not say whether that is a key's or a
// script's: it does not decode as a list and is Unknown.
func (c *Client) RewardAccount(ctx context.Context, stake chain.StakeAddress) (chain.Reading[chain.RewardAccount], error) {
	const method = "queryLedgerState/rewardAccountSummaries"
	cred, mainnet, err := stakeCredential(string(stake))
	if err != nil {
		return chain.Reading[chain.RewardAccount]{}, fmt.Errorf("ogmios reward account: %q: %w", string(stake), err)
	}
	if mainnet != (c.magic == mainnetMagic) {
		return chain.Reading[chain.RewardAccount]{}, fmt.Errorf("ogmios reward account: %q belongs to another network", string(stake))
	}
	var rows []struct {
		From       string `json:"from"`
		Credential string `json:"credential"`
		StakePool  *struct {
			ID string `json:"id"`
		} `json:"stakePool"`
		DRep    *drepRef `json:"delegateRepresentative"`
		Rewards *adaOnly `json:"rewards"`
		Deposit *adaOnly `json:"deposit"`
	}
	if err := c.query(ctx, method, credentialParams(cred), &rows, false); err != nil {
		return unknown[chain.RewardAccount](ctx, err)
	}
	unk := func(why string) (chain.Reading[chain.RewardAccount], error) {
		return chain.Unknown[chain.RewardAccount]("ogmios " + method + ": " + why), nil
	}
	switch {
	case rows == nil:
		return unk("the answer is null, not a list")
	case len(rows) == 0:
		return unk("Ogmios does not list the account: it is not registered, or it is and delegates to no pool and no DRep (Ogmios cannot tell these apart)")
	case len(rows) > 1:
		return unk(fmt.Sprintf("%d accounts for one credential", len(rows)))
	}
	r := rows[0]
	if got, err := credential(r.Credential, r.From); err != nil || got != cred {
		return unk("the answer is for another credential")
	}
	rewards, ok1 := r.Rewards.get()
	deposit, ok2 := r.Deposit.get()
	if !ok1 || !ok2 {
		return unk("the account has no rewards or deposit")
	}
	acc := chain.RewardAccount{Address: stake, Withdrawable: rewards, Deposit: chain.Value(deposit),
		DelegatedPool: chain.None[chain.PoolID](), VoteDelegation: chain.None[string]()}
	if r.StakePool != nil {
		id, err := poolID(r.StakePool.ID)
		if err != nil {
			return unk("stakePool: " + err.Error())
		}
		acc.DelegatedPool = chain.Value(id)
	}
	if r.DRep != nil {
		text, err := r.DRep.text()
		if err != nil {
			return unk("delegateRepresentative: " + err.Error())
		}
		acc.VoteDelegation = chain.Value(text)
	}
	if acc.GovActionDeposits, err = c.returnDeposits(ctx, cred); err != nil {
		return chain.Unknown[chain.RewardAccount]("cancelled"), err
	}
	return chain.Value(acc), nil
}

// drepRef is Ogmios' DelegateRepresentative.
type drepRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	From string `json:"from"`
}

// text is the vote delegation as the other providers spell it.
func (d drepRef) text() (string, error) {
	switch d.Type {
	case "abstain":
		return "drep_always_abstain", nil
	case "noConfidence":
		return "drep_always_no_confidence", nil
	case "registered":
		cr, err := credential(d.ID, d.From)
		return chain.DRepCIP129(chain.DRepID{Script: cr.Script, Hash: cr.Hash}), err
	}
	return "", fmt.Errorf("unknown type %q", prefix([]byte(d.Type)))
}

// returnDeposits lists the open governance actions whose deposit returns to the
// credential. A failure is an Unknown reading; the error is a cancellation.
func (c *Client) returnDeposits(ctx context.Context, cred governance.Credential) (chain.Reading[[]chain.GovActionDeposit], error) {
	var props []struct {
		Proposal txRef    `json:"proposal"`
		Deposit  *adaOnly `json:"deposit"`
		Return   string   `json:"returnAccount"`
	}
	if err := c.query(ctx, methodProposals, nil, &props, true); err != nil {
		return unknown[[]chain.GovActionDeposit](ctx, err)
	}
	unk := func(why string) (chain.Reading[[]chain.GovActionDeposit], error) {
		return chain.Unknown[[]chain.GovActionDeposit]("ogmios " + methodProposals + ": " + why), nil
	}
	if props == nil {
		return unk("the answer is null, not a list")
	}
	out := []chain.GovActionDeposit{}
	for i, p := range props {
		ref, err := p.Proposal.outRef()
		dep, ok := p.Deposit.get()
		ret, _, rerr := stakeCredential(p.Return)
		if err != nil || !ok || rerr != nil {
			return unk(fmt.Sprintf("proposal %d has no usable id, deposit or return account", i))
		}
		if ret == cred {
			out = append(out, chain.GovActionDeposit{Action: ref.String(), Amount: dep})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	return chain.Value(out).Limited(epochStart), nil
}

// PoolState implements chainport.PoolStateReader: queryLedgerState/stakePools for the
// one pool.
//
//   - an entry for this pool gives Value. Ogmios does not say whether a
//     retirement is pending, so the status is PoolStatusUnstated;
//   - an empty object gives None: the pool is not in the ledger's registered
//     set (never registered, or its retirement took effect);
//   - a failure, another pool's entry, or several: Unknown.
func (c *Client) PoolState(ctx context.Context, pool chain.PoolID) (chain.Reading[chain.PoolState], error) {
	const method = "queryLedgerState/stakePools"
	var pools map[string]struct {
		ID       string   `json:"id"`
		Cost     *adaOnly `json:"cost"`
		Pledge   *adaOnly `json:"pledge"`
		Margin   string   `json:"margin"`
		Reward   string   `json:"rewardAccount"`
		Metadata *anchor  `json:"metadata"`
	}
	params := map[string]any{"stakePools": []map[string]any{{"id": pool.Bech32()}}}
	if err := c.query(ctx, method, params, &pools, false); err != nil {
		return unknown[chain.PoolState](ctx, err)
	}
	unk := func(why string) (chain.Reading[chain.PoolState], error) {
		return chain.Unknown[chain.PoolState]("ogmios " + method + ": " + why), nil
	}
	switch {
	case pools == nil:
		return unk("the answer is null, not an object")
	case len(pools) == 0:
		return chain.None[chain.PoolState](), nil
	case len(pools) > 1:
		return unk(fmt.Sprintf("%d pools for one pool id", len(pools)))
	}
	for key, p := range pools {
		k, err1 := poolID(key)
		id, err2 := poolID(p.ID)
		if err1 != nil || err2 != nil || k != pool || id != pool {
			return unk("the answer is for another pool")
		}
		st := chain.PoolState{ID: pool, Status: chain.PoolStatusUnstated, RewardAddress: p.Reward,
			Pledge: p.Pledge.reading("pledge"), Cost: p.Cost.reading("cost")}
		if p.Margin != "" {
			m, err := ratio(p.Margin)
			if err != nil {
				return unk("margin: " + err.Error())
			}
			st.Margin = strings.TrimRight(strings.TrimRight(m.FloatString(18), "0"), ".")
		}
		if p.Metadata != nil {
			st.MetaURL, st.MetaHash = p.Metadata.URL, p.Metadata.Hash
		}
		return chain.Value(st), nil
	}
	return unk("no answer")
}

// DRepState implements chainport.DRepStateReader:
// queryLedgerState/delegateRepresentatives for the one credential.
//
//   - an entry of type "registered" for it gives Value (a DRep that has expired
//     is still registered; the mandate is its expiry);
//   - no registered entry gives None. Entries of the predefined options
//     ("abstain", "noConfidence") are not DReps and are passed over;
//   - a failure, an entry for another DRep, or one without a deposit: Unknown.
func (c *Client) DRepState(ctx context.Context, id chain.DRepID) (chain.Reading[chain.DRepState], error) {
	const method = "queryLedgerState/delegateRepresentatives"
	want := governance.Credential{Script: id.Script, Hash: id.Hash}
	var rows []struct {
		drepRef
		Mandate *struct {
			Epoch *uintVal `json:"epoch"`
		} `json:"mandate"`
		Metadata *anchor  `json:"metadata"`
		Deposit  *adaOnly `json:"deposit"`
		Stake    *adaOnly `json:"stake"`
	}
	if err := c.query(ctx, method, credentialParams(want), &rows, false); err != nil {
		return unknown[chain.DRepState](ctx, err)
	}
	unk := func(why string) (chain.Reading[chain.DRepState], error) {
		return chain.Unknown[chain.DRepState]("ogmios " + method + ": " + why), nil
	}
	if rows == nil {
		return unk("the answer is null, not a list")
	}
	var out *chain.DRepState
	for _, r := range rows {
		switch r.Type {
		case "abstain", "noConfidence":
			continue
		case "registered":
		default:
			return unk("an entry has the unknown type " + prefix([]byte(r.Type)))
		}
		if got, err := credential(r.ID, r.From); err != nil || got != want {
			return unk("the answer is for another DRep")
		}
		dep, ok := r.Deposit.get()
		if !ok || out != nil {
			return unk("the DRep has no deposit, or is listed twice")
		}
		st := chain.DRepState{ID: id, Deposit: dep, DelegatedStake: r.Stake.reading("stake"),
			Expiry: chain.Unknown[uint64]("ogmios states no mandate for the DRep")}
		if r.Mandate != nil && r.Mandate.Epoch != nil {
			st.Expiry = chain.Value(uint64(*r.Mandate.Epoch))
		}
		if r.Metadata != nil {
			st.AnchorURL, st.AnchorHash = r.Metadata.URL, r.Metadata.Hash
		}
		out = &st
	}
	if out == nil {
		return chain.None[chain.DRepState](), nil
	}
	return chain.Value(*out), nil
}

// OpCertCounterEnforced implements chainport.OpCertCounterEnforcer: the counters are
// those of the node's consensus state, not of a pool's last block.
func (c *Client) OpCertCounterEnforced() bool { return true }

// OpCertCounter implements chainport.OpCertCounterReader:
// queryLedgerState/operationalCertificates (Ogmios 6.12 and later), an object
// from pool id to counter for every pool that made a block.
//
// A pool that is not in it made no block (None). A false None is harmful (hazard
// H1), so that is said only of a map that is not empty and in which every key is
// a pool id; anything else is Unknown.
func (c *Client) OpCertCounter(ctx context.Context, pool chain.PoolID) (chain.Reading[uint64], error) {
	const method = "queryLedgerState/operationalCertificates"
	var counters map[string]uintVal
	if err := c.query(ctx, method, nil, &counters, false); err != nil {
		return unknown[uint64](ctx, err)
	}
	if len(counters) == 0 {
		return chain.Unknown[uint64]("ogmios " + method + ": the answer lists no pool at all"), nil
	}
	out := chain.None[uint64]()
	for key, n := range counters {
		id, err := poolID(key)
		if err == nil && id == pool && !out.IsNone() {
			err = errors.New("the pool is listed twice")
		}
		if err != nil {
			return chain.Unknown[uint64]("ogmios " + method + ": " + prefix([]byte(err.Error()))), nil
		}
		if id == pool {
			out = chain.Value(uint64(n))
		}
	}
	return out, nil
}
