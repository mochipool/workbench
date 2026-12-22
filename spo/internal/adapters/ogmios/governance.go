package ogmios

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports/governanceport"
)

var (
	_ governanceport.ConstitutionReader   = (*Client)(nil)
	_ governanceport.CommitteeStateReader = (*Client)(nil)
	_ governanceport.GovActionReader      = (*Client)(nil)
)

const methodProposals = "queryLedgerState/governanceProposals"

// Constitution implements governanceport.ConstitutionReader:
// queryLedgerState/constitution. "guardrails": null states that there is no
// guardrails script; an answer without the member states nothing and is Unknown.
func (c *Client) Constitution(ctx context.Context) (chain.Reading[governance.Constitution], error) {
	const method = "queryLedgerState/constitution"
	var r struct {
		Metadata   *anchor         `json:"metadata"`
		Guardrails json.RawMessage `json:"guardrails"`
	}
	if err := c.query(ctx, method, nil, &r, false); err != nil {
		return unknown[governance.Constitution](ctx, err)
	}
	unk := func(why string) (chain.Reading[governance.Constitution], error) {
		return chain.Unknown[governance.Constitution]("ogmios " + method + ": " + why), nil
	}
	a, err := r.Metadata.domain()
	if err != nil {
		return unk(err.Error())
	}
	out := governance.Constitution{Anchor: a}
	switch {
	case len(r.Guardrails) == 0:
		return unk("the answer does not say whether there is a guardrails script")
	case isNull(r.Guardrails):
	default:
		var g struct {
			Hash string `json:"hash"`
		}
		if err := unmarshal(r.Guardrails, &g); err != nil {
			return unk("guardrails has not the documented shape")
		}
		h, err := governance.ParseHash28(g.Hash)
		if err != nil {
			return unk("guardrails: " + err.Error())
		}
		script := [28]byte(h)
		out.Script = &script
	}
	return chain.Value(out), nil
}

// CommitteeMember implements governanceport.CommitteeStateReader by cold credential.
func (c *Client) CommitteeMember(ctx context.Context, cold governance.Credential) (chain.Reading[governance.CommitteeMember], error) {
	return c.findMember(ctx, func(m governance.CommitteeMember) bool { return m.Cold == cold })
}

// CommitteeMemberByHot implements governanceport.CommitteeStateReader by authorised hot
// credential.
func (c *Client) CommitteeMemberByHot(ctx context.Context, hot governance.Credential) (chain.Reading[governance.CommitteeMember], error) {
	return c.findMember(ctx, func(m governance.CommitteeMember) bool {
		return m.Auth == governance.HotAuthorized && m.Hot == hot
	})
}

// findMember reads queryLedgerState/constitutionalCommittee, which lists the
// members the ledger knows, those not yet enacted included. Every member must
// decode: only then does a missing one mean None. A null answer (the state of no
// confidence) lists nobody and is Unknown.
func (c *Client) findMember(ctx context.Context, match func(governance.CommitteeMember) bool) (chain.Reading[governance.CommitteeMember], error) {
	const method = "queryLedgerState/constitutionalCommittee"
	var r *struct {
		Members []memberRow `json:"members"`
	}
	if err := c.query(ctx, method, nil, &r, false); err != nil {
		return unknown[governance.CommitteeMember](ctx, err)
	}
	unk := func(why string) (chain.Reading[governance.CommitteeMember], error) {
		return chain.Unknown[governance.CommitteeMember]("ogmios " + method + ": " + why), nil
	}
	if r == nil || r.Members == nil {
		return unk("the answer lists no members")
	}
	var found []governance.CommitteeMember
	for i, row := range r.Members {
		m, err := row.member()
		if err != nil {
			return unk(fmt.Sprintf("member %d: %v", i, err))
		}
		if match(m) {
			found = append(found, m)
		}
	}
	switch len(found) {
	case 0:
		return chain.None[governance.CommitteeMember](), nil
	case 1:
		return chain.Value(found[0]), nil
	}
	return unk(fmt.Sprintf("%d members for one credential", len(found)))
}

type memberRow struct {
	ID       string `json:"id"`
	From     string `json:"from"`
	Status   string `json:"status"`
	Delegate struct {
		Status string `json:"status"`
		ID     string `json:"id"`
		From   string `json:"from"`
	} `json:"delegate"`
	Mandate *struct {
		Epoch *uintVal `json:"epoch"`
	} `json:"mandate"`
	Next *struct {
		Change string `json:"change"`
	} `json:"next"`
}

func (r memberRow) member() (governance.CommitteeMember, error) {
	var m governance.CommitteeMember
	var err error
	if m.Cold, err = credential(r.ID, r.From); err != nil {
		return m, err
	}
	switch r.Delegate.Status {
	case "none":
		m.Auth = governance.HotNotAuthorized
	case "authorized":
		m.Auth = governance.HotAuthorized
		if m.Hot, err = credential(r.Delegate.ID, r.Delegate.From); err != nil {
			return m, fmt.Errorf("delegate: %w", err)
		}
	case "resigned":
		m.Auth = governance.HotResigned
	default:
		return m, fmt.Errorf("unknown delegate status %q", prefix([]byte(r.Delegate.Status)))
	}
	var ok bool
	if m.Status, ok = map[string]string{"active": "Active", "expired": "Expired", "unrecognized": "Unrecognized"}[r.Status]; !ok {
		return m, fmt.Errorf("unknown status %q", prefix([]byte(r.Status)))
	}
	m.Expiry = chain.Unknown[uint64]("ogmios did not state the member's term")
	if r.Mandate != nil && r.Mandate.Epoch != nil {
		// A genesis can give a term without an end, which a node states as 2^64-1.
		if e := uint64(*r.Mandate.Epoch); e != math.MaxUint64 {
			m.Expiry = chain.Value(e)
		}
	}
	m.NextChange = "NoChange"
	if r.Next != nil {
		if m.NextChange, ok = map[string]string{"toBeEnacted": "ToBeEnacted", "toBeRemoved": "ToBeRemoved",
			"expiring": "ToBeExpired", "adjustingMandate": "TermAdjusted"}[r.Next.Change]; !ok {
			return m, fmt.Errorf("unknown next change %q", prefix([]byte(r.Next.Change)))
		}
	}
	return m, nil
}

// actionKinds maps Ogmios' action types. "treasuryTransfer" is of the eras
// before Conway and has no counterpart.
var actionKinds = map[string]governance.ActionKind{
	"protocolParametersUpdate": governance.ParameterChange,
	"hardForkInitiation":       governance.HardForkInitiation,
	"treasuryWithdrawals":      governance.TreasuryWithdrawals,
	"constitutionalCommittee":  governance.UpdateCommittee,
	"constitution":             governance.NewConstitution,
	"noConfidence":             governance.NoConfidenceAction,
	"information":              governance.InfoAction,
}

// paramNames maps the parameters of an update to the names cardano-cli prints
// (the names SPO-24c-OUT-005 matches its groups on); security marks the
// security group of CIP-1694, as in the node adapter.
var paramNames = map[string]struct {
	name     string
	security bool
}{
	"minFeeCoefficient":                      {"txFeePerByte", true},
	"minFeeConstant":                         {"txFeeFixed", true},
	"minFeeReferenceScripts":                 {"minFeeRefScriptCostPerByte", true},
	"minUtxoDepositCoefficient":              {"utxoCostPerByte", true},
	"minUtxoDepositConstant":                 {"utxoCostPerByte", true},
	"maxBlockBodySize":                       {"maxBlockBodySize", true},
	"maxBlockHeaderSize":                     {"maxBlockHeaderSize", true},
	"maxTransactionSize":                     {"maxTxSize", true},
	"maxValueSize":                           {"maxValueSize", true},
	"maxExecutionUnitsPerBlock":              {"maxBlockExecutionUnits", true},
	"governanceActionDeposit":                {"govActionDeposit", true},
	"stakeCredentialDeposit":                 {"stakeAddressDeposit", false},
	"stakePoolDeposit":                       {"stakePoolDeposit", false},
	"stakePoolRetirementEpochBound":          {"poolRetireMaxEpoch", false},
	"stakePoolPledgeInfluence":               {"poolPledgeInfluence", false},
	"minStakePoolCost":                       {"minPoolCost", false},
	"desiredNumberOfStakePools":              {"stakePoolTargetNum", false},
	"monetaryExpansion":                      {"monetaryExpansion", false},
	"treasuryExpansion":                      {"treasuryCut", false},
	"collateralPercentage":                   {"collateralPercentage", false},
	"maxCollateralInputs":                    {"maxCollateralInputs", false},
	"plutusCostModels":                       {"costModels", false},
	"scriptExecutionPrices":                  {"executionUnitPrices", false},
	"maxExecutionUnitsPerTransaction":        {"maxTxExecutionUnits", false},
	"stakePoolVotingThresholds":              {"poolVotingThresholds", false},
	"constitutionalCommitteeMinSize":         {"committeeMinSize", false},
	"constitutionalCommitteeMaxTermLength":   {"committeeMaxTermLength", false},
	"governanceActionLifetime":               {"govActionLifetime", false},
	"delegateRepresentativeVotingThresholds": {"dRepVotingThresholds", false},
	"delegateRepresentativeDeposit":          {"dRepDeposit", false},
	"delegateRepresentativeMaxIdleTime":      {"dRepActivity", false},
	"version":                                {"protocolVersion", false},
}

type proposalRow struct {
	Proposal txRef    `json:"proposal"`
	Deposit  *adaOnly `json:"deposit"`
	Return   string   `json:"returnAccount"`
	Metadata *anchor  `json:"metadata"`
	Action   struct {
		Type       string                     `json:"type"`
		Parameters map[string]json.RawMessage `json:"parameters"`
	} `json:"action"`
	Since struct {
		Epoch *uintVal `json:"epoch"`
	} `json:"since"`
	Until struct {
		Epoch *uintVal `json:"epoch"`
	} `json:"until"`
	Votes []struct {
		Issuer struct {
			Role string `json:"role"`
			ID   string `json:"id"`
			From string `json:"from"`
		} `json:"issuer"`
		Vote string `json:"vote"`
	} `json:"votes"`
}

// epochStart: Ogmios answers about the proposals from the ledger's snapshot of the
// last epoch boundary, and does not say so (SPO-Xchain-INV-746).
const epochStart = "Ogmios lists the actions and votes of the start of the epoch"

// GovActions implements governanceport.GovActionReader: the open proposals of
// queryLedgerState/governanceProposals, or the one named by id. The filter is
// applied here. One proposal that does not decode makes the whole answer Unknown.
//
// The list, and the votes in it, are those of the start of the epoch: the node's
// query behind it answers from the snapshot of the last epoch boundary (a real
// Ogmios 7.0.0 shows an action one epoch after it was submitted). So an id it
// lacks is Unknown, not absent.
func (c *Client) GovActions(ctx context.Context, id *governance.ActionID) (chain.Reading[[]governance.ActionState], error) {
	var rows []proposalRow
	if err := c.query(ctx, methodProposals, nil, &rows, true); err != nil {
		return unknown[[]governance.ActionState](ctx, err)
	}
	if rows == nil {
		return chain.Unknown[[]governance.ActionState]("ogmios " + methodProposals + ": the answer is null, not a list"), nil
	}
	out := []governance.ActionState{}
	for i, r := range rows {
		a, err := r.state()
		if err != nil {
			return chain.Unknown[[]governance.ActionState](fmt.Sprintf("ogmios %s: proposal %d: %v", methodProposals, i, err)), nil
		}
		if id == nil || a.ID == *id {
			out = append(out, a)
		}
	}
	if id != nil && len(out) == 0 {
		return chain.Unknown[[]governance.ActionState]("Ogmios does not list the action; its list is of the start of the epoch, " +
			"so an action submitted since is not in it (try again after the next epoch boundary, or ask a node)"), nil
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i].ID.TxID, out[j].ID.TxID; a != b {
			return string(a[:]) < string(b[:])
		}
		return out[i].ID.Index < out[j].ID.Index
	})
	return chain.Value(out).Limited(epochStart), nil
}

func (r proposalRow) state() (governance.ActionState, error) {
	var a governance.ActionState
	ref, err := r.Proposal.outRef()
	if err != nil {
		return a, err
	}
	var ok bool
	a.ID = governance.ActionID{TxID: ref.TxID, Index: ref.Index}
	if a.Kind, ok = actionKinds[r.Action.Type]; !ok {
		return a, fmt.Errorf("unknown action type %q", prefix([]byte(r.Action.Type)))
	}
	if r.Since.Epoch == nil || r.Until.Epoch == nil {
		return a, errors.New("no since or until epoch")
	}
	a.ProposedIn, a.ExpiresAfter = uint64(*r.Since.Epoch), uint64(*r.Until.Epoch)
	if a.Anchor, err = r.Metadata.domain(); err != nil {
		return a, err
	}
	if a.Deposit, ok = r.Deposit.get(); !ok {
		return a, errors.New("no deposit")
	}
	if a.DepositReturn, _, err = stakeCredential(r.Return); err != nil {
		return a, fmt.Errorf("returnAccount: %w", err)
	}
	if a.Kind == governance.ParameterChange {
		if len(r.Action.Parameters) == 0 {
			return a, errors.New("a parameter update without parameters")
		}
		sec, known := false, true
		for k := range r.Action.Parameters {
			p, ok := paramNames[k]
			if !ok {
				known = false
				continue
			}
			a.ParamNames = append(a.ParamNames, p.name)
			sec = sec || p.security
		}
		sort.Strings(a.ParamNames)
		a.ParamNames = slices.Compact(a.ParamNames)
		a.Security = chain.Value(sec)
		if !known {
			a.Security = chain.Unknown[bool]("the update has a parameter this adapter has no name for")
		}
	}
	if r.Votes == nil {
		return a, errors.New("no votes list")
	}
	a.Votes = make(map[governance.Voter]governance.Decision, len(r.Votes))
	for _, v := range r.Votes {
		var voter governance.Voter
		switch v.Issuer.Role {
		case "delegateRepresentative", "constitutionalCommittee":
			voter.Role = governance.RoleDRep
			if v.Issuer.Role == "constitutionalCommittee" {
				voter.Role = governance.RoleCommitteeHot
			}
			voter.Cred, err = credential(v.Issuer.ID, v.Issuer.From)
		case "stakePoolOperator":
			var p chain.PoolID
			p, err = poolID(v.Issuer.ID)
			voter.Role, voter.Cred = governance.RolePool, governance.Credential{Hash: [28]byte(p)}
		default:
			err = fmt.Errorf("unknown voter role %q", prefix([]byte(v.Issuer.Role)))
		}
		if err != nil {
			return a, fmt.Errorf("a vote: %w", err)
		}
		d, ok := map[string]governance.Decision{"yes": governance.Yes, "no": governance.No, "abstain": governance.Abstain}[v.Vote]
		if _, dup := a.Votes[voter]; !ok || dup {
			return a, fmt.Errorf("a vote %q is unknown, or its voter is listed twice", prefix([]byte(v.Vote)))
		}
		a.Votes[voter] = d
	}
	return a, nil
}
