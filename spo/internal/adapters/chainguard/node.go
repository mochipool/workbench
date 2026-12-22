// Package chainguard puts the rules of ADR 0006 between a chain provider and who
// reads from it: a node that is not synced gives no state, and a web provider whose
// tip is old corroborates nothing. It wraps readers and connects to nothing.
package chainguard

import (
	"context"
	"fmt"
	"sync"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/governanceport"
)

// Node is a client of a node: everything it can be asked for.
type Node interface {
	chainport.TipReader
	chainport.SyncChecker
	chainport.ProtocolParametersReader
	chainport.TxSubmitter
	chainport.GenesisReader
	governanceport.EpochReader
	chainport.UtxoReader
	chainport.UtxoResolver
	chainport.RewardAccountReader
	chainport.OpCertCounterReader
	chainport.OpCertCounterEnforcer
	chainport.PoolStateReader
	chainport.PoolInfoReader
	chainport.DRepStateReader
	governanceport.GovActionReader
	governanceport.CommitteeStateReader
	governanceport.ConstitutionReader
	governanceport.LastEnactedReader
	governanceport.StakeDistributionReader
}

// syncGate makes the node's state reads refuse an unsynced node, as every
// transaction and query script of upstream's online mode does (SPO-Ptx-MODE-002:
// "refuses unless the node reports fully synced"). The gate asks the node's
// own sync check (the Sync capability) once per command; a synced answer is
// remembered, a refusal is not.
type syncGate struct {
	sync chainport.SyncChecker
	mu   sync.Mutex
	ok   bool
}

func (g *syncGate) check(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ok {
		return nil
	}
	ok, err := g.sync.Synced(ctx)
	if err != nil {
		return fmt.Errorf("the sync state from %s: %w", g.sync.Source(), err)
	}
	if !ok {
		return fmt.Errorf("%w: %s", chainport.ErrNotSynced, g.sync.Source())
	}
	g.ok = true
	return nil
}

// GatedNode is the node client whose state reads (UTxOs, accounts, pools,
// DReps, the opcert counter, governance state) first pass the sync gate. The
// tip, the sync check itself, the parameters, the genesis and the submission
// are not gated: they are not state a decision rests on, or they are the check.
//
// The node is a named field, not an embedded one: an embedded one would
// promote every reader it has, so a method the gate forgot would be reachable
// through the field's interface, or through a type assertion on it. Only the
// methods written below exist on the type.
type GatedNode struct {
	c    Node
	gate *syncGate
}

// Gate is n behind a sync gate of its own.
func Gate(n Node) GatedNode { return GatedNode{c: n, gate: &syncGate{sync: n}} }

func (g GatedNode) Source() chain.Source { return g.c.Source() }

// OpCertCounterEnforced says the counter is the node's (chainport.OpCertCounterEnforcer).
func (g GatedNode) OpCertCounterEnforced() bool { return g.c.OpCertCounterEnforced() }

// Epoch is the current epoch number: like the tip, not state a decision rests on.
func (g GatedNode) Epoch(ctx context.Context) (uint64, error) { return g.c.Epoch(ctx) }

// The narrow views of the ungated reads. Each exposes the methods of one port
// and nothing else, by composition, so the field that holds it cannot be
// asserted to a state reader and read around the gate.
type (
	nodeTip     struct{ c Node }
	nodeSync    struct{ c Node }
	nodeParams  struct{ c Node }
	nodeSubmit  struct{ c Node }
	nodeGenesis struct{ c Node }
)

// Tip, Sync, Params, Submitter and Genesis are the ungated views of n.
func Tip(n Node) chainport.TipReader                   { return nodeTip{n} }
func Sync(n Node) chainport.SyncChecker                { return nodeSync{n} }
func Params(n Node) chainport.ProtocolParametersReader { return nodeParams{n} }
func Submitter(n Node) chainport.TxSubmitter           { return nodeSubmit{n} }
func Genesis(n Node) chainport.GenesisReader           { return nodeGenesis{n} }

func (v nodeTip) Source() chain.Source                       { return v.c.Source() }
func (v nodeTip) Tip(ctx context.Context) (chain.Tip, error) { return v.c.Tip(ctx) }
func (v nodeSync) Source() chain.Source                      { return v.c.Source() }
func (v nodeSync) Synced(ctx context.Context) (bool, error)  { return v.c.Synced(ctx) }
func (v nodeParams) Source() chain.Source                    { return v.c.Source() }
func (v nodeParams) ProtocolParameters(ctx context.Context) (chain.ProtocolParameters, error) {
	return v.c.ProtocolParameters(ctx)
}
func (v nodeSubmit) Source() chain.Source { return v.c.Source() }
func (v nodeSubmit) Submit(ctx context.Context, tx []byte) (chain.TxID, error) {
	return v.c.Submit(ctx, tx)
}
func (v nodeGenesis) Genesis(ctx context.Context) (chain.Genesis, error) { return v.c.Genesis(ctx) }

func (g GatedNode) Utxos(ctx context.Context, a chain.Address) ([]chain.Utxo, error) {
	if err := g.gate.check(ctx); err != nil {
		return nil, err
	}
	return g.c.Utxos(ctx, a)
}

func (g GatedNode) ResolveUtxos(ctx context.Context, refs []chain.OutRef) (map[chain.OutRef]chain.Reading[chain.ResolvedUtxo], error) {
	if err := g.gate.check(ctx); err != nil {
		return nil, err
	}
	return g.c.ResolveUtxos(ctx, refs)
}

func (g GatedNode) RewardAccount(ctx context.Context, s chain.StakeAddress) (chain.Reading[chain.RewardAccount], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[chain.RewardAccount]{}, err
	}
	return g.c.RewardAccount(ctx, s)
}

func (g GatedNode) OpCertCounter(ctx context.Context, p chain.PoolID) (chain.Reading[uint64], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[uint64]{}, err
	}
	return g.c.OpCertCounter(ctx, p)
}

func (g GatedNode) PoolState(ctx context.Context, p chain.PoolID) (chain.Reading[chain.PoolState], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[chain.PoolState]{}, err
	}
	return g.c.PoolState(ctx, p)
}

func (g GatedNode) PoolInfo(ctx context.Context, p chain.PoolID) (chain.Reading[chain.PoolInfo], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[chain.PoolInfo]{}, err
	}
	return g.c.PoolInfo(ctx, p)
}

func (g GatedNode) DRepState(ctx context.Context, id chain.DRepID) (chain.Reading[chain.DRepState], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[chain.DRepState]{}, err
	}
	return g.c.DRepState(ctx, id)
}

func (g GatedNode) GovActions(ctx context.Context, id *governance.ActionID) (chain.Reading[[]governance.ActionState], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[[]governance.ActionState]{}, err
	}
	return g.c.GovActions(ctx, id)
}

func (g GatedNode) CommitteeMember(ctx context.Context, cold governance.Credential) (chain.Reading[governance.CommitteeMember], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[governance.CommitteeMember]{}, err
	}
	return g.c.CommitteeMember(ctx, cold)
}

func (g GatedNode) CommitteeMemberByHot(ctx context.Context, hot governance.Credential) (chain.Reading[governance.CommitteeMember], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[governance.CommitteeMember]{}, err
	}
	return g.c.CommitteeMemberByHot(ctx, hot)
}

func (g GatedNode) Constitution(ctx context.Context) (chain.Reading[governance.Constitution], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[governance.Constitution]{}, err
	}
	return g.c.Constitution(ctx)
}

func (g GatedNode) LastEnacted(ctx context.Context, p governance.Purpose) (chain.Reading[governance.ActionID], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[governance.ActionID]{}, err
	}
	return g.c.LastEnacted(ctx, p)
}

func (g GatedNode) DRepDistribution(ctx context.Context) (chain.Reading[governance.DRepDistribution], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[governance.DRepDistribution]{}, err
	}
	return g.c.DRepDistribution(ctx)
}

func (g GatedNode) PoolDistribution(ctx context.Context) (chain.Reading[[]governance.PoolStake], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[[]governance.PoolStake]{}, err
	}
	return g.c.PoolDistribution(ctx)
}

func (g GatedNode) CommitteeComposition(ctx context.Context) (chain.Reading[governance.CommitteeComposition], error) {
	if err := g.gate.check(ctx); err != nil {
		return chain.Reading[governance.CommitteeComposition]{}, err
	}
	return g.c.CommitteeComposition(ctx)
}
