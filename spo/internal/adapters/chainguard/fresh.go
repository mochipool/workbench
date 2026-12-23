package chainguard

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// MaxWebTipAge is how old the tip of a web provider may be, against the local
// clock, for its answers to count in a cross-check. A web provider serves a
// database that can fall behind or stop; a second source whose chain is hours
// old would "agree" with a stale first one. Blocks come every 20 seconds on
// average, so ten minutes is a long time without one.
const MaxWebTipAge = chain.TipFreshnessWindow

// Freshness asks a web provider for the time of its tip once and judges it against
// the clock.
type Freshness struct {
	src   chainport.TipTimeReader
	clock ports.Clock

	mu   sync.Mutex
	done bool
	why  string // empty: fresh
}

// NewFreshness is the freshness of one provider, for one command.
func NewFreshness(src chainport.TipTimeReader, clock ports.Clock) *Freshness {
	return &Freshness{src: src, clock: clock}
}

// Stale returns "" when the provider's tip is recent, otherwise the reason its
// answers must not be used as a second source.
func (f *Freshness) Stale(ctx context.Context) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.done {
		return f.why
	}
	t, err := f.src.TipTime(ctx)
	switch {
	case err != nil:
		if ctx.Err() != nil {
			return "cancelled" // not remembered
		}
		f.why = fmt.Sprintf("%s: its tip time cannot be read (%v), so how stale its chain is is unknown", f.src.Source(), err)
	case f.clock.Now().Sub(t) > MaxWebTipAge:
		f.why = fmt.Sprintf("%s: its tip is %s old (tip time %s, this machine's clock says %s; the limit is %s), so its answers may be stale; this machine's clock may be wrong too, so check it",
			f.src.Source(), f.clock.Now().Sub(t).Round(time.Second), t.UTC().Format(time.RFC3339), f.clock.Now().UTC().Format(time.RFC3339), MaxWebTipAge)
	case t.Sub(f.clock.Now()) > MaxWebTipAge:
		f.why = fmt.Sprintf("%s: its tip time %s is %s in the future of this machine's clock (%s); this machine's clock may be wrong",
			f.src.Source(), t.UTC().Format(time.RFC3339), t.Sub(f.clock.Now()).Round(time.Second), f.clock.Now().UTC().Format(time.RFC3339))
	}
	f.done = true
	return f.why
}

type freshRewards struct {
	chainport.RewardAccountReader
	f *Freshness
}

func (r freshRewards) RewardAccount(ctx context.Context, s chain.StakeAddress) (chain.Reading[chain.RewardAccount], error) {
	if why := r.f.Stale(ctx); why != "" {
		return chain.Unknown[chain.RewardAccount](why), nil
	}
	return r.RewardAccountReader.RewardAccount(ctx, s)
}

type freshPools struct {
	chainport.PoolStateReader
	f *Freshness
}

func (r freshPools) PoolState(ctx context.Context, p chain.PoolID) (chain.Reading[chain.PoolState], error) {
	if why := r.f.Stale(ctx); why != "" {
		return chain.Unknown[chain.PoolState](why), nil
	}
	return r.PoolStateReader.PoolState(ctx, p)
}

type freshDReps struct {
	chainport.DRepStateReader
	f *Freshness
}

func (r freshDReps) DRepState(ctx context.Context, id chain.DRepID) (chain.Reading[chain.DRepState], error) {
	if why := r.f.Stale(ctx); why != "" {
		return chain.Unknown[chain.DRepState](why), nil
	}
	return r.DRepStateReader.DRepState(ctx, id)
}

type freshCounters struct {
	chainport.OpCertCounterReader
	f *Freshness
}

func (r freshCounters) OpCertCounter(ctx context.Context, p chain.PoolID) (chain.Reading[uint64], error) {
	if why := r.f.Stale(ctx); why != "" {
		return chain.Unknown[uint64](why), nil
	}
	return r.OpCertCounterReader.OpCertCounter(ctx, p)
}

// OpCertCounterEnforced passes on what the wrapped reader's number means.
func (r freshCounters) OpCertCounterEnforced() bool {
	e, ok := r.OpCertCounterReader.(chainport.OpCertCounterEnforcer)
	return ok && e.OpCertCounterEnforced()
}

type freshInfos struct {
	chainport.PoolInfoReader
	f *Freshness
}

func (r freshInfos) PoolInfo(ctx context.Context, p chain.PoolID) (chain.Reading[chain.PoolInfo], error) {
	if why := r.f.Stale(ctx); why != "" {
		return chain.Unknown[chain.PoolInfo](why), nil
	}
	return r.PoolInfoReader.PoolInfo(ctx, p)
}

// Rewards is r while f is fresh: a stale reward account reads as Unknown, with the reason.
func (f *Freshness) Rewards(r chainport.RewardAccountReader) chainport.RewardAccountReader {
	return freshRewards{r, f}
}

// Pools is r while f is fresh: a stale pool state reads as Unknown, with the reason.
func (f *Freshness) Pools(r chainport.PoolStateReader) chainport.PoolStateReader {
	return freshPools{r, f}
}

// DReps is r while f is fresh: a stale DRep state reads as Unknown, with the reason.
func (f *Freshness) DReps(r chainport.DRepStateReader) chainport.DRepStateReader {
	return freshDReps{r, f}
}

// Counters is r while f is fresh: a stale operational certificate counter reads as Unknown, with the reason.
func (f *Freshness) Counters(r chainport.OpCertCounterReader) chainport.OpCertCounterReader {
	return freshCounters{r, f}
}

// PoolInfos is r while f is fresh: a stale pool registration reads as Unknown, with the reason.
func (f *Freshness) PoolInfos(r chainport.PoolInfoReader) chainport.PoolInfoReader {
	return freshInfos{r, f}
}
