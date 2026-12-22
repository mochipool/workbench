//go:build linux || darwin

package main

import (
	"github.com/mochipool/workbench/spo/internal/adapters/chainguard"
	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// freshenSources wraps each web provider that answers or corroborates a read
// of the "harmful if false" class, as the primary or as the second source, so
// that a stale tip makes its answer Unknown with the reason (a cross-check then
// refuses, or goes on only with --single-source; a primary read then needs
// --allow-unverified where that exists). A node has the sync gate instead.
func freshenSources(env *cli.Env, clock ports.Clock) {
	fresh := func(v any) *chainguard.Freshness {
		t, ok := v.(chainport.TipTimeReader)
		if !ok {
			return nil
		}
		return chainguard.NewFreshness(t, clock)
	}
	if f := fresh(env.CrossCheck); f != nil {
		env.CrossCheck = f.Rewards(env.CrossCheck)
	}
	if f := fresh(env.PoolCross); f != nil {
		env.PoolCross = f.Pools(env.PoolCross)
	}
	if f := fresh(env.DRepCross); f != nil {
		env.DRepCross = f.DReps(env.DRepCross)
	}
	if f := fresh(env.OpCertCross); f != nil {
		env.OpCertCross = f.Counters(env.OpCertCross)
	}
	if f := fresh(env.PoolInfoCross); f != nil {
		env.PoolInfoCross = f.PoolInfos(env.PoolInfoCross)
	}
	// The primary readers: one freshness per provider object, so the tip is
	// asked once however many reads it answers.
	if env.Rewards != nil {
		if f := fresh(env.Rewards); f != nil {
			env.Rewards = f.Rewards(env.Rewards)
		}
	}
	if env.Pools != nil {
		if f := fresh(env.Pools); f != nil {
			env.Pools = f.Pools(env.Pools)
		}
	}
	if env.DReps != nil {
		if f := fresh(env.DReps); f != nil {
			env.DReps = f.DReps(env.DReps)
		}
	}
	if env.OpCertCounters != nil {
		if f := fresh(env.OpCertCounters); f != nil {
			env.OpCertCounters = f.Counters(env.OpCertCounters)
		}
	}
	if env.PoolInfos != nil {
		if f := fresh(env.PoolInfos); f != nil {
			env.PoolInfos = f.PoolInfos(env.PoolInfos)
		}
	}
}
