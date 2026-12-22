package chainport

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// DRepStateReader reads a DRep's registration. None means the DRep is not
// registered; Unknown means the provider did not say. The Koios and node
// adapters do not implement it yet.
type DRepStateReader interface {
	ChainSource
	DRepState(ctx context.Context, id chain.DRepID) (chain.Reading[chain.DRepState], error)
}

// PoolStateReader reads a stake pool's registration. None means the pool is
// not registered; Unknown means the provider did not say. A false answer is
// harmful (ADR 0006: pool registration state). The Koios and node adapters
// do not implement it yet.
type PoolStateReader interface {
	ChainSource
	PoolState(ctx context.Context, pool chain.PoolID) (chain.Reading[chain.PoolState], error)
}
