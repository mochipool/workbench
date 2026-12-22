package chainport

import (
	"context"
	"time"
)

// ---- reading Calidus registrations ----------------------------------------------------

// CalidusFilter selects registrations: by Calidus public key (hex), Calidus
// id (bech32) or pool id (bech32). All empty lists every registered pool's.
type CalidusFilter struct {
	PubKeyHex string
	IDBech    string
	PoolBech  string
}

// CalidusEntry is one registration as a provider reports it
// (SPO-15-OUT-005).
type CalidusEntry struct {
	BlockTime time.Time // zero when the provider gave none
	PoolBech  string
	IDBech    string
	PubKeyHex string
	Nonce     uint64
	HasNonce  bool
	Epoch     uint64
	HasEpoch  bool
	TxHash    string
}

// CalidusKeyReader reads the Calidus keys registered on chain for registered
// pools, oldest first. No entry is an empty answer, not an error
// (SPO-15-PRE-007 port note); a provider that fails returns an error.
type CalidusKeyReader interface {
	ChainSource
	CalidusKeys(ctx context.Context, f CalidusFilter) ([]CalidusEntry, error)
}
