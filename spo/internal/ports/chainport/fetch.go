package chainport

import "context"

// MetadataFetcher downloads the published pool metadata, or the anchor document of
// a governance record, whose URL may be an ipfs:// one: the adapter knows the
// gateway, and refuses when the operator has none. The adapter limits
// the size it reads (SPO-05c-SEC-005); the use case refuses an answer larger
// than pool.MaxMetadataBytes either way.
type MetadataFetcher interface {
	Fetch(ctx context.Context, url string) ([]byte, error)
}

// TickerAnswer is what a ticker-protection list says about a ticker. The zero
// value says that the ticker is free.
type TickerAnswer struct {
	// Reserved: the list does not say that the ticker is free.
	Reserved bool
	// Pool is the bech32 id of the pool the list names, or empty. It may be the
	// pool that asks.
	Pool string
	// Said is the one line a service answered that is neither "OK" nor a named
	// pool: the service's words, not a finding of spo's.
	Said string
}

// TickerProtectionChecker asks a ticker-protection service, which the operator
// chose, about a ticker. It is given the ticker only: the registration
// protection key is never sent anywhere (hazard H6, SPO-05c-SEC-002). An error
// means there is no usable answer; it never stops a registration.
type TickerProtectionChecker interface {
	// Service names the host that is asked.
	Service() string
	CheckTicker(ctx context.Context, ticker string) (TickerAnswer, error)
}
