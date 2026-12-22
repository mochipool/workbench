package catalystport

import (
	"context"
	"errors"
	"time"
)

// What the Catalyst service says about a registration (upstream 09a `query`,
// spec/extensions/Xcatalyst.md). The service is a third party and the only
// source of these numbers: it computes them from a snapshot of the chain by
// its own rules, and nothing here is verified against the chain.

var (
	// ErrCatalystNoData: the service has nothing for the key it was asked about.
	ErrCatalystNoData = errors.New("the Catalyst service reports no data for this key (yet)")
	// ErrCatalystAnswer: the service answered, but not with an answer this
	// program reads.
	ErrCatalystAnswer = errors.New("the Catalyst service's answer is not usable")
)

// CatalystSnapshot is what the service states about the age of an answer.
type CatalystSnapshot struct {
	// AsAt is the time of the snapshot the answer is from; zero when the
	// service states none.
	AsAt time.Time
	// LastUpdated is when the service last updated the entry.
	LastUpdated time.Time
	// Final is whether the service calls the snapshot final.
	Final bool
}

// CatalystVoter is the service's answer about a voting key.
type CatalystVoter struct {
	CatalystSnapshot
	// VotingPower is in lovelace.
	VotingPower uint64
	// Group is the voting group, "" when the service states none; plain text.
	Group string
	// Delegators are the stake verification keys the service counts for it.
	Delegators [][32]byte
}

// CatalystDelegation is one voting key a stake key is delegated to.
type CatalystDelegation struct {
	VotingKey [32]byte
	Weight    uint64
	// Value is the lovelace the service counts for this key, when HasValue.
	Value    uint64
	HasValue bool
	Group    string
}

// CatalystStake is the service's answer about a stake key.
type CatalystStake struct {
	CatalystSnapshot
	// RewardAddress is the service's text, plain and bounded.
	RewardAddress string
	// RawPower is the stake counted, in lovelace.
	RawPower uint64
	// Delegations is nil when the service lists none.
	Delegations []CatalystDelegation
}

// CatalystReader asks the Catalyst service. Every call tells the service which
// key the caller is interested in.
type CatalystReader interface {
	// Service names the service's root, for the operator.
	Service() string
	CatalystVoter(ctx context.Context, votingKey [32]byte) (CatalystVoter, error)
	CatalystStake(ctx context.Context, stakeKey [32]byte) (CatalystStake, error)
}
