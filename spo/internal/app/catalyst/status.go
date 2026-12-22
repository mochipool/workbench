package catalyst

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/catalystport"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// MaxDelegatorDetails is how many delegators of a voting key are asked about
// one by one (SPO-Xcatalyst-OUT-569): each is a request that names another
// stake key.
const MaxDelegatorDetails = 50

// ErrOneSubject: the request does not name exactly one thing to ask about.
var ErrOneSubject = errors.New("name exactly one of a voting key, a stake account or a stored registration")

// QueryVotingPower asks the Catalyst service what it reports about a voting
// key (upstream 09a `query`, SPO-09a-EXT-006), a stake account of the
// workspace or a registration stored in it (SPO-Xcatalyst-EXT-567). It writes
// nothing. The numbers are the service's: none is verified against the chain.
type QueryVotingPower struct {
	Store   ports.NamedStore
	Service catalystport.CatalystReader
	// NetworkID names the stake addresses of delegators (SPO-09a-INV-006).
	NetworkID uint8
}

// StatusRequest names exactly one subject.
type StatusRequest struct {
	VoteKey      string // a voting key reference (SPO-09a-IF-006)
	Stake        string // a stake account of the workspace
	Registration string // NAME or NAME.vote-registration.cbor
}

// Delegator is one stake key the service counts for a voting key.
type Delegator struct {
	PublicKey [32]byte
	Address   string
	// Stake is nil when the service could not say; Err is why.
	Stake *catalystport.CatalystStake
	Err   error
}

// Voter is what the service reports about one voting key.
type Voter struct {
	Key ResolvedKey
	// Data is nil when the service has nothing for the key.
	Data       *catalystport.CatalystVoter
	Delegators []Delegator
	// Unlisted is how many delegators were not asked about.
	Unlisted int
}

// Comparison of a stored registration with what the service holds.
type Comparison int

// The outcomes.
const (
	NotCompared Comparison = iota // no registration asked about, or the service lists no delegations
	SameDelegation
	OtherDelegation
)

// Status is the answer.
type Status struct {
	Service string
	// StakeAddress and Stake are set when a stake key was asked about.
	StakeAddress string
	Stake        *catalystport.CatalystStake
	Voters       []Voter
	// Registration is set for a stored registration: the file, its content and
	// how the service's delegation compares with it.
	Registration *ports.NamedRef
	Nonce        uint64
	Compared     Comparison
}

// Run asks.
func (uc QueryVotingPower) Run(ctx context.Context, req StatusRequest) (res Status, err error) {
	if uc.Store == nil || uc.Service == nil {
		return res, ErrNotConfigured
	}
	res.Service = uc.Service.Service()
	switch {
	case req.VoteKey != "" && req.Stake == "" && req.Registration == "":
		return uc.voteKey(ctx, res, req.VoteKey)
	case req.VoteKey == "" && req.Stake != "" && req.Registration == "":
		sn, err := stakeName(req.Stake)
		if err != nil {
			return res, err
		}
		var pub [32]byte
		err = uc.Store.View(ctx, func(r ports.NamedReader) error {
			ref := ports.NamedRef{Name: sn, Kind: ports.StakingVKey}
			b, err := r.Get(ref)
			if errors.Is(err, ports.ErrNotFound) {
				return fmt.Errorf("%w: %s", ErrMissingFile, ref)
			}
			if err != nil {
				return err
			}
			pub, err = cose.VKeyFromEnvelope(b)
			return err
		})
		if err != nil {
			return res, err
		}
		return uc.stake(ctx, res, pub, nil)
	case req.VoteKey == "" && req.Stake == "" && req.Registration != "":
		return uc.registration(ctx, res, req.Registration)
	}
	return res, ErrOneSubject
}

// registration reads a stored registration and asks about its stake key.
//
// spec: SPO-Xcatalyst-EXT-567, SPO-Xcatalyst-EXT-568
func (uc QueryVotingPower) registration(ctx context.Context, res Status, name string) (Status, error) {
	ref := ports.NamedRef{Name: strings.TrimSuffix(trimDir(name), ".vote-registration.cbor"), Kind: ports.VoteRegistration}
	if err := ref.Validate(); err != nil {
		return res, fmt.Errorf("%w: %q", ErrBadName, name)
	}
	var raw []byte
	if err := uc.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		if raw, err = r.Get(ref); errors.Is(err, ports.ErrNotFound) {
			return fmt.Errorf("%w: %s", ErrMissingFile, ref)
		}
		return err
	}); err != nil {
		return res, err
	}
	reg, err := cose.VerifyCip36(raw)
	if err != nil {
		return res, fmt.Errorf("%s: %w", ref, err)
	}
	res.Registration, res.Nonce = &ref, reg.Nonce
	return uc.stake(ctx, res, reg.StakePub, reg.Delegations)
}

// stake asks about a stake key, then about the voting keys it is delegated to:
// the service's, and those of the registration (local) when one is given.
func (uc QueryVotingPower) stake(ctx context.Context, res Status, pub [32]byte, local []cose.Delegation) (Status, error) {
	var err error
	if res.StakeAddress, err = uc.stakeAddress(pub); err != nil {
		return res, err
	}
	got, err := uc.Service.CatalystStake(ctx, pub)
	switch {
	case errors.Is(err, catalystport.ErrCatalystNoData) && local != nil:
	case err != nil:
		return res, err
	default:
		res.Stake = &got
	}
	var keys []ResolvedKey
	add := func(k [32]byte, weight uint64, source string) {
		if !slices.ContainsFunc(keys, func(x ResolvedKey) bool { return x.PublicKey == k }) {
			keys = append(keys, ResolvedKey{PublicKey: k, Weight: weight, Source: source})
		}
	}
	for _, d := range local {
		add(d.VotePub, d.Weight, "registration")
	}
	if res.Stake != nil {
		for _, d := range res.Stake.Delegations {
			add(d.VotingKey, d.Weight, "service")
		}
		if local != nil && res.Stake.Delegations != nil {
			res.Compared = compare(local, res.Stake.Delegations)
		}
	}
	// The voting power of each key, without its other delegators: asking about
	// them would tell the service more than was asked for.
	for _, k := range keys[:min(len(keys), MaxDelegatorDetails)] {
		v := Voter{Key: k}
		data, err := uc.Service.CatalystVoter(ctx, k.PublicKey)
		switch {
		case errors.Is(err, catalystport.ErrCatalystNoData):
		case err != nil:
			return res, err
		default:
			v.Data = &data
		}
		res.Voters = append(res.Voters, v)
	}
	return res, nil
}

func (uc QueryVotingPower) voteKey(ctx context.Context, res Status, ref string) (Status, error) {
	var k ResolvedKey
	if err := uc.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		k, err = resolveVotingKey(r, DelegationWord{Ref: ref})
		return err
	}); err != nil {
		return res, err
	}
	data, err := uc.Service.CatalystVoter(ctx, k.PublicKey)
	if err != nil {
		return res, err
	}
	v := Voter{Key: k, Data: &data}
	n := min(len(data.Delegators), MaxDelegatorDetails)
	v.Unlisted = len(data.Delegators) - n
	for _, pub := range data.Delegators[:n] {
		d := Delegator{PublicKey: pub}
		if d.Address, err = uc.stakeAddress(pub); err != nil {
			return res, err
		}
		// A failure for one delegator does not stop the others (SPO-09a-OUT-008).
		if s, err := uc.Service.CatalystStake(ctx, pub); err != nil {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			d.Err = err
		} else {
			d.Stake = &s
		}
		v.Delegators = append(v.Delegators, d)
	}
	res.Voters = []Voter{v}
	return res, nil
}

// stakeAddress is SPO-09a-INV-006.
func (uc QueryVotingPower) stakeAddress(pub [32]byte) (string, error) {
	h, err := identity.KeyHashOf(pub[:])
	if err != nil {
		return "", err
	}
	header, hrp := byte(0xe0), "stake_test"
	if uc.NetworkID == chainport.NetworkMainnet {
		header, hrp = 0xe1, "stake"
	}
	return chain.Bech32Encode(hrp, append([]byte{header}, h.Hash()...))
}

// compare is equality of the two lists of (voting key, weight), order aside.
func compare(local []cose.Delegation, got []catalystport.CatalystDelegation) Comparison {
	line := func(k [32]byte, w uint64) string { return fmt.Sprintf("%x %d", k, w) }
	var a, b []string
	for _, d := range local {
		a = append(a, line(d.VotePub, d.Weight))
	}
	for _, d := range got {
		b = append(b, line(d.VotingKey, d.Weight))
	}
	slices.Sort(a)
	slices.Sort(b)
	if slices.Equal(a, b) {
		return SameDelegation
	}
	return OtherDelegation
}
