package registry

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/tokenmeta"
	"github.com/mochipool/workbench/spo/internal/ports/assetport"
)

// Limits of the lookups of one confirmation: the operator waits for them, and
// a transaction a peer chose may name any number of tokens.
const (
	DescribeBudget = 5 * time.Second
	DescribeMax    = 32
)

// TokenState is how the lookup of one token ended.
type TokenState int

// The states. The zero value is a token that was not asked for.
const (
	TokenNotAsked TokenState = iota
	TokenClaimed
	TokenUnknown
	// TokenRefused: the answer is not a usable entry, or does not verify.
	TokenRefused
)

// Token is what the registry says of one asset.
type Token struct {
	State TokenState
	Claim tokenmeta.Claim
}

// Described is the answer to DescribeTokens. Tokens holds what was learned;
// an asset that is not in it was not asked for.
type Described struct {
	Tokens map[string]Token
	// Err is why the registry could not be asked: it ends the lookups.
	Err error
	// Skipped counts the assets past DescribeMax.
	Skipped int
}

// Of is the token of an asset.
func (d Described) Of(id chain.AssetID) Token { return d.Tokens[subjectOf(id)] }

func subjectOf(id chain.AssetID) string {
	return hex.EncodeToString(id.Policy[:]) + hex.EncodeToString(id.Name)
}

// DescribeTokens asks the registry what to call the assets of a confirmation.
// It never fails: a registry that is down or slow is reported in the answer,
// within Budget for all the assets together.
type DescribeTokens struct {
	Registry assetport.TokenRegistryReader
	// Budget overrides DescribeBudget; zero keeps it.
	Budget time.Duration
}

// Run asks, once per asset.
//
// spec: SPO-Xtokens-INV-502
func (uc DescribeTokens) Run(ctx context.Context, ids []chain.AssetID) Described {
	out := Described{Tokens: map[string]Token{}}
	budget := uc.Budget
	if budget <= 0 {
		budget = DescribeBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	seen := map[string]bool{}
	for _, id := range ids {
		s := subjectOf(id)
		if seen[s] {
			continue
		}
		seen[s] = true
		if len(seen) > DescribeMax {
			out.Skipped++
			continue
		}
		if out.Err != nil {
			continue
		}
		e, err := uc.Registry.TokenMetadata(ctx, s)
		switch {
		case errors.Is(err, assetport.ErrTokenNotFound):
			out.Tokens[s] = Token{State: TokenUnknown}
		case errors.Is(err, assetport.ErrRegistryAnswer):
			out.Tokens[s] = Token{State: TokenRefused}
		case err != nil:
			out.Err = err
		case e.Subject != s || !e.Verify().OK:
			out.Tokens[s] = Token{State: TokenRefused}
		default:
			out.Tokens[s] = Token{State: TokenClaimed, Claim: e.DisplayClaim()}
		}
	}
	return out
}
