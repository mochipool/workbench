package cli

import (
	"context"
	"fmt"
	"github.com/mochipool/workbench/spo/internal/ports"
	"io"
	"strconv"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/registry"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/tokenmeta"
	"github.com/mochipool/workbench/spo/internal/domain/transfer"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports/assetport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// Ticker and decimals of tokens where money is confirmed. The policy id, the
// asset name and the raw quantity are printed by the caller and are the truth;
// what is added here is what the token registry says, marked as that.

type tokenSourceKey struct{}

type tokenSource struct {
	registry assetport.TokenRegistryReader
	// why is why there is no registry.
	why string
}

// withTokenSource puts the command's token registry, or why it has none, in
// the context that reaches its confirmation.
func withTokenSource(ctx context.Context, env *Env) context.Context {
	return context.WithValue(ctx, tokenSourceKey{}, tokenSource{env.Registry, env.Reason(CapTokenRegistry)})
}

// tokenClaims is what one confirmation knows of its tokens. A nil one adds
// nothing.
type tokenClaims struct {
	host, why string
	d         registry.Described
}

// claimsFor asks the registry about the assets; nil when there are none.
//
// spec: SPO-Xtokens-OUT-503
func claimsFor(ctx context.Context, ids []chain.AssetID) *tokenClaims {
	if len(ids) == 0 {
		return nil
	}
	src, _ := ctx.Value(tokenSourceKey{}).(tokenSource)
	c := &tokenClaims{why: src.why}
	if isNil(src.registry) {
		if c.why == "" {
			c.why = "this command has no token registry"
		}
		return c
	}
	c.host = plainText(src.registry.Registry(), 80)
	c.d = registry.DescribeTokens{Registry: src.registry}.Run(ctx, ids)
	return c
}

// claimOf is the first of a print function's optional claims.
func claimOf(c []*tokenClaims) *tokenClaims {
	if len(c) == 0 {
		return nil
	}
	return c[0]
}

// line is what the registry says of one asset and quantity, "" for nothing.
//
// spec: SPO-Xtokens-SEC-500, SPO-Xtokens-SEC-501
func (c *tokenClaims) line(id chain.AssetID, quantity uint64, negative bool) string {
	if c == nil || c.host == "" {
		return ""
	}
	t := c.d.Of(id)
	switch t.State {
	case registry.TokenUnknown:
		return "the token registry has no entry for it: raw units only"
	case registry.TokenRefused:
		return "the token registry's answer is unusable or does not verify, and is not used: raw units only"
	case registry.TokenClaimed:
	default:
		return ""
	}
	cl := t.Claim
	s := "says the registry:"
	if cl.Ticker.LikeADA || cl.Name.LikeADA {
		s += " !! NOT ADA (a token that names itself like it) !!"
	}
	ticker := labelText(cl.Ticker)
	switch {
	case cl.HasDecimals:
		amount, err := tokenmeta.Scale(quantity, negative, cl.Decimals)
		if err != nil {
			return ""
		}
		s += " " + amount
		if ticker != "" {
			s += " " + ticker
		}
		s += fmt.Sprintf(" (%d decimals)", cl.Decimals)
	case cl.BadDecimals:
		if ticker != "" {
			s += " ticker " + ticker + ";"
		}
		s += fmt.Sprintf(" decimals %d are outside 0..%d and are not used", cl.Decimals, tokenmeta.MaxDecimals)
	default:
		if ticker != "" {
			s += " ticker " + ticker + ";"
		}
		s += " no decimals"
	}
	if n := labelText(cl.Name); n != "" {
		s += ", name " + n
	}
	return s
}

// plain is an amount of a token as a sentence says it: in the unit people use when the
// registry has one, with the policy, because anybody can take a name.
func (c *tokenClaims) plain(id chain.AssetID, quantity uint64, negative bool) string {
	name := "the unnamed token"
	if len(id.Name) > 0 {
		name = "the token " + safeText(string(id.Name))
	}
	amount, tail := strconv.FormatUint(quantity, 10)+" units of ", fmt.Sprintf(" (policy %x)", id.Policy[:])
	if c != nil && c.host != "" {
		if t := c.d.Of(id); t.State == registry.TokenClaimed {
			if t.Claim.Ticker.LikeADA || t.Claim.Name.LikeADA {
				tail += ", which is NOT ADA although it names itself like it"
			}
			if t.Claim.HasDecimals {
				if a, err := tokenmeta.Scale(quantity, false, t.Claim.Decimals); err == nil {
					amount = a + " of "
				}
			}
		}
	}
	return amount + name + tail
}

func labelText(l tokenmeta.Label) string {
	if l.Text == "" {
		return ""
	}
	s := `"` + l.Text
	if l.Cut {
		s += "..."
	}
	s += `"`
	if l.Removed {
		s += " (hidden characters removed)"
	}
	return s
}

// under writes the line of an asset below the line that names it.
func (c *tokenClaims) under(w io.Writer, indent string, id chain.AssetID, quantity uint64, negative bool) {
	if l := c.line(id, quantity, negative); l != "" {
		fmt.Fprintf(w, "%s%s\n", indent, l)
	}
}

// note says once, after the tokens, why there is no registry's word or what
// that word is worth.
func (c *tokenClaims) note() string {
	switch {
	case c == nil:
		return ""
	case c.host == "":
		return "token tickers and decimals were not looked up, amounts are raw units: " + plainText(c.why, 300)
	}
	s := ""
	if c.d.Err != nil {
		s = "the token registry could not be asked, amounts are raw units: " + plainText(c.d.Err.Error(), 200) + ". "
	}
	if c.d.Skipped > 0 {
		s += fmt.Sprintf("%d more tokens were not looked up (at most %d are). ", c.d.Skipped, registry.DescribeMax)
	}
	return s + `"says the registry" is the unverified claim of ` + c.host + ": the policy id and asset name identify a token"
}

func (c *tokenClaims) printNote(w io.Writer) {
	if n := c.note(); n != "" {
		fmt.Fprintf(w, "  tokens       %s\n", n)
	}
}

func assetIDs(outputs []txbuild.Output, mint []txbuild.MintEntry) (ids []chain.AssetID) {
	for _, m := range mint {
		ids = append(ids, m.Asset)
	}
	for _, o := range outputs {
		for _, a := range o.Assets {
			ids = append(ids, a.Asset)
		}
	}
	return ids
}

func summaryClaims(ctx context.Context, s txport.TxSummary) *tokenClaims {
	return claimsFor(ctx, assetIDs(s.Outputs, s.Minted))
}

func magnitude(q int64) (uint64, bool) {
	if q < 0 {
		return uint64(-(q + 1)) + 1, true
	}
	return uint64(q), false
}

func viewClaims(ctx context.Context, v txview.TxView) *tokenClaims {
	var ids []chain.AssetID
	for _, m := range v.Mint {
		ids = append(ids, chain.AssetID{Policy: m.Policy, Name: m.Name})
	}
	for _, o := range v.Outputs {
		for _, a := range o.Assets {
			ids = append(ids, chain.AssetID{Policy: a.Policy, Name: a.Name})
		}
	}
	return claimsFor(ctx, ids)
}

// maxReviewTokenRows bounds the token block of a peer's request.
const maxReviewTokenRows = 32

// printReviewTokens writes the tokens of a transaction with what the registry
// says of them: a queued one (SPO-Xtokens-OUT-504), or the request of a peer.
// It writes nothing for a transaction that moves no token.
func printReviewTokens(ctx context.Context, w io.Writer, rv multisig.Review) {
	v := rv.View
	c := viewClaims(ctx, v)
	if c == nil {
		return
	}
	fmt.Fprintln(w, "Tokens in this transaction (raw units are what is signed)")
	rows, left := 0, 0
	row := func(what string, id chain.AssetID, q uint64, neg bool) {
		if rows == maxReviewTokenRows {
			left++
			return
		}
		rows++
		sign := ""
		if neg {
			sign = "-"
		}
		fmt.Fprintf(w, "  %-8s %s%d %s\n", what, sign, q, assetText(id))
		c.under(w, "           ", id, q, neg)
	}
	for _, m := range v.Mint {
		q, neg := magnitude(m.Quantity)
		what := "mint"
		if neg {
			what = "burn"
		}
		row(what, chain.AssetID{Policy: m.Policy, Name: m.Name}, q, neg)
	}
	for i, o := range v.Outputs {
		for _, a := range o.Assets {
			q, neg := magnitude(a.Quantity)
			row(fmt.Sprintf("out %d", i+1), chain.AssetID{Policy: a.Policy, Name: a.Name}, q, neg)
		}
	}
	if left > 0 {
		fmt.Fprintf(w, "  %d more token rows are not listed here; the outputs above name them\n", left)
	}
	c.printNote(w)
	fmt.Fprintln(w)
}

// printQueuedTokens writes the tokens that a queued transaction moves, decoded
// from the signed transaction itself, before it is submitted.
func printQueuedTokens(ctx context.Context, w io.Writer, store ports.NamedStore, env *Env, t transfer.QueuedEntry, cols int) {
	if env == nil || env.TxViewer == nil {
		return
	}
	raw, err := t.TxBytes()
	if err != nil {
		return // the summary's fee line says why it is not decoded
	}
	body, err := env.TxViewer.BodyOf(raw)
	if err != nil {
		return
	}
	v, err := env.TxViewer.View(body)
	if err != nil {
		return
	}
	printReviewTokens(ctx, w, multisig.Review{View: v})
	names := loadNames(ctx, store, env)
	names.describe(ctx, v, shown(t.FromName), func(o txview.ViewOutput) bool { return t.FromAddr != "" && o.Address == t.FromAddr }).print(w, cols)
}
