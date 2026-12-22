package registry

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/tokenmeta"
	"github.com/mochipool/workbench/spo/internal/ports/assetport"
)

type stubRegistry struct {
	asked int
	f     func(ctx context.Context, subject string) (tokenmeta.Entry, error)
}

func (*stubRegistry) Registry() string { return "stub" }
func (s *stubRegistry) TokenMetadata(ctx context.Context, subject string) (tokenmeta.Entry, error) {
	s.asked++
	return s.f(ctx, subject)
}

func tokens(n int) (ids []chain.AssetID) {
	for i := range n {
		ids = append(ids, chain.AssetID{Name: []byte{byte(i)}})
	}
	return ids
}

// spec: SPO-Xtokens-INV-502, SPO-Xtokens-SEC-501
func TestDescribeTokensNeverFails(t *testing.T) {
	run := func(n int, budget time.Duration, f func(context.Context, string) (tokenmeta.Entry, error)) (*stubRegistry, Described) {
		s := &stubRegistry{f: f}
		return s, DescribeTokens{Registry: s, Budget: budget}.Run(context.Background(), append(tokens(n), tokens(1)...))
	}
	// Down: the first failure ends the lookups.
	s, d := run(5, 0, func(context.Context, string) (tokenmeta.Entry, error) {
		return tokenmeta.Entry{}, errors.New("connection refused")
	})
	if s.asked != 1 || d.Err == nil || d.Of(tokens(1)[0]).State != TokenNotAsked {
		t.Errorf("down: asked %d, %+v", s.asked, d)
	}
	// Slow: the budget ends it.
	start := time.Now()
	_, d = run(3, 20*time.Millisecond, func(ctx context.Context, _ string) (tokenmeta.Entry, error) {
		<-ctx.Done()
		return tokenmeta.Entry{}, ctx.Err()
	})
	if d.Err == nil || time.Since(start) > time.Second {
		t.Errorf("slow: %v %v", d.Err, time.Since(start))
	}
	// Bounded, once per asset.
	s, d = run(DescribeMax+7, 0, func(context.Context, string) (tokenmeta.Entry, error) {
		return tokenmeta.Entry{}, assetport.ErrTokenNotFound
	})
	if s.asked != DescribeMax || d.Skipped != 7 || d.Of(tokens(1)[0]).State != TokenUnknown {
		t.Errorf("bounded: asked %d skipped %d", s.asked, d.Skipped)
	}
	// An entry nothing signs is not used.
	_, d = run(1, 0, func(_ context.Context, subject string) (tokenmeta.Entry, error) {
		return tokenmeta.Entry{Subject: subject, Props: map[tokenmeta.Property]tokenmeta.Attested{tokenmeta.PropTicker: {Value: tokenmeta.Text("ADA")}}}, nil
	})
	if got := d.Of(tokens(1)[0]); got.State != TokenRefused || got.Claim.Ticker.Text != "" {
		t.Errorf("unsigned: %+v", got)
	}
}
