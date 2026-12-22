package koios

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

type answering struct {
	status int
	body   []byte
}

func (a answering) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: a.status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(a.body)), ContentLength: -1, Request: r}, nil
}

// Whatever Koios answers (huge numbers, other types, deep nesting, an error
// status), every read returns a value or an error and never panics.
//
// spec: SPO-Clight-OUT-002
func FuzzKoiosAnswers(f *testing.F) {
	names, err := filepath.Glob("testdata/*.json")
	if err != nil {
		f.Fatal(err)
	}
	for i, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			f.Fatal(err)
		}
		if len(b) < 4096 {
			f.Add(uint8(i), uint16(200), b)
		}
	}
	f.Add(uint8(0), uint16(200), []byte(`[{"abs_slot":1e400,"epoch_no":99999999999999999999,"block_height":-1}]`))
	f.Add(uint8(0), uint16(503), []byte("\x1b[2J"))
	pool := chain.PoolID{1}
	stake := chain.StakeAddress("stake_test1uqeezcegh25rcskmmn0gy5fzenczfj34n8qeefhmz6taeycqg9wts")
	addr := chain.Address("addr_test1qp8cprhse9pnnv7f4l3n6pj0afq2hjm6f7r2205dz0583efnj93j3w4g83pdhhx7sfgj9n8syn9rtxwpnjn0k95hmjfsrdt8ln")
	action := governance.ActionID{}
	ref := chain.OutRef{}
	calls := []func(ctx context.Context, c *Client){
		func(ctx context.Context, c *Client) { c.Tip(ctx) },
		func(ctx context.Context, c *Client) { c.Synced(ctx) },
		func(ctx context.Context, c *Client) { c.OpCertCounter(ctx, pool) },
		func(ctx context.Context, c *Client) { c.ProtocolParameters(ctx) },
		func(ctx context.Context, c *Client) { c.Utxos(ctx, addr) },
		func(ctx context.Context, c *Client) { c.RewardAccount(ctx, stake) },
		func(ctx context.Context, c *Client) { c.Submit(ctx, []byte{0x80}) },
		func(ctx context.Context, c *Client) { c.PoolState(ctx, pool) },
		func(ctx context.Context, c *Client) { c.DRepState(ctx, chain.DRepID{}) },
		func(ctx context.Context, c *Client) { c.TipTime(ctx) },
		func(ctx context.Context, c *Client) { c.TxStatus(ctx, chainport.TxStatusQuery{}) },
		func(ctx context.Context, c *Client) { c.ResolveUtxos(ctx, []chain.OutRef{ref}) },
		func(ctx context.Context, c *Client) { c.Epoch(ctx) },
		func(ctx context.Context, c *Client) { c.Era(ctx) },
		func(ctx context.Context, c *Client) { c.CommitteeMember(ctx, governance.Credential{}) },
		func(ctx context.Context, c *Client) { c.CommitteeThreshold(ctx) },
		func(ctx context.Context, c *Client) { c.GovActions(ctx, nil) },
		func(ctx context.Context, c *Client) { c.GovActions(ctx, &action) },
		func(ctx context.Context, c *Client) { c.VotingSummary(ctx, action) },
		func(ctx context.Context, c *Client) { c.PoolInfo(ctx, pool) },
		func(ctx context.Context, c *Client) { c.LatestPoolUpdate(ctx, pool) },
		func(ctx context.Context, c *Client) { c.CalidusKeys(ctx, chainport.CalidusFilter{}) },
		func(ctx context.Context, c *Client) { c.AssetHolders(ctx, [28]byte{}, "00") },
		func(ctx context.Context, c *Client) { c.AssetInlineDatums(ctx, [28]byte{}, "00") },
		func(ctx context.Context, c *Client) { c.PollQuestion(ctx, chain.TxID{}) },
		func(ctx context.Context, c *Client) { c.EvaluateTx(ctx, []byte{0x80}) },
	}
	f.Fuzz(func(t *testing.T, call uint8, status uint16, body []byte) {
		if len(body) > 1<<16 || status < 200 || status > 599 {
			return
		}
		c, err := New(Config{BaseURL: "https://koios.invalid/api/v1", Network: "preview", MaxBody: 1 << 16,
			HTTPClient: &http.Client{Transport: answering{int(status), body}}})
		if err != nil {
			t.Fatal(err)
		}
		calls[int(call)%len(calls)](context.Background(), c)
	})
}
