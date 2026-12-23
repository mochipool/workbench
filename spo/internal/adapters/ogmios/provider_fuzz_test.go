package ogmios

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// answering gives the genesis for the network check and the fuzzed bytes for
// everything else: as the whole body, or as the result of a well-formed answer.
type answering struct {
	genesis, body []byte
	whole         bool
}

func (a answering) RoundTrip(r *http.Request) (*http.Response, error) {
	var rq struct {
		Method string `json:"method"`
		ID     string `json:"id"`
	}
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &rq)
	body := a.body
	id, _ := json.Marshal(rq.ID)
	switch {
	case rq.Method == "queryNetwork/genesisConfiguration":
		body = bytes.ReplaceAll(a.genesis, []byte(`"id": null`), []byte(`"id":`+string(id)))
	case !a.whole:
		body = []byte(`{"jsonrpc":"2.0","method":"` + rq.Method + `","result":` + string(a.body) + `,"id":` + string(id) + `}`)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

// Whatever Ogmios (or the gateway in front of it) answers, every read returns a
// value or an error and never panics.
func FuzzOgmiosAnswers(f *testing.F) {
	genesis, err := os.ReadFile("testdata/genesis_shelley.json")
	if err != nil {
		f.Fatal(err)
	}
	names, err := filepath.Glob("testdata/*.json")
	if err != nil {
		f.Fatal(err)
	}
	for i, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			f.Fatal(err)
		}
		var env struct {
			Result json.RawMessage `json:"result"`
		}
		if len(b) < 4096 && json.Unmarshal(b, &env) == nil && env.Result != nil {
			f.Add(uint8(i), false, []byte(env.Result))
		}
	}
	f.Add(uint8(0), true, []byte(`{"jsonrpc":"2.0","error":{"code":1e400,"message":"x","data":[[[[[[]]]]]]},"id":null}`))
	pool := chain.PoolID{1}
	calls := []func(ctx context.Context, c *Client){
		func(ctx context.Context, c *Client) { c.Tip(ctx) },
		func(ctx context.Context, c *Client) { c.Epoch(ctx) },
		func(ctx context.Context, c *Client) { c.TipTime(ctx) },
		func(ctx context.Context, c *Client) { c.Synced(ctx) },
		func(ctx context.Context, c *Client) { c.ProtocolParameters(ctx) },
		func(ctx context.Context, c *Client) {
			c.Utxos(ctx, "addr_test1qp8cprhse9pnnv7f4l3n6pj0afq2hjm6f7r2205dz0583efnj93j3w4g83pdhhx7sfgj9n8syn9rtxwpnjn0k95hmjfsrdt8ln")
		},
		func(ctx context.Context, c *Client) { c.ResolveUtxos(ctx, []chain.OutRef{{}}) },
		func(ctx context.Context, c *Client) {
			c.RewardAccount(ctx, "stake_test1uqeezcegh25rcskmmn0gy5fzenczfj34n8qeefhmz6taeycqg9wts")
		},
		func(ctx context.Context, c *Client) { c.PoolState(ctx, pool) },
		func(ctx context.Context, c *Client) { c.DRepState(ctx, chain.DRepID{}) },
		func(ctx context.Context, c *Client) { c.OpCertCounter(ctx, pool) },
		func(ctx context.Context, c *Client) { c.Constitution(ctx) },
		func(ctx context.Context, c *Client) { c.CommitteeMember(ctx, governance.Credential{}) },
		func(ctx context.Context, c *Client) { c.GovActions(ctx, nil) },
		func(ctx context.Context, c *Client) { c.Submit(ctx, []byte{0x80}) },
		func(ctx context.Context, c *Client) { c.TxStatus(ctx, chainport.TxStatusQuery{}) },
		func(ctx context.Context, c *Client) { c.EvaluateTx(ctx, []byte{0x80}) },
	}
	f.Fuzz(func(t *testing.T, call uint8, whole bool, body []byte) {
		if len(body) > 1<<16 {
			return
		}
		c, err := New(Config{URL: "https://ogmios.invalid", Network: "preview", NetworkMagic: 2, MaxBody: 1 << 16,
			HTTPClient: &http.Client{Transport: answering{genesis, body, whole}}})
		if err != nil {
			t.Fatal(err)
		}
		calls[int(call)%len(calls)](context.Background(), c)
	})
}
