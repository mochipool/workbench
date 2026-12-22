package ogmios

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

const (
	tStake   = chain.StakeAddress("stake_test1uqeezcegh25rcskmmn0gy5fzenczfj34n8qeefhmz6taeycqg9wts")
	tStakeH  = "33916328baa83c42dbdcde825122ccf024ca3599c19ca6fb1697dc93"
	tReturn  = chain.StakeAddress("stake_test1uql3k3v9d63vzefax89fsprzqe2lexlyn6ssffv66nyx8scrth5g8")
	tReturnH = "3f1b45856ea2c1653d31ca9804620655fc9be49ea104a59ad4c863c3"
	tAddr    = chain.Address("addr_test1qp8cprhse9pnnv7f4l3n6pj0afq2hjm6f7r2205dz0583efnj93j3w4g83pdhhx7sfgj9n8syn9rtxwpnjn0k95hmjfsrdt8ln")
	tPool    = "pool1a7h89sr6ymj9g2a9tm6e6dddghl64tp39pj78f6cah5ewgd4px0"
	tPool2   = "pool16hphjcfga9jhk5j3rsgmys83kza983utn3zv9jwhjgpe2ah4j8x"
	tDRepH   = "000e058ed523b3c64865089580f1604e13178f5df2bee538e1b96203"
	tTx      = "6b028c5a3457dae4b2f0985af724de07ed05f4721bb20f2389fa87e89792e08c"
	tGA      = "ecc605e03b9d0d4d193a462ebfb5c7603fbe9b36ef606932ab345d45dd5db7cc"
	tKey     = "dmtr_testKeySECRET0123456789"

	mGenesis = "queryNetwork/genesisConfiguration"
	mTip     = "queryLedgerState/tip"
	mEpoch   = "queryLedgerState/epoch"
	mEras    = "queryLedgerState/eraSummaries"
	mParams  = "queryLedgerState/protocolParameters"
	mUtxo    = "queryLedgerState/utxo"
	mReward  = "queryLedgerState/rewardAccountSummaries"
	mPools   = "queryLedgerState/stakePools"
	mDReps   = "queryLedgerState/delegateRepresentatives"
	mOpcert  = "queryLedgerState/operationalCertificates"
	mConst   = "queryLedgerState/constitution"
	mCC      = "queryLedgerState/constitutionalCommittee"
	mSubmit  = "submitTransaction"
	mEval    = "evaluateTransaction"
)

// answer is what the server does for one method: a fixture, a result, a whole
// body, or a function of the request.
type answer struct {
	status int
	body   string // whole response; "ID" is replaced by the request's id
	fn     func(w http.ResponseWriter, r *http.Request)
}

type call struct {
	method string
	params map[string]any
	key    string
}

type rig struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	answers map[string]answer
	calls   []call
}

// newRig serves the preview genesis; every other method must be given.
func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, answers: map[string]answer{}}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)
	return r.fixture(mGenesis, "genesis_shelley").fixture(methodProposals, "proposals_none")
}

func (r *rig) serve(w http.ResponseWriter, req *http.Request) {
	var rq struct {
		Version string         `json:"jsonrpc"`
		Method  string         `json:"method"`
		Params  map[string]any `json:"params"`
		ID      string         `json:"id"`
	}
	b, _ := io.ReadAll(req.Body)
	if err := json.Unmarshal(b, &rq); err != nil || rq.Version != "2.0" || rq.ID == "" || req.Method != "POST" || req.URL.Path != "/" {
		r.t.Errorf("bad request %s %s: %s", req.Method, req.URL.Path, b)
	}
	r.mu.Lock()
	r.calls = append(r.calls, call{rq.Method, rq.Params, req.Header.Get(keyHeader)})
	a, ok := r.answers[rq.Method]
	r.mu.Unlock()
	switch {
	case !ok:
		w.WriteHeader(400)
		io.WriteString(w, `{"jsonrpc":"2.0","error":{"code":-32601,"message":"no such method"},"id":"`+rq.ID+`"}`)
	case a.fn != nil:
		a.fn(w, req)
	default:
		w.WriteHeader(a.status)
		io.WriteString(w, strings.ReplaceAll(a.body, `"id": null`, `"id":"`+rq.ID+`"`))
	}
}

func (r *rig) set(method string, a answer) *rig {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers[method] = a
	return r
}

func (r *rig) fixture(method, name string) *rig {
	r.t.Helper()
	b, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		r.t.Fatal(err)
	}
	status := 200
	if strings.Contains(string(b), `"error": {`) && !strings.Contains(string(b), `"result"`) {
		status = 400
	}
	return r.set(method, answer{status: status, body: string(b)})
}

func (r *rig) result(method, result string) *rig {
	return r.set(method, answer{status: 200, body: `{"jsonrpc":"2.0","method":"` + method + `","result":` + result + `,"id": null}`})
}

func (r *rig) rpcErr(method string, code string) *rig {
	return r.set(method, answer{status: 400, body: `{"jsonrpc":"2.0","error":{"code":` + code + `,"message":"refused"},"id": null}`})
}

func (r *rig) client(mod ...func(*Config)) *Client {
	r.t.Helper()
	cfg := Config{URL: r.srv.URL, Network: "preview", NetworkMagic: 2, Timeout: 5 * time.Second, LongTimeout: 5 * time.Second}
	for _, m := range mod {
		m(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

func (r *rig) count(method string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.calls {
		if c.method == method {
			n++
		}
	}
	return n
}

func (r *rig) params(method string) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if c.method == method {
			return c.params
		}
	}
	return nil
}

func hash28(t *testing.T, s string) [28]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 28 {
		t.Fatalf("%q %v", s, err)
	}
	return [28]byte(b)
}

func txID(t *testing.T, s string) chain.TxID {
	t.Helper()
	id, err := chain.ParseTxID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func pool(t *testing.T, s string) chain.PoolID {
	t.Helper()
	p, err := chain.ParsePoolBech32(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var bg = context.Background()

// ---- construction, transport, envelope ---------------------------------------

func TestNewRefusesUnsafeEndpointsAndKeys(t *testing.T) {
	for _, u := range []string{"", "ogmios.example", "http://ogmios.example", "ws://127.0.0.1:1337", "https://u:p@ogmios.example", "https://ogmios.example/?k=v", "https://ogmios.example/#x"} {
		if _, err := New(Config{URL: u, NetworkMagic: 2}); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
	if _, err := New(Config{URL: "https://ogmios.example"}); err == nil {
		t.Error("accepted no network magic")
	}
	for _, k := range []string{"", " \n", "a b", "a\r\nX-Evil: 1", "\xff"} {
		if _, err := New(Config{URL: "https://ogmios.example", NetworkMagic: 2, Token: secret.Take([]byte(k))}); err == nil {
			t.Errorf("accepted the key %q", k)
		}
	}
	for _, u := range []string{"https://ogmios.example", "http://localhost:1337", "http://[::1]:1337/x"} {
		if c, err := New(Config{URL: u, NetworkMagic: 2, Network: "preview"}); err != nil || c.Source() != "ogmios preview" {
			t.Errorf("%q: %v", u, err)
		}
	}
}

func TestKeyIsSentAsTheHeaderAndNeverShown(t *testing.T) {
	r := newRig(t).fixture(mEpoch, "epoch")
	withKey := func(c *Config) { c.Token = secret.Take([]byte(tKey + "\n")) }
	if _, err := r.client(withKey).Epoch(bg); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.calls {
		if c.key != tKey {
			t.Errorf("%s: header %q", c.method, c.key)
		}
	}
	// A server that echoes the key must not get it into an error.
	for _, status := range []int{200, 401, 403, 500} {
		r.set(mEpoch, answer{status: status, body: "you sent " + tKey})
		_, err := r.client(withKey).Epoch(bg)
		if err == nil || strings.Contains(err.Error(), tKey) || (status != 200 && !strings.Contains(err.Error(), "[redacted]")) {
			t.Errorf("status %d: %v", status, err)
		}
	}
	r.set(mEpoch, answer{status: 401, body: "no"})
	if _, err := r.client(withKey).Epoch(bg); err == nil || !strings.Contains(err.Error(), "refused the API key") {
		t.Error(err)
	}
	if _, err := r.client().Epoch(bg); err == nil || !strings.Contains(err.Error(), "no API key was sent") {
		t.Error(err)
	}
}

// Go removes only the standard credential headers on a redirect, so none is
// followed, not even to the same host.
func TestRedirectsAreNotFollowed(t *testing.T) {
	var leaked bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer other.Close()
	r := newRig(t).set(mEpoch, answer{fn: func(w http.ResponseWriter, q *http.Request) {
		http.Redirect(w, q, other.URL, http.StatusTemporaryRedirect)
	}})
	_, err := r.client(func(c *Config) { c.Token = secret.Take([]byte(tKey)) }).Epoch(bg)
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") || leaked {
		t.Fatalf("%v leaked=%v", err, leaked)
	}
}

// Every read, for each way an endpoint can fail, is an error or Unknown, never
// None and never a value (hazard H1).
func TestEveryFailureOfEveryReadIsUnknown(t *testing.T) {
	big := `{"jsonrpc":"2.0","result":"` + strings.Repeat("x", 3000) + `","id": null}`
	failures := map[string]answer{
		"401":              {status: 401, body: "unauthorized"},
		"404 page":         {status: 404, body: "<html>"},
		"429":              {status: 429, body: `{"message":"slow down"}`},
		"502":              {status: 502, body: "bad gateway"},
		"error object":     {status: 400, body: `{"jsonrpc":"2.0","error":{"code":2002,"message":"unavailable in current era"},"id": null}`},
		"error with 200":   {status: 200, body: `{"jsonrpc":"2.0","error":{"code":-32603,"message":"x"},"id": null}`},
		"result with 500":  {status: 500, body: `{"jsonrpc":"2.0","result":[],"id": null}`},
		"oversized":        {status: 200, body: big},
		"empty body":       {status: 200, body: ""},
		"not json":         {status: 200, body: "ok"},
		"trailing data":    {status: 200, body: `{"jsonrpc":"2.0","result":[],"id": null} {}`},
		"null result":      {status: 200, body: `{"jsonrpc":"2.0","result":null,"id": null}`},
		"wrong type":       {status: 200, body: `{"jsonrpc":"2.0","result":"origin","id": null}`},
		"no result":        {status: 200, body: `{"jsonrpc":"2.0","id": null}`},
		"other id":         {status: 200, body: `{"jsonrpc":"2.0","result":[],"id":"spo-999"}`},
		"other method":     {status: 200, body: `{"jsonrpc":"2.0","method":"x","result":[],"id": null}`},
		"no id nor method": {status: 200, body: `{"jsonrpc":"2.0","result":[]}`},
		"both":             {status: 200, body: `{"jsonrpc":"2.0","result":[],"error":{"code":1,"message":"x"},"id": null}`},
		"other version":    {status: 200, body: `{"jsonrpc":"1.0","result":[],"id": null}`},
	}
	id := governance.Credential{Hash: hash28(t, tStakeH)}
	ref := chain.OutRef{TxID: txID(t, tTx)}
	unk := func(isUnknown bool, err error) bool { return isUnknown && err == nil }
	reads := map[string]struct {
		method string
		failed func(c *Client) bool
	}{
		"Tip":     {mTip, func(c *Client) bool { _, err := c.Tip(bg); return err != nil }},
		"TipTime": {mTip, func(c *Client) bool { _, err := c.TipTime(bg); return err != nil }},
		"eras":    {mEras, func(c *Client) bool { _, err := c.TipTime(bg); return err != nil }},
		"Synced":  {mTip, func(c *Client) bool { ok, err := c.Synced(bg); return err != nil && !ok }},
		"Epoch":   {mEpoch, func(c *Client) bool { _, err := c.Epoch(bg); return err != nil }},
		"params":  {mParams, func(c *Client) bool { _, err := c.ProtocolParameters(bg); return err != nil }},
		"Utxos":   {mUtxo, func(c *Client) bool { _, err := c.Utxos(bg, tAddr); return err != nil }},
		"resolve": {mUtxo, func(c *Client) bool {
			m, err := c.ResolveUtxos(bg, []chain.OutRef{ref})
			return unk(m[ref].IsUnknown(), err)
		}},
		"reward":  {mReward, func(c *Client) bool { v, err := c.RewardAccount(bg, tStake); return unk(v.IsUnknown(), err) }},
		"pool":    {mPools, func(c *Client) bool { v, err := c.PoolState(bg, pool(t, tPool)); return unk(v.IsUnknown(), err) }},
		"drep":    {mDReps, func(c *Client) bool { v, err := c.DRepState(bg, chain.DRepID{}); return unk(v.IsUnknown(), err) }},
		"opcert":  {mOpcert, func(c *Client) bool { v, err := c.OpCertCounter(bg, pool(t, tPool)); return unk(v.IsUnknown(), err) }},
		"const":   {mConst, func(c *Client) bool { v, err := c.Constitution(bg); return unk(v.IsUnknown(), err) }},
		"cold":    {mCC, func(c *Client) bool { v, err := c.CommitteeMember(bg, id); return unk(v.IsUnknown(), err) }},
		"hot":     {mCC, func(c *Client) bool { v, err := c.CommitteeMemberByHot(bg, id); return unk(v.IsUnknown(), err) }},
		"actions": {methodProposals, func(c *Client) bool { v, err := c.GovActions(bg, nil); return unk(v.IsUnknown(), err) }},
		"status": {mUtxo, func(c *Client) bool {
			v, err := c.TxStatus(bg, chainport.TxStatusQuery{ID: ref.TxID, Inputs: []chain.OutRef{ref}})
			return unk(v.IsUnknown(), err)
		}},
		"evaluate": {mEval, func(c *Client) bool { v, err := c.EvaluateTx(bg, []byte{1}); return unk(v.IsUnknown(), err) }},
	}
	for rn, read := range reads {
		for fn, f := range failures {
			r := newRig(t).fixture(mTip, "tip").fixture(mEpoch, "epoch").fixture(mEras, "era_summaries").set(read.method, f)
			if !read.failed(r.client(func(c *Config) { c.MaxBody = 2048 })) {
				t.Errorf("%s: %s was read as an answer", rn, fn)
			}
			if r.count(read.method) != 1 {
				t.Errorf("%s: %s: asked %d times", rn, fn, r.count(read.method))
			}
		}
	}
}

func TestATransportFailureOfAReadIsRetriedOnceAndACancellationIsPassedOn(t *testing.T) {
	n := 0
	r := newRig(t).set(mEpoch, answer{fn: func(w http.ResponseWriter, _ *http.Request) {
		if n++; n == 1 {
			panic(http.ErrAbortHandler)
		}
		io.WriteString(w, `{"jsonrpc":"2.0","method":"`+mEpoch+`","result":7}`)
	}})
	if e, err := r.client().Epoch(bg); err != nil || e != 7 || n != 2 {
		t.Fatalf("%d %v after %d", e, err, n)
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if v, err := r.client().RewardAccount(ctx, tStake); !errors.Is(err, context.Canceled) || !v.IsUnknown() {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestTimeout(t *testing.T) {
	r := newRig(t).set(mEpoch, answer{fn: func(_ http.ResponseWriter, q *http.Request) {
		select {
		case <-q.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}})
	c := r.client()
	if _, err := c.checkNetwork(bg); err != nil {
		t.Fatal(err)
	}
	c.timeout = 30 * time.Millisecond
	if _, err := c.Epoch(bg); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

// ---- network -------------------------------------------------------------------

func TestAnotherNetworkIsRefusedForReadsAndSubmission(t *testing.T) {
	r := newRig(t).fixture(mReward, "reward_account").fixture(mSubmit, "submit").fixture(mEpoch, "epoch")
	c := r.client(func(c *Config) { c.NetworkMagic = 1 })
	if _, err := c.Epoch(bg); !errors.Is(err, ErrWrongNetwork) || !strings.Contains(err.Error(), "magic is 2, the workspace's is 1") {
		t.Fatal(err)
	}
	if v, err := c.RewardAccount(bg, tStake); err != nil || !v.IsUnknown() || !strings.Contains(v.Why(), "another network") {
		t.Fatalf("%+v %v", v, err)
	}
	_, err := c.Submit(bg, []byte{1})
	if !errors.Is(err, ErrWrongNetwork) || errors.Is(err, chain.ErrSubmitOutcomeUnknown) {
		t.Fatal(err)
	}
	if r.count(mSubmit)+r.count(mReward)+r.count(mEpoch) != 0 || r.count(mGenesis) != 1 {
		t.Fatalf("%+v", r.calls)
	}
}

func TestAnUnknownNetworkIsRefusedAndAskedAgain(t *testing.T) {
	r := newRig(t).fixture(mSubmit, "submit")
	c := r.client()
	for _, g := range []string{`null`, `{}`, `{"era":"byron","networkMagic":2,"startTime":"2022-10-25T00:00:00Z"}`, `{"era":"shelley","startTime":"2022-10-25T00:00:00Z"}`,
		`{"era":"shelley","networkMagic":"2","startTime":"2022-10-25T00:00:00Z"}`, `{"era":"shelley","networkMagic":2,"startTime":"soon"}`} {
		r.result(mGenesis, g)
		if _, err := c.Submit(bg, []byte{1}); err == nil || errors.Is(err, chain.ErrSubmitOutcomeUnknown) || !strings.Contains(err.Error(), "was not sent") {
			t.Errorf("%s: %v", g, err)
		}
	}
	if r.count(mSubmit) != 0 {
		t.Fatal("submitted to an endpoint of an unknown network")
	}
	r.fixture(mGenesis, "genesis_shelley")
	if _, err := c.Submit(bg, []byte{1}); err != nil {
		t.Fatal(err)
	}
}

// ---- reads -----------------------------------------------------------------------

func TestTipAndItsTime(t *testing.T) {
	r := newRig(t).fixture(mTip, "tip").fixture(mEpoch, "epoch").fixture(mEras, "era_summaries")
	c := r.client()
	if tip, err := c.Tip(bg); err != nil || tip.Slot != 128163362 || tip.Epoch != 1483 {
		t.Fatalf("%+v %v", tip, err)
	}
	got, err := c.TipTime(bg)
	if want := time.Date(2022, 10, 25, 0, 0, 0, 0, time.UTC).Add(128163362 * time.Second); err != nil || !got.Equal(want) {
		t.Fatalf("%s, want %s, %v", got, want, err)
	}
	if ok, err := c.Synced(bg); ok || err != nil { // the fixture's tip is in the past
		t.Fatalf("%v %v", ok, err)
	}
	r.fixture(mTip, "tip_origin")
	if _, err := c.Tip(bg); err == nil {
		t.Error("origin is no tip")
	}
	// A slot past the last era the answer covers has no known time.
	r.result(mTip, `{"slot":128304000,"id":"ab"}`)
	if got, err := c.TipTime(bg); err == nil {
		t.Errorf("%s", got)
	}
	// Slots of another length before: mainnet's 20-second Byron slots.
	r.result(mTip, `{"slot":4492900,"id":"ab"}`).result(mEras, `[
		{"start":{"time":{"seconds":0},"slot":0,"epoch":0},"end":{"time":{"seconds":89856000},"slot":4492800,"epoch":208},"parameters":{"slotLength":{"milliseconds":20000}}},
		{"start":{"time":{"seconds":89856000},"slot":4492800,"epoch":208},"parameters":{"slotLength":{"milliseconds":1000}}}]`)
	if got, err := c.TipTime(bg); err != nil || got.Unix() != 1666656000+89856000+100 {
		t.Errorf("%d %v", got.Unix(), err)
	}
	for _, bad := range []string{`[]`, `[{}]`, `[{"start":{"time":{"seconds":0},"slot":0},"parameters":{"slotLength":{"milliseconds":0}}}]`,
		`[{"start":{"time":{"seconds":0},"slot":0},"parameters":{"slotLength":{"milliseconds":18446744073709551615}}}]`} {
		r.result(mEras, bad)
		if got, err := c.TipTime(bg); err == nil {
			t.Errorf("%s gave %s", bad, got)
		}
	}
}

func TestSyncedFollowsTheClock(t *testing.T) {
	slot := func(age time.Duration) string {
		n, _ := json.Marshal(time.Now().Add(-age).Unix() - 1666656000)
		return `{"slot":` + string(n) + `,"id":"ab"}`
	}
	r := newRig(t).result(mEras, `[{"start":{"time":{"seconds":0},"slot":0},"parameters":{"slotLength":{"milliseconds":1000}}}]`)
	for age, want := range map[time.Duration]bool{time.Minute: true, time.Hour: false, -time.Hour: false} {
		r.result(mTip, slot(age))
		if ok, err := r.client().Synced(bg); err != nil || ok != want {
			t.Errorf("age %s: %v %v", age, ok, err)
		}
	}
}

func TestProtocolParameters(t *testing.T) {
	r := newRig(t).fixture(mParams, "protocol_parameters").fixture(mEpoch, "epoch")
	p, err := r.client().ProtocolParameters(bg)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Raw) == 0 {
		t.Error("no raw document")
	}
	p.Raw = nil
	want := chain.ProtocolParameters{Epoch: 1483, TxFeePerByte: 44, TxFeeFixed: 155381, CoinsPerUTxOByte: 4310, StakeAddressDeposit: 2000000,
		StakePoolDeposit: 500000000, DRepDeposit: 500000000, GovActionDeposit: 100000000000, MaxTxSize: 16384, MaxValueSize: 5000,
		ProtocolMajor: 10, ProtocolMinor: 2, MinPoolCost: 170000000, PoolRetireMaxEpoch: 18, MinFeeRefScriptCostPerByte: chain.Rational{Num: 15, Den: 1}}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("got  %+v\nwant %+v", p, want)
	}
}

func TestProtocolParametersInventsNoDefault(t *testing.T) {
	b, err := os.ReadFile("testdata/protocol_parameters.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"minFeeCoefficient", "minFeeConstant", "minFeeReferenceScripts", "minUtxoDepositCoefficient", "minUtxoDepositConstant",
		"maxTransactionSize", "maxValueSize", "stakeCredentialDeposit", "stakePoolDeposit", "stakePoolRetirementEpochBound", "minStakePoolCost",
		"governanceActionDeposit", "delegateRepresentativeDeposit", "version"} {
		var doc struct {
			Result map[string]json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		delete(doc.Result, field)
		out, _ := json.Marshal(doc.Result)
		r := newRig(t).result(mParams, string(out)).fixture(mEpoch, "epoch")
		if _, err := r.client().ProtocolParameters(bg); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("without %s: %v", field, err)
		}
	}
	r := newRig(t).fixture(mEpoch, "epoch")
	for _, c := range [][2]string{{`"lovelace": 0`, `"lovelace": 5`}, {`"minFeeCoefficient": 44`, `"minFeeCoefficient": 44.5`}, {`"base": 15`, `"base": 1e3`}} {
		if !strings.Contains(string(b), c[0]) {
			t.Fatalf("the fixture has no %s", c[0])
		}
		r.set(mParams, answer{status: 200, body: strings.Replace(string(b), c[0], c[1], 1)})
		if _, err := r.client().ProtocolParameters(bg); err == nil {
			t.Errorf("accepted %s", c[1])
		}
	}
	r.set(mParams, answer{status: 200, body: strings.Replace(string(b), `"base": 15`, `"base": 44.5`, 1)})
	if p, err := r.client().ProtocolParameters(bg); err != nil || p.MinFeeRefScriptCostPerByte != (chain.Rational{Num: 89, Den: 2}) {
		t.Errorf("%+v %v", p.MinFeeRefScriptCostPerByte, err)
	}
}

func TestUtxosByAddress(t *testing.T) {
	r := newRig(t).fixture(mUtxo, "utxo")
	us, err := r.client().Utxos(bg, tAddr)
	if err != nil || len(us) != 3 {
		t.Fatalf("%+v %v", us, err)
	}
	if got := r.params(mUtxo); !reflect.DeepEqual(got, map[string]any{"addresses": []any{string(tAddr)}}) {
		t.Errorf("params %v", got)
	}
	if u := us[0]; u.Index != 0 || u.Lovelace != 1000000000000 || len(u.Assets) != 0 || u.HasDatumHash || u.HasInlineDatum || u.HasReferenceScript {
		t.Errorf("%+v", u)
	}
	if u := us[1]; u.Index != 1 || !u.HasDatumHash || u.HasInlineDatum || len(u.Assets) != 2 || len(u.Assets[0].Asset.Name) != 0 || u.Assets[0].Quantity != 7 ||
		string(u.Assets[1].Asset.Name) != "test" || u.Assets[1].Quantity != 18446744073709551615 {
		t.Errorf("%+v", u)
	}
	if u := us[2]; !u.HasInlineDatum || !u.HasReferenceScript || u.HasDatumHash {
		t.Errorf("%+v", u)
	}
	r.fixture(mUtxo, "utxo_empty")
	if us, err := r.client().Utxos(bg, tAddr); err != nil || us == nil || len(us) != 0 {
		t.Errorf("%v %v", us, err)
	}
	r.fixture(mUtxo, "utxo")
	if _, err := r.client().Utxos(bg, tAddr[:len(tAddr)-1]); err == nil {
		t.Error("outputs of another address were taken")
	}
	n := r.count(mUtxo)
	if _, err := r.client().Utxos(bg, ""); err == nil || r.count(mUtxo) != n {
		t.Error("an empty address asks for the whole UTxO set")
	}
	const ok = `{"transaction":{"id":"` + tTx + `"},"index":0,"address":"` + string(tAddr) + `","value":{"ada":{"lovelace":5}}}`
	for name, rows := range map[string]string{
		"twice":         ok + "," + ok,
		"no index":      strings.Replace(ok, `"index":0,`, "", 1),
		"huge index":    strings.Replace(ok, `"index":0`, `"index":4294967296`, 1),
		"bad id":        strings.Replace(ok, tTx, "00", 1),
		"no address":    strings.Replace(ok, `"address":"`+string(tAddr)+`",`, "", 1),
		"no lovelace":   strings.Replace(ok, `{"lovelace":5}`, `{}`, 1),
		"negative":      strings.Replace(ok, `:5}`, `:-5}`, 1),
		"float":         strings.Replace(ok, `:5}`, `:5.0}`, 1),
		"overflow":      strings.Replace(ok, `:5}`, `:18446744073709551616}`, 1),
		"string amount": strings.Replace(ok, `:5}`, `:"5"}`, 1),
		"bad policy":    strings.Replace(ok, `"value":{`, `"value":{"zz":{"00":1},`, 1),
		"bad name":      strings.Replace(ok, `"value":{`, `"value":{"`+strings.Repeat("11", 28)+`":{"0":1},`, 1),
	} {
		r.result(mUtxo, "["+rows+"]")
		if us, err := r.client().Utxos(bg, tAddr); err == nil {
			t.Errorf("%s: %+v", name, us)
		}
	}
}

func TestResolveUtxos(t *testing.T) {
	id := txID(t, tTx)
	ref := func(i uint32) chain.OutRef { return chain.OutRef{TxID: id, Index: i} }
	r := newRig(t).fixture(mUtxo, "utxo")
	got, err := r.client().ResolveUtxos(bg, []chain.OutRef{ref(0), ref(1), ref(2), ref(9), ref(0)})
	if err != nil || len(got) != 4 {
		t.Fatalf("%v %v", got, err)
	}
	if v, ok := got[ref(1)].Get(); !ok || v.Address != tAddr || v.Lovelace != 1500000 || len(v.Assets) != 2 {
		t.Errorf("%+v", got[ref(1)])
	}
	if !got[ref(9)].IsNone() {
		t.Errorf("an output that is not in the UTxO set: %+v", got[ref(9)])
	}
	if refs, _ := r.params(mUtxo)["outputReferences"].([]any); len(refs) != 4 ||
		!reflect.DeepEqual(refs[1], map[string]any{"transaction": map[string]any{"id": tTx}, "index": 1.0}) {
		t.Errorf("params %v", r.params(mUtxo))
	}
	// An answer to another question says nothing about any reference.
	got, err = r.client().ResolveUtxos(bg, []chain.OutRef{ref(0), ref(9)})
	if err != nil || !got[ref(0)].IsUnknown() || !got[ref(9)].IsUnknown() {
		t.Errorf("%+v %v", got, err)
	}
	n := r.count(mUtxo)
	if got, err := r.client().ResolveUtxos(bg, nil); err != nil || len(got) != 0 || r.count(mUtxo) != n {
		t.Error("no references must ask nothing")
	}
	if _, err := r.client().ResolveUtxos(bg, make([]chain.OutRef, maxResolveRefs+1)); err == nil || r.count(mUtxo) != n {
		t.Error("too many references")
	}
}

func TestRewardAccount(t *testing.T) {
	r := newRig(t).fixture(mReward, "reward_account").fixture(methodProposals, "proposals")
	v, err := r.client().RewardAccount(bg, tStake)
	acc, ok := v.Get()
	if err != nil || !ok {
		t.Fatalf("%+v %v", v, err)
	}
	if got := r.params(mReward); !reflect.DeepEqual(got, map[string]any{"keys": []any{tStakeH}}) {
		t.Errorf("params %v", got)
	}
	wantVote := chain.DRepCIP129(chain.DRepID{Hash: hash28(t, tDRepH)})
	if p, _ := acc.DelegatedPool.Get(); p != pool(t, tPool) || acc.Withdrawable != 130730114327 {
		t.Errorf("%+v", acc)
	}
	if d, ok := acc.Deposit.Get(); !ok || d != 2000000 {
		t.Errorf("deposit %+v", acc.Deposit)
	}
	if d, _ := acc.VoteDelegation.Get(); d != wantVote {
		t.Errorf("vote %q, want %q", d, wantVote)
	}
	if g, ok := acc.GovActionDeposits.Get(); !ok || len(g) != 0 {
		t.Errorf("%+v", acc.GovActionDeposits)
	}

	r.fixture(mReward, "reward_account_undelegated")
	v, _ = r.client().RewardAccount(bg, tStake)
	if acc, ok := v.Get(); !ok || !acc.DelegatedPool.IsNone() || !acc.VoteDelegation.IsNone() || acc.Withdrawable != 0 {
		t.Errorf("%+v", v)
	}
	// spec: SPO-Xchain-INV-748
	// What a real Ogmios 7.0.0 answers for an account that is registered and
	// delegates to nobody, and for one that is not registered.
	r.fixture(mReward, "reward_account_none")
	if v, err := r.client().RewardAccount(bg, tStake); err != nil || !v.IsUnknown() || !strings.Contains(v.Why(), "cannot tell") {
		t.Errorf("%+v %v", v, err)
	}
	r.fixture(mReward, "reward_account_before_6_13")
	if v, err := r.client().RewardAccount(bg, tStake); err != nil || !v.IsUnknown() {
		t.Errorf("the shape before 6.13: %+v %v", v, err)
	}

	// The account is that of the return address of the proposals.
	r.result(mReward, `[{"from":"verificationKey","credential":"`+tReturnH+`","rewards":{"ada":{"lovelace":0}},"deposit":{"ada":{"lovelace":2000000}},"delegateRepresentative":{"type":"noConfidence"}}]`)
	v, _ = r.client().RewardAccount(bg, tReturn)
	acc, _ = v.Get()
	if g, ok := acc.GovActionDeposits.Get(); !ok || len(g) != 7 || g[0].Action != tGA+"#0" || g[0].Amount != 100000000000 {
		t.Errorf("%+v", acc.GovActionDeposits)
	}
	if d, _ := acc.VoteDelegation.Get(); d != "drep_always_no_confidence" {
		t.Errorf("%q", d)
	}
	// Without the proposals the account is still stated, those deposits are not.
	r.rpcErr(methodProposals, "-32601")
	v, _ = r.client().RewardAccount(bg, tReturn)
	if acc, ok := v.Get(); !ok || !acc.GovActionDeposits.IsUnknown() {
		t.Errorf("%+v", v)
	}

	const row = `{"from":"verificationKey","credential":"` + tStakeH + `","rewards":{"ada":{"lovelace":1}},"deposit":{"ada":{"lovelace":2}}}`
	for name, rows := range map[string]string{
		"two":              row + "," + row,
		"a script's":       strings.Replace(row, "verificationKey", "script", 1),
		"another's":        strings.Replace(row, tStakeH, tReturnH, 1),
		"no origin":        strings.Replace(row, `"from":"verificationKey",`, "", 1),
		"no rewards":       strings.Replace(row, `"rewards":{"ada":{"lovelace":1}},`, "", 1),
		"no deposit":       strings.Replace(row, `,"deposit":{"ada":{"lovelace":2}}`, "", 1),
		"bad pool":         strings.Replace(row, `"rewards"`, `"stakePool":{"id":"pool1x"},"rewards"`, 1),
		"unknown drep":     strings.Replace(row, `"rewards"`, `"delegateRepresentative":{"type":"new"},"rewards"`, 1),
		"malformed drepID": strings.Replace(row, `"rewards"`, `"delegateRepresentative":{"type":"registered","id":"00","from":"script"},"rewards"`, 1),
	} {
		r.result(mReward, "["+rows+"]")
		if v, err := r.client().RewardAccount(bg, tStake); err != nil || !v.IsUnknown() {
			t.Errorf("%s: %+v %v", name, v, err)
		}
	}
	// No address of another network, and nothing that is no stake address.
	for _, a := range []chain.StakeAddress{"stake1uyehkck0lajq8gr28t9uxnuvgcqrc6070x3k9r8048z8y5gh6ffgw", "", chain.StakeAddress(tAddr)} {
		if _, err := r.client().RewardAccount(bg, a); err == nil {
			t.Errorf("accepted %q", a)
		}
	}
}

func TestPoolState(t *testing.T) {
	r := newRig(t).fixture(mPools, "stake_pool")
	v, err := r.client().PoolState(bg, pool(t, tPool))
	st, ok := v.Get()
	if err != nil || !ok || st.ID != pool(t, tPool) || st.Margin != "0.1" || st.MetaURL != "https://pool.example/m.json" || st.RewardAddress != string(tReturn) {
		t.Fatalf("%+v %v", v, err)
	}
	if st.Status != chain.PoolStatusUnstated {
		t.Errorf("Ogmios does not state a pending retirement, so the status is unstated, not %q", st.Status)
	}
	if c, _ := st.Cost.Get(); c != 340000000 {
		t.Errorf("%+v", st.Cost)
	}
	if got := r.params(mPools); !reflect.DeepEqual(got, map[string]any{"stakePools": []any{map[string]any{"id": tPool}}}) {
		t.Errorf("params %v", got)
	}
	if v, err := r.client().PoolState(bg, pool(t, tPool2)); err != nil || !v.IsUnknown() {
		t.Errorf("another pool's entry: %+v %v", v, err)
	}
	r.result(mPools, `{"`+tPool+`":{"id":"`+tPool2+`"}}`)
	if v, _ := r.client().PoolState(bg, pool(t, tPool)); !v.IsUnknown() {
		t.Errorf("%+v", v)
	}
	r.result(mPools, `{"`+tPool+`":{"id":"`+tPool+`","margin":"1/0"}}`)
	if v, _ := r.client().PoolState(bg, pool(t, tPool)); !v.IsUnknown() {
		t.Errorf("%+v", v)
	}
	r.fixture(mPools, "stake_pool_none")
	if v, err := r.client().PoolState(bg, pool(t, tPool)); err != nil || !v.IsNone() {
		t.Errorf("%+v %v", v, err)
	}
}

func TestDRepState(t *testing.T) {
	id := chain.DRepID{Hash: hash28(t, tDRepH)}
	r := newRig(t).fixture(mDReps, "drep")
	v, err := r.client().DRepState(bg, id)
	st, ok := v.Get()
	if err != nil || !ok || st.Deposit != 500000000 || st.DepositUnstated || st.AnchorURL != "https://drep.example/m.json" {
		t.Fatalf("%+v %v", v, err)
	}
	if e, _ := st.Expiry.Get(); e != 1068 {
		t.Errorf("%+v", st.Expiry)
	}
	if s, _ := st.DelegatedStake.Get(); s != 296313592949 {
		t.Errorf("%+v", st.DelegatedStake)
	}
	// The same hash as a script is another DRep.
	if v, err := r.client().DRepState(bg, chain.DRepID{Script: true, Hash: id.Hash}); err != nil || !v.IsUnknown() {
		t.Errorf("%+v %v", v, err)
	}
	if n := len(r.calls); !reflect.DeepEqual(r.calls[n-1].params, map[string]any{"scripts": []any{tDRepH}}) {
		t.Errorf("%+v", r.calls[n-1])
	}
	r.fixture(mDReps, "drep_none")
	if v, err := r.client().DRepState(bg, id); err != nil || !v.IsNone() {
		t.Errorf("%+v %v", v, err)
	}
	const row = `{"type":"registered","id":"` + tDRepH + `","from":"verificationKey","deposit":{"ada":{"lovelace":5}}}`
	for name, rows := range map[string]string{
		"twice":        row + "," + row,
		"no deposit":   strings.Replace(row, `,"deposit":{"ada":{"lovelace":5}}`, "", 1),
		"unknown type": strings.Replace(row, "registered", "other", 1),
		"no type":      strings.Replace(row, `"type":"registered",`, "", 1),
	} {
		r.result(mDReps, "["+rows+"]")
		if v, err := r.client().DRepState(bg, id); err != nil || !v.IsUnknown() {
			t.Errorf("%s: %+v %v", name, v, err)
		}
	}
}

func TestOpCertCounter(t *testing.T) {
	r := newRig(t).fixture(mOpcert, "opcert_counters")
	c := r.client()
	for p, want := range map[string]uint64{tPool: 17, tPool2: 0} {
		if v, err := c.OpCertCounter(bg, pool(t, p)); err != nil || v != chain.Value(want) {
			t.Errorf("%s: %+v %v", p, v, err)
		}
	}
	if !c.OpCertCounterEnforced() {
		t.Error("the counters are the consensus state's")
	}
	other := chain.PoolID{1}
	if v, err := c.OpCertCounter(bg, other); err != nil || !v.IsNone() {
		t.Errorf("%+v %v", v, err)
	}
	// "No block yet" is said only by an answer that is what it should be.
	for _, bad := range []string{`{}`, `{"x":1}`, `{"` + tPool + `":-1}`, `{"` + tPool + `":17,"pools":3}`, `[]`} {
		r.result(mOpcert, bad)
		if v, err := r.client().OpCertCounter(bg, other); err != nil || !v.IsUnknown() {
			t.Errorf("%s: %+v %v", bad, v, err)
		}
	}
}

// ---- governance --------------------------------------------------------------------

func TestConstitution(t *testing.T) {
	r := newRig(t).fixture(mConst, "constitution")
	v, err := r.client().Constitution(bg)
	c, ok := v.Get()
	if err != nil || !ok || c.Anchor.URL != "ipfs://example" || c.Script == nil || *c.Script != hash28(t, "fa24fb305126805cf2164c161d852a0e7330cf988f1fe558cf7d4a64") {
		t.Fatalf("%+v %v", v, err)
	}
	r.fixture(mConst, "constitution_no_guardrails")
	if v, _ := r.client().Constitution(bg); v.IsUnknown() {
		t.Errorf("%+v", v)
	} else if c, _ := v.Get(); c.Script != nil {
		t.Errorf("%+v", c)
	}
	meta := `"metadata":{"url":"u","hash":"` + strings.Repeat("ab", 32) + `"}`
	for _, bad := range []string{`{` + meta + `}`, `{` + meta + `,"guardrails":{}}`, `{` + meta + `,"guardrails":"x"}`, `{"guardrails":null}`} {
		r.result(mConst, bad)
		if v, err := r.client().Constitution(bg); err != nil || !v.IsUnknown() {
			t.Errorf("%s: %+v %v", bad, v, err)
		}
	}
}

func TestCommitteeMember(t *testing.T) {
	cred := func(b string, script bool) governance.Credential {
		return governance.Credential{Script: script, Hash: hash28(t, strings.Repeat(b, 28))}
	}
	r := newRig(t).fixture(mCC, "committee")
	c := r.client()
	v, err := c.CommitteeMember(bg, cred("a1", true))
	m, ok := v.Get()
	if err != nil || !ok || m.Auth != governance.HotAuthorized || m.Hot != cred("b1", false) || m.Status != "Active" || m.NextChange != "NoChange" || m.Expiry != chain.Value(uint64(1600)) {
		t.Fatalf("%+v %v", v, err)
	}
	if h, err := c.CommitteeMemberByHot(bg, cred("b1", false)); err != nil || !reflect.DeepEqual(h, v) {
		t.Errorf("%+v %v", h, err)
	}
	v, _ = c.CommitteeMember(bg, cred("a2", false))
	if m, _ := v.Get(); m.Auth != governance.HotResigned || m.Status != "Expired" || m.NextChange != "ToBeRemoved" {
		t.Errorf("%+v", v)
	}
	v, _ = c.CommitteeMember(bg, cred("a3", false))
	// spec: SPO-Xchain-INV-749
	// the genesis of a private network can give a term without an end
	forever := newRig(t).result(mCC, `{"members":[{"id":"`+strings.Repeat("a1", 28)+`","from":"verificationKey","delegate":{"status":"none"},"status":"active","mandate":{"epoch":18446744073709551615},"next":null}],"quorum":"0/1"}`)
	if f, err := forever.client().CommitteeMember(bg, cred("a1", false)); err != nil || f.IsUnknown() || f.IsNone() {
		t.Errorf("%+v %v", f, err)
	} else if m, _ := f.Get(); !m.Expiry.IsUnknown() {
		t.Errorf("a term without an end: %+v", m.Expiry)
	}
	if m, _ := v.Get(); m.Auth != governance.HotNotAuthorized || m.Status != "Unrecognized" || m.NextChange != "ToBeEnacted" || !m.Expiry.IsUnknown() {
		t.Errorf("%+v", v)
	}
	if v, err := c.CommitteeMember(bg, cred("a1", false)); err != nil || !v.IsNone() {
		t.Errorf("a key with a script member's hash: %+v %v", v, err)
	}
	if v, err := c.CommitteeMemberByHot(bg, cred("00", false)); err != nil || !v.IsNone() {
		t.Errorf("%+v %v", v, err)
	}
	// One member that does not decode: nobody is said to be absent.
	good := `{"id":"` + strings.Repeat("a1", 28) + `","from":"script","status":"active","delegate":{"status":"none"}}`
	for name, bad := range map[string]string{
		"status":   strings.Replace(good, `"active"`, `"x"`, 1),
		"delegate": strings.Replace(good, `"none"`, `"x"`, 1),
		"hot":      strings.Replace(good, `"none"`, `"authorized"`, 1),
		"next":     strings.Replace(good, `"status":"active"`, `"status":"active","next":{"change":"x"}`, 1),
		"id":       strings.Replace(good, "a1", "", 1),
	} {
		r.result(mCC, `{"members":[`+bad+`]}`)
		if v, err := r.client().CommitteeMember(bg, cred("00", false)); err != nil || !v.IsUnknown() {
			t.Errorf("%s: %+v %v", name, v, err)
		}
	}
}

func TestGovActions(t *testing.T) {
	r := newRig(t).fixture(methodProposals, "proposals")
	v, err := r.client().GovActions(bg, nil)
	as, ok := v.Get()
	if err != nil || !ok || len(as) != 7 {
		t.Fatalf("%+v %v", v, err)
	}
	for i, want := range []governance.ActionKind{governance.InfoAction, governance.ParameterChange, governance.TreasuryWithdrawals, governance.HardForkInitiation,
		governance.UpdateCommittee, governance.NewConstitution, governance.NoConfidenceAction} {
		if as[i].Kind != want || as[i].ID.Index != uint32(i) || as[i].ProposedIn != 1470 || as[i].ExpiresAfter != 1500 || as[i].Deposit != 100000000000 ||
			as[i].DepositReturn.Hash != hash28(t, tReturnH) {
			t.Errorf("%d: %+v", i, as[i])
		}
	}
	wantVotes := map[governance.Voter]governance.Decision{
		{Role: governance.RoleDRep, Cred: governance.Credential{Hash: hash28(t, tDRepH)}}:                           governance.Yes,
		{Role: governance.RoleCommitteeHot, Cred: governance.Credential{Hash: hash28(t, strings.Repeat("b1", 28))}}: governance.No,
		{Role: governance.RolePool, Cred: governance.Credential{Hash: [28]byte(pool(t, tPool))}}:                    governance.Abstain,
	}
	if !reflect.DeepEqual(as[0].Votes, wantVotes) {
		t.Errorf("%+v", as[0].Votes)
	}
	if !reflect.DeepEqual(as[1].ParamNames, []string{"maxTxSize", "stakePoolTargetNum"}) || as[1].Security != chain.Value(true) {
		t.Errorf("%v %+v", as[1].ParamNames, as[1].Security)
	}
	id := governance.ActionID{TxID: txID(t, tGA), Index: 3}
	if v, _ := r.client().GovActions(bg, &id); !v.IsUnknown() {
		if as, _ := v.Get(); len(as) != 1 || as[0].ID != id {
			t.Errorf("%+v", as)
		}
	} else {
		t.Error(v.Why())
	}
	// spec: SPO-Xchain-INV-746
	// The list is of the start of the epoch: an action it lacks may be a new one.
	id.Index = 99
	if v, err := r.client().GovActions(bg, &id); err != nil || !v.IsUnknown() || !strings.Contains(v.Why(), "start of the epoch") {
		t.Errorf("%+v %v", v, err)
	}
	b, _ := os.ReadFile("testdata/proposals.json")
	for name, c := range map[string][2]string{
		"unknown kind":     {`"information"`, `"other"`},
		"unknown role":     {`"stakePoolOperator"`, `"genesisDelegate"`},
		"unknown vote":     {`"abstain"`, `"maybe"`},
		"no expiry":        {`"until"`, `"ends"`},
		"no votes":         {`"votes"`, `"ballots"`},
		"no deposit":       {`"deposit"`, `"bond"`},
		"empty parameters": {`"parameters"`, `"changes"`},
	} {
		if !strings.Contains(string(b), c[0]) {
			t.Fatal(name)
		}
		r.set(methodProposals, answer{status: 200, body: strings.Replace(string(b), c[0], c[1], 1)})
		if v, err := r.client().GovActions(bg, nil); err != nil || !v.IsUnknown() {
			t.Errorf("%s: %+v %v", name, v, err)
		}
	}
	// A parameter without a name here leaves the security group unstated.
	r.set(methodProposals, answer{status: 200, body: strings.Replace(string(b), `"desiredNumberOfStakePools"`, `"newParameter"`, 1)})
	v, _ = r.client().GovActions(bg, nil)
	if as, _ := v.Get(); len(as) != 7 || !as[1].Security.IsUnknown() {
		t.Errorf("%+v", v)
	}
}

// ---- transactions --------------------------------------------------------------------

func TestSubmit(t *testing.T) {
	r := newRig(t).fixture(mSubmit, "submit")
	id, err := r.client().Submit(bg, []byte{0x84, 0xa0})
	if err != nil || id != txID(t, tTx) {
		t.Fatalf("%s %v", id, err)
	}
	if got := r.params(mSubmit); !reflect.DeepEqual(got, map[string]any{"transaction": map[string]any{"cbor": "84a0"}}) {
		t.Errorf("params %v", got)
	}
	if _, err := r.client().Submit(bg, nil); err == nil {
		t.Error("an empty transaction")
	}
	r.fixture(mSubmit, "submit_rejected")
	_, err = r.client().Submit(bg, []byte{1})
	if err == nil || errors.Is(err, chain.ErrSubmitOutcomeUnknown) || !strings.Contains(err.Error(), "3117") || !strings.Contains(err.Error(), "unknownOutputReferences") {
		t.Errorf("%v", err)
	}
}

// spec: SPO-Xconfirm-PR-008
func TestSubmitSaysWhenTheOutcomeIsUnknown(t *testing.T) {
	rpc := func(code string) answer {
		return answer{status: 400, body: `{"jsonrpc":"2.0","error":{"code":` + code + `,"message":"m"},"id": null}`}
	}
	for name, c := range map[string]struct {
		a       answer
		unknown bool
	}{
		"rejected":             {rpc("3100"), false},
		"does not decode":      {rpc("-32602"), false},
		"no such method":       {rpc("-32601"), false},
		"internal error":       {rpc("-32603"), true},
		"unexpected mempool":   {rpc("3997"), true},
		"code out of range":    {rpc("1000"), true},
		"gateway 401":          {answer{status: 401, body: "no key"}, false},
		"gateway 429":          {answer{status: 429, body: "slow"}, true},
		"gateway 502":          {answer{status: 502, body: "bad"}, true},
		"no id":                {answer{status: 200, body: `{"jsonrpc":"2.0","result":{},"id": null}`}, true},
		"not json":             {answer{status: 200, body: "ok"}, true},
		"null":                 {answer{status: 200, body: `{"jsonrpc":"2.0","result":null,"id": null}`}, true},
		"the connection drops": {answer{fn: func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }}, true},
	} {
		r := newRig(t).set(mSubmit, c.a)
		_, err := r.client().Submit(bg, []byte{1})
		if err == nil || errors.Is(err, chain.ErrSubmitOutcomeUnknown) != c.unknown {
			t.Errorf("%s: %v", name, err)
		}
		if n := r.count(mSubmit); n != 1 {
			t.Errorf("%s: submitted %d times", name, n)
		}
	}
	r := newRig(t)
	ctx, cancel := context.WithCancel(bg)
	r.set(mSubmit, answer{fn: func(_ http.ResponseWriter, q *http.Request) { cancel(); <-q.Context().Done() }})
	if _, err := r.client().Submit(ctx, []byte{1}); !errors.Is(err, chain.ErrSubmitOutcomeUnknown) {
		t.Errorf("cancelled after it left: %v", err)
	}
}

// spec: SPO-Xconfirm-IF-003, SPO-Xconfirm-INV-001
func TestTxStatus(t *testing.T) {
	other := "11" + tGA[2:]
	row := func(id, i string) string {
		return `{"transaction":{"id":"` + id + `"},"index":` + i + `,"address":"a","value":{"ada":{"lovelace":1}}}`
	}
	in := chain.OutRef{TxID: txID(t, other), Index: 4}
	q := chainport.TxStatusQuery{ID: txID(t, tTx), Outputs: 2, Inputs: []chain.OutRef{in}}
	r := newRig(t)
	ask := func(rows string, q chainport.TxStatusQuery) chain.Reading[chain.TxStatus] {
		t.Helper()
		v, err := r.result(mUtxo, "["+rows+"]").client().TxStatus(bg, q)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if st, ok := ask(row(tTx, "1"), q).Get(); !ok || st.State != chain.TxInBlock || st.HaveConfirmations || st.HaveBlockHeight {
		t.Errorf("an unspent output is a transaction in a block, at a depth Ogmios does not say: %+v", st)
	}
	if v := ask(row(other, "4"), q); !v.IsNone() {
		t.Errorf("an unspent input: %+v", v)
	}
	if v := ask("", q); !v.IsUnknown() {
		t.Errorf("neither: %+v", v)
	}
	q.Inputs = nil
	if v := ask("", q); !v.IsUnknown() {
		t.Errorf("no inputs known: %+v", v)
	}
	// Outputs and inputs are asked in one request: one ledger state.
	if refs, _ := r.params(mUtxo)["outputReferences"].([]any); len(refs) != 3 {
		t.Errorf("%v", refs)
	}
	q.Inputs = make([]chain.OutRef, maxResolveRefs)
	if v := ask("", q); !v.IsUnknown() {
		t.Errorf("too many inputs: %+v", v)
	}
}

func TestEvaluateTx(t *testing.T) {
	r := newRig(t).fixture(mEval, "evaluate")
	v, err := r.client().EvaluateTx(bg, []byte{0x84})
	got, ok := v.Get()
	want := []txport.EvaluatedRedeemer{{Tag: txbuild.RedeemProposing, Index: 0, Units: txbuild.ExUnits{Mem: 2000, Steps: 3000}},
		{Tag: txbuild.RedeemSpending, Index: 1, Units: txbuild.ExUnits{Mem: 4, Steps: 5}}}
	if err != nil || !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v %v", v, err)
	}
	r.fixture(mEval, "evaluate_script_failed")
	if v, err := r.client().EvaluateTx(bg, []byte{0x84}); !errors.Is(err, txport.ErrScriptFailed) || !v.IsUnknown() || !strings.Contains(err.Error(), "3012") {
		t.Errorf("%+v %v", v, err)
	}
	for _, bad := range []string{`[]`, `[{}]`, `[{"validator":{"index":0,"purpose":"new"},"budget":{"memory":1,"cpu":1}}]`, `[{"validator":{"index":0,"purpose":"mint"},"budget":{"memory":1}}]`} {
		r.result(mEval, bad)
		if v, err := r.client().EvaluateTx(bg, []byte{1}); err != nil || !v.IsUnknown() {
			t.Errorf("%s: %+v %v", bad, v, err)
		}
	}
}

// Review R10: a caller who waits for another's first network check is not held
// past his own cancellation.
//
// spec: SPO-Xconfirm-INV-101
func TestReviewWaitingForTheNetworkCheckCanBeCancelled(t *testing.T) {
	r := newRig(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	r.set(mGenesis, answer{fn: func(w http.ResponseWriter, _ *http.Request) {
		close(arrived)
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}})
	c := r.client(func(cfg *Config) { cfg.Timeout = 30 * time.Second })
	first, cancelFirst := context.WithCancel(context.Background())
	firstDone := make(chan error, 1)
	go func() { _, err := c.checkNetwork(first); firstDone <- err }()
	<-arrived
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	waited := make(chan error, 1)
	go func() { _, err := c.checkNetwork(ctx); waited <- err }()
	select {
	case err := <-waited:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the waiting caller was not released by its own deadline")
	}
	cancelFirst()
	<-firstDone
	close(release)
}
