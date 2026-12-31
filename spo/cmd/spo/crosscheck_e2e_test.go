package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// The second chain provider and the cross-check of ADR 0006, through the
// binary's command tree with a loopback Koios stand-in and a loopback Ogmios
// stand-in. The Ogmios response shapes are those of its published schema, not
// recorded from a live service (docs/development/ogmios-unconfirmed.md).

const ogmiosLoopback = "127.0.0.1:2"

// crossStandIn answers the Koios stand-in's requests plus the account reads of
// both providers; every other Koios request goes to the embedded stand-in.
type crossStandIn struct {
	*koiosStandIn
	stake        string
	koiosRewards string // rewards_available as Koios states it
	koiosDown    bool
	og           func(method string) (string, bool) // Ogmios' result for a method; nil: down
	ogCalls      []string
}

func (c *crossStandIn) RoundTrip(req *http.Request) (*http.Response, error) {
	switch req.URL.Host {
	case ogmiosLoopback:
		var rq struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
		}
		if err := json.NewDecoder(req.Body).Decode(&rq); err != nil {
			c.t.Errorf("not a JSON-RPC request: %v", err)
		}
		c.ogCalls = append(c.ogCalls, rq.Method+" key="+req.Header.Get("dmtr-api-key"))
		if c.og == nil {
			return nil, fmt.Errorf("connection refused")
		}
		if result, ok := c.og(rq.Method); ok {
			return c.respond(200, []byte(`{"jsonrpc":"2.0","method":"`+rq.Method+`","result":`+result+`,"id":`+string(rq.ID)+`}`), req), nil
		}
		return c.respond(400, []byte(`{"jsonrpc":"2.0","error":{"code":-32601,"message":"Method not found."},"id":`+string(rq.ID)+`}`), req), nil
	case koiosLoopback:
		switch req.Method + " " + req.URL.Path {
		case "POST /api/v1/account_info":
			if c.koiosDown {
				return c.respond(503, []byte(`"unavailable"`), req), nil
			}
			return c.respond(200, []byte(`[{"stake_address":"`+c.stake+`","status":"registered","delegated_pool":null,"delegated_drep":null,"rewards_available":"`+c.koiosRewards+`","deposit":"2000000"}]`), req), nil
		case "GET /api/v1/proposal_list":
			return c.respond(200, []byte(`[]`), req), nil
		}
	}
	return c.koiosStandIn.RoundTrip(req)
}

// ogAccount is an Ogmios on preview, at a fresh tip, whose ledger has the stake
// address registered with these rewards.
func ogAccount(t *testing.T, stake, rewards string) func(string) (string, bool) {
	t.Helper()
	_, raw, err := chain.Bech32Decode(stake)
	if err != nil || len(raw) != 29 {
		t.Fatalf("%q: %v", stake, err)
	}
	return func(method string) (string, bool) {
		switch method {
		case "queryNetwork/genesisConfiguration":
			return `{"era":"shelley","networkMagic":2,"startTime":"2022-10-25T00:00:00Z"}`, true
		case "queryLedgerState/tip":
			return fmt.Sprintf(`{"slot":%d,"id":"%064x"}`, time.Now().Unix()-1666656000, 1), true
		case "queryLedgerState/eraSummaries":
			return `[{"start":{"time":{"seconds":0},"slot":0,"epoch":0},"parameters":{"epochLength":86400,"slotLength":{"milliseconds":1000},"safeZone":25920}}]`, true
		case "queryLedgerState/epoch":
			return `1483`, true
		case "queryLedgerState/governanceProposals":
			return `[]`, true
		case "queryLedgerState/rewardAccountSummaries":
			return fmt.Sprintf(`[{"from":"verificationKey","credential":"%x","rewards":{"ada":{"lovelace":%s}},"deposit":{"ada":{"lovelace":2000000}}}]`, raw[1:], rewards), true
		}
		return "", false
	}
}

type crossRig struct {
	t     *testing.T
	dir   string
	stand *crossStandIn
	payer string
}

func newCrossRig(t *testing.T, toml string) *crossRig {
	t.Helper()
	dir := copyWorkspace(t)
	out, err := withPass(t, dir, testPass, "wallet", "new", stakeWalletName, "--stake")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var stakeAddr string
	for _, m := range addrLine.FindAllStringSubmatch(out, -1) {
		if m[1] == "Stake address" {
			stakeAddr = m[2]
		}
	}
	if stakeAddr == "" {
		t.Fatalf("no stake address in:\n%s", out)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &crossStandIn{koiosStandIn: &koiosStandIn{t: t}, stake: stakeAddr, koiosRewards: "0"}
	old := http.DefaultTransport
	http.DefaultTransport = st
	t.Cleanup(func() { http.DefaultTransport = old })
	return &crossRig{t: t, dir: dir, stand: st, payer: stakeWalletName + ".payment"}
}

const bothProviders = "network = \"preview\"\nmode = \"light\"\n[koios]\nurl = \"http://" + koiosLoopback + "/api/v1\"\n[ogmios]\nurl = \"http://" + ogmiosLoopback + "\"\n[provider]\nsame_host_ok = true\n"

func (r *crossRig) dereg(extra ...string) (string, error) {
	r.t.Helper()
	return withPass(r.t, r.dir, testPass, append([]string{"stake", "deregister", stakeWalletName, r.payer, "--yes", "--shelley-genesis", writeGenesis(r.t)}, extra...)...)
}

// spec: SPO-08b-EXT-001, SPO-08a-EXT-001
func TestStakeDeregisterWithTwoProvidersNeedsNoSingleSourceFlag(t *testing.T) {
	r := newCrossRig(t, bothProviders)
	r.stand.og = ogAccount(t, r.stand.stake, "0")

	// (a) both answer and agree: no flag, no warning, both sources named.
	out, err := r.dereg()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "Stake deregistration", "refund       2.000000 ADA", "koios preview", "ogmios preview")
	if strings.Contains(out, "WARNING") || strings.Contains(out, "ONE source") {
		t.Errorf("agreement must not warn:\n%s", out)
	}
	if len(r.stand.submitted) != 1 {
		t.Fatalf("%d submissions", len(r.stand.submitted))
	}
	// Ogmios states the deposit, so it does not rest on Koios alone.
	if strings.Contains(out, "does not state deposits") {
		t.Errorf("both sources state the deposit:\n%s", out)
	}
	// The API key is a header, and none is stored here.
	for _, c := range r.stand.ogCalls {
		if !strings.HasSuffix(c, "key=") {
			t.Errorf("unexpected API key on %s", c)
		}
	}
}

// spec: SPO-08b-EXT-001
func TestStakeDeregisterRefusesWhenTheProvidersDisagree(t *testing.T) {
	r := newCrossRig(t, bothProviders)
	r.stand.og = ogAccount(t, r.stand.stake, "7000000") // Ogmios says there are rewards, Koios says none

	// (b) disagreement: refused with both answers, nothing submitted.
	out, err := r.dereg()
	if err == nil {
		t.Fatalf("a disagreement was accepted:\n%s", out)
	}
	for _, want := range []string{"disagree", "koios preview says registered, rewards 0 lovelace", "ogmios preview says registered, rewards 7000000 lovelace"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q missing from: %v", want, err)
		}
	}
	// Not even --single-source overrides a disagreement.
	if out, err = r.dereg("--single-source"); err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Fatalf("--single-source went past a disagreement: %v\n%s", err, out)
	}
	if len(r.stand.submitted) != 0 {
		t.Fatal("a refused deregistration was submitted")
	}
}

// spec: SPO-08b-EXT-001
func TestStakeDeregisterRefusesWhenTheSecondProviderIsDown(t *testing.T) {
	r := newCrossRig(t, bothProviders)
	r.stand.og = nil // connection refused

	// (c) the second source is unknown: refused, naming both.
	out, err := r.dereg()
	if err == nil {
		t.Fatalf("an unknown second source was accepted:\n%s", out)
	}
	for _, want := range []string{"koios preview says registered", "ogmios preview did not answer", "--single-source"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q missing from: %v", want, err)
		}
	}
	if len(r.stand.submitted) != 0 {
		t.Fatal("submitted")
	}

	// (d) --single-source still works, and still warns.
	out, err = r.dereg("--single-source")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "WARNING", "ONE source", "--single-source")
	if len(r.stand.submitted) != 1 {
		t.Fatalf("%d submissions", len(r.stand.submitted))
	}
}

// With one provider only, today's behaviour: the flag is required.
func TestStakeDeregisterWithOneProviderIsUnchanged(t *testing.T) {
	r := newCrossRig(t, "network = \"preview\"\nmode = \"light\"\n[koios]\nurl = \"http://"+koiosLoopback+"/api/v1\"\n")
	out, err := r.dereg()
	if err == nil || !strings.Contains(err.Error(), "--single-source") {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(r.stand.ogCalls) != 0 {
		t.Fatal("Ogmios was asked though it is not configured")
	}
}

// spec: SPO-Cconf-INV-007
func TestCapabilitiesShowWhichReadsHaveASecondSource(t *testing.T) {
	r := newCrossRig(t, bothProviders)
	out, err := withPass(t, r.dir, testPass, "capabilities")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "reward-account-crosscheck", "pool-state-crosscheck", "drep-state-crosscheck", "ogmios preview")
	if !regexp.MustCompile(`(?m)^  opcert-counter-crosscheck\s+ogmios preview`).MatchString(out) {
		t.Errorf("the opcert counter has no second source:\n%s", out)
	}
	one := newCrossRig(t, "network = \"preview\"\nmode = \"light\"\n[koios]\nurl = \"http://"+koiosLoopback+"/api/v1\"\n")
	out, err = withPass(t, one.dir, testPass, "capabilities")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "no second independent reward-account source", "spo provider set demeter")
}

// An Ogmios-only workspace wires what the adapter can answer and says why the
// rest is absent: the pool import is a capability it does not have.
func TestOgmiosOnlyWorkspaceNamesWhatItCannotDo(t *testing.T) {
	r := newCrossRig(t, "network = \"preview\"\nmode = \"light\"\n[ogmios]\nurl = \"http://"+ogmiosLoopback+"\"\n")
	out, err := withPass(t, r.dir, testPass, "capabilities")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	have, lacks, ok := strings.Cut(out, "Not available:")
	if !ok {
		t.Fatalf("nothing is absent:\n%s", out)
	}
	for _, c := range []string{"tip", "sync-check", "opcert-counter", "protocol-parameters", "utxo", "reward-account", "pool-state", "drep-state", "tx-submit", "constitution"} {
		if !regexp.MustCompile(`(?m)^  ` + c + `\s+ogmios preview`).MatchString(have) {
			t.Errorf("no %s from Ogmios in:\n%s", c, have)
		}
	}
	mustHave(t, lacks, "pool-info", "Ogmios does not say whether a pool is retiring", "reward-account-crosscheck", "only one provider is configured")
	// One provider corroborates nothing: the flag is required.
	r.stand.og = ogAccount(t, r.stand.stake, "0")
	if out, err := r.dereg(); err == nil || !strings.Contains(err.Error(), "--single-source") {
		t.Errorf("%v\n%s", err, out)
	}
}

// The order of preference puts Ogmios first: it answers and Koios is the second
// source, also in the text of a disagreement.
func TestProviderOrderPutsOgmiosFirst(t *testing.T) {
	r := newCrossRig(t, bothProviders+"order = \"ogmios,koios\"\n")
	out, err := withPass(t, r.dir, testPass, "capabilities")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, re := range []string{`(?m)^  reward-account\s+ogmios preview`, `(?m)^  reward-account-crosscheck\s+koios preview`, `(?m)^  pool-state\s+ogmios preview`,
		`(?m)^  opcert-counter\s+ogmios preview`, `(?m)^  opcert-counter-crosscheck\s+koios preview`, `(?m)^  pool-info\s+koios preview`} {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Errorf("no match for %s in:\n%s", re, out)
		}
	}
	r.stand.og = ogAccount(t, r.stand.stake, "7000000")
	out, err = r.dereg()
	if err == nil || !strings.Contains(err.Error(), "ogmios preview says registered, rewards 7000000 lovelace") || !strings.Contains(err.Error(), "koios preview says registered, rewards 0 lovelace") {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(r.stand.submitted) != 0 {
		t.Fatal("submitted")
	}
}

// An endpoint of another network, or one whose tip is old, corroborates nothing.
func TestAnOgmiosOfAnotherNetworkOrAStaleOneIsNoSecondSource(t *testing.T) {
	for name, c := range map[string]struct{ method, result, want string }{
		"another network": {"queryNetwork/genesisConfiguration", `{"era":"shelley","networkMagic":1,"startTime":"2022-10-25T00:00:00Z"}`, "another network"},
		"stale":           {"queryLedgerState/tip", `{"slot":1000,"id":"ab"}`, "stale"},
	} {
		r := newCrossRig(t, bothProviders)
		good := ogAccount(t, r.stand.stake, "0")
		r.stand.og = func(method string) (string, bool) {
			if method == c.method {
				return c.result, true
			}
			return good(method)
		}
		out, err := r.dereg()
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "--single-source") || len(r.stand.submitted) != 0 {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

// The same provider cannot be both ends of a cross-check.
func TestSameProviderTwiceIsRejected(t *testing.T) {
	r := newCrossRig(t, "network = \"preview\"\nmode = \"light\"\n[koios]\n[provider]\norder = \"koios,koios\"\n")
	out, err := withPass(t, r.dir, testPass, "capabilities")
	if err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// The second provider is named, ordered and given its API key through the
// commands, by the word demeter, and the key reaches the endpoint as a header
// and nowhere else.
func TestProviderCommandsForTheSecondProvider(t *testing.T) {
	r := newCrossRig(t, "network = \"preview\"\nmode = \"light\"\n[koios]\nurl = \"http://"+koiosLoopback+"/api/v1\"\n")
	out, err := exec(t, &fakeTerm{lines: []string{"y"}}, "-C", r.dir, "provider", "set", "demeter", "--url", "http://"+ogmiosLoopback+"/v6/")
	if err != nil || !strings.Contains(out, "third-party") {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, bad := range []struct {
		args []string
		want string
	}{
		{[]string{"dolos"}, "unknown provider"},
		{[]string{"blockfrost"}, "spo provider set demeter"},
		{[]string{"demeter"}, "no default endpoint"},
		{[]string{"ogmios"}, "no default endpoint"},
		{[]string{"demeter", "--url", "http://ogmios.example"}, "must be https"},
		{[]string{"demeter", "--url", "https://dmtr_ogmios1SECRET.ogmios.example"}, "API key in its host name"},
		{[]string{"ogmios", "--url", "https://ogmios.example/?key=SECRET"}, "must not carry"},
	} {
		out, err := exec(t, nil, append([]string{"-C", r.dir, "provider", "set", "--yes"}, bad.args...)...)
		if err == nil || !strings.Contains(err.Error(), bad.want) || strings.Contains(out+err.Error(), "SECRET") {
			t.Errorf("%v: %v\n%s", bad.args, err, out)
		}
	}
	toml, _ := os.ReadFile(filepath.Join(r.dir, "config.toml"))
	if !strings.Contains(string(toml), "[ogmios]") || !strings.Contains(string(toml), `url = "http://`+ogmiosLoopback+`/v6"`) {
		t.Fatalf("config.toml:\n%s", toml)
	}
	if _, err := exec(t, nil, "-C", r.dir, "provider", "order", "koios", "koios"); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("the same provider twice in the order: %v", err)
	}
	if out, err := exec(t, nil, "-C", r.dir, "provider", "order", "koios", "demeter"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// The stand-ins are both on the loopback, which is one host: acknowledged
	// the way an operator would (the setting survives the provider commands).
	f, ferr := os.OpenFile(filepath.Join(r.dir, "config.toml"), os.O_APPEND|os.O_WRONLY, 0o600)
	if ferr != nil {
		t.Fatal(ferr)
	}
	f.WriteString("same_host_ok = true\n")
	f.Close()

	const apiKey = "dmtr_ogmios1SECRET0123456789"
	tf, tfd := fdIn(t, apiKey+"\n")
	defer tf.Close()
	pf, pfd := fdIn(t, testPass+"\n")
	defer pf.Close()
	out, err = exec(t, nil, "-C", r.dir, "--passphrase-fd", pfd, "provider", "token", "set", "demeter", "--token-fd", tfd)
	if err != nil || !strings.Contains(out, "Demeter API token is stored") {
		t.Fatalf("%v\n%s", err, out)
	}
	notLeaked(t, out, apiKey)
	if raw, _ := os.ReadFile(filepath.Join(r.dir, cli.WorkspaceFile)); bytes.Contains(raw, []byte(apiKey)) {
		t.Error("the API key is in the workspace file in the clear")
	}
	if toml, _ := os.ReadFile(filepath.Join(r.dir, "config.toml")); strings.Contains(string(toml), apiKey) {
		t.Error("the API key is in config.toml")
	}

	r.stand.og = ogAccount(t, r.stand.stake, "0")
	out, err = r.dereg()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	notLeaked(t, out, apiKey)
	if len(r.stand.ogCalls) == 0 {
		t.Fatal("Ogmios was not asked")
	}
	for _, c := range r.stand.ogCalls {
		if !strings.HasSuffix(c, "key="+apiKey) {
			t.Errorf("the API key was not sent as the header: %s", c)
		}
	}
	if out, err := withPass(t, r.dir, testPass, "provider", "token", "clear", "ogmios"); err != nil || !strings.Contains(out, "removed") {
		t.Errorf("%v\n%s", err, out)
	}
}

// A workspace of before the removal of Blockfrost: the command that needs a
// provider says what to do, doing it repairs config.toml, and the token that is
// still stored neither stops the workspace from opening nor is sent anywhere.
func TestAWorkspaceThatUsedBlockfrostIsLedToTheReplacement(t *testing.T) {
	const old = "network = \"preview\"\nmode = \"light\"\n[koios]\nurl = \"http://" + koiosLoopback + "/api/v1\"\n"
	// The record an earlier version stored: a provider.token named "blockfrost".
	r := newCrossRig(t, old+"[ogmios]\nurl = \"http://"+ogmiosLoopback+"\"\ntoken_record = \"blockfrost\"\n")
	tf, tfd := fdIn(t, "previewProjectIdSECRET0123456789\n")
	defer tf.Close()
	pf, pfd := fdIn(t, testPass+"\n")
	defer pf.Close()
	if out, err := exec(t, nil, "-C", r.dir, "--passphrase-fd", pfd, "provider", "token", "set", "ogmios", "--token-fd", tfd); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := withPass(t, r.dir, testPass, "wallet", "list"); err != nil {
		t.Fatalf("the workspace does not open: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(r.dir, "config.toml"), []byte(old+"[blockfrost]\n[provider]\norder = \"blockfrost,koios\"\nsame_host_ok = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"capabilities"}, {"provider", "order", "koios"}} {
		if _, err := exec(t, nil, append([]string{"-C", r.dir}, args...)...); err == nil || !strings.Contains(err.Error(), "Blockfrost support was removed") || !strings.Contains(err.Error(), "spo provider set demeter") {
			t.Fatalf("%v: %v", args, err)
		}
	}
	out, err := exec(t, nil, "-C", r.dir, "provider", "set", "demeter", "--url", "http://"+ogmiosLoopback, "--yes")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "spo provider token clear blockfrost")
	if toml, _ := os.ReadFile(filepath.Join(r.dir, "config.toml")); strings.Contains(string(toml), "blockfrost") || !strings.Contains(string(toml), "same_host_ok = true") {
		t.Fatalf("config.toml:\n%s", toml)
	}
	r.stand.og = ogAccount(t, r.stand.stake, "0")
	if out, err := r.dereg(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, c := range r.stand.ogCalls {
		if !strings.HasSuffix(c, "key=") {
			t.Errorf("the token of the removed provider was sent: %s", c)
		}
	}
	if out, err := withPass(t, r.dir, testPass, "provider", "token", "clear", "blockfrost"); err != nil || !strings.Contains(out, "removed") {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := withPass(t, r.dir, testPass, "provider", "token", "set", "blockfrost"); err == nil {
		t.Errorf("a token for a removed provider was taken:\n%s", out)
	}
}

// When same_host_ok let two sources of a cross-check share a host and the
// command relied on that cross-check, the transaction summary says so, and so
// does spo capabilities.
//
// spec: ADR 0006 (same_host_ok is stated where it was relied on)
func TestSharedHostIsStatedInTheSummaryAndInCapabilities(t *testing.T) {
	r := newCrossRig(t, bothProviders)
	r.stand.og = ogAccount(t, r.stand.stake, "0")
	out, err := r.dereg()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "the two sources share a host", "independence acknowledged in config.toml")
	caps, err := withPass(t, r.dir, testPass, "capabilities")
	if err != nil {
		t.Fatalf("%v\n%s", err, caps)
	}
	mustHave(t, caps, "same_host_ok = true", "In use now:", "independence acknowledged in config.toml")
}
