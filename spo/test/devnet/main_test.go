// Package devnet runs spo against a real cardano-node and a real Ogmios: the two
// chain adapters side by side, and the operator's journeys with the real binary.
//
//	eval "$(tools/devnet.sh up /tmp/devnet)"
//	cd spo && go test -count=1 -v -timeout 60m ./test/devnet/
//
// Without the variables the script prints, every test skips. The reads and the
// refusals of the Ogmios adapter also run against a hosted endpoint, which needs
// SPO_TEST_OGMIOS_URL alone (and SPO_TEST_OGMIOS_KEY). See
// docs/development/real-service-tests.md.
package devnet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/native/n2c"
	"github.com/mochipool/workbench/spo/internal/adapters/ogmios"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/test/leakguard"
	"github.com/mochipool/workbench/spo/test/netguard"
)

// builtDir holds the binary that the operator's journeys built (operator_test.go,
// Linux only), and is empty where they do not run.
var builtDir string

func TestMain(m *testing.M) {
	code := leakguard.Run(func() int { return netguard.Run(m) })
	if builtDir != "" {
		os.RemoveAll(builtDir)
	}
	os.Exit(code)
}

// need is the value of a variable, or a skip that says what is missing.
func need(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Skipf("no real chain to test with: %s is not set (tools/devnet.sh up DIR prints it; docs/development/real-service-tests.md)", name)
	}
	return v
}

func magic(t *testing.T) uint32 {
	t.Helper()
	v := os.Getenv("SPO_TEST_NETWORK_MAGIC")
	if v == "" {
		return 2
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		t.Fatalf("SPO_TEST_NETWORK_MAGIC: %v", err)
	}
	return uint32(n)
}

// network is the name spo has for the magic. A private network has preview's.
func network(t *testing.T) string {
	switch magic(t) {
	case 764824073:
		return "mainnet"
	case 1:
		return "preprod"
	}
	return "preview"
}

func theNode(t *testing.T) *n2c.Client {
	t.Helper()
	return nodeAt(t, need(t, "SPO_TEST_NODE_SOCKET"))
}

func nodeAt(t *testing.T, socket string) *n2c.Client {
	t.Helper()
	c, err := n2c.Dial(t.Context(), n2c.Config{Address: socket, NetworkMagic: magic(t), Network: network(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func theOgmios(t *testing.T) *ogmios.Client {
	t.Helper()
	cfg := ogmios.Config{URL: need(t, "SPO_TEST_OGMIOS_URL"), NetworkMagic: magic(t), Network: network(t)}
	if k := os.Getenv("SPO_TEST_OGMIOS_KEY"); k != "" {
		cfg.Token = secret.Take([]byte(k))
		t.Cleanup(cfg.Token.Destroy)
	}
	c, err := ogmios.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// private is the state directory of tools/devnet.sh: what only a network of one's
// own can be asked, or have done to it.
func private(t *testing.T) string { t.Helper(); return need(t, "SPO_TEST_DEVNET_STATE") }

// script runs tools/devnet.sh.
func script(t *testing.T, cmd string, args ...string) string {
	t.Helper()
	c := osexec.Command("../../../tools/devnet.sh", append([]string{cmd, private(t)}, args...)...)
	var stderr strings.Builder
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		t.Fatalf("devnet.sh %s %v: %v\n%s%s", cmd, args, err, out, stderr.String())
	}
	return string(out)
}

// cardanoCLI is a query of cardano-cli against the same node: the third opinion.
func cardanoCLI(t *testing.T, args ...string) map[string]any {
	t.Helper()
	out := script(t, "cli", args...)
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("cardano-cli %v: %v\n%s", args, err, out)
	}
	return v
}

// genesisPools are the pools and the stake keys of the private network's genesis.
func genesisPools(t *testing.T) (pools []chain.PoolID, stake map[chain.StakeAddress]chain.PoolID) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(private(t), "genesis", "shelley-genesis.json"))
	if err != nil {
		t.Fatal(err)
	}
	// cardano-cli up to 11.2 writes them under "staking"; from 11.7 (the ledger
	// of cardano-node 11.2) that is empty and they are under "extraConfig".
	var g struct {
		Staking struct {
			Pools map[string]json.RawMessage
			Stake map[string]string
		}
		ExtraConfig struct {
			StakePools       struct{ Data map[string]json.RawMessage }
			StakeCredentials struct{ Data map[string]string }
		}
	}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Staking.Pools) == 0 {
		g.Staking.Pools, g.Staking.Stake = g.ExtraConfig.StakePools.Data, g.ExtraConfig.StakeCredentials.Data
	}
	hash := func(s string) (h [28]byte) {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 28 {
			t.Fatalf("%q in the genesis: %v", s, err)
		}
		return [28]byte(b)
	}
	for p := range g.Staking.Pools {
		pools = append(pools, chain.PoolID(hash(p)))
	}
	stake = map[chain.StakeAddress]chain.PoolID{}
	for k, p := range g.Staking.Stake {
		h := hash(k)
		a, err := chain.Bech32Encode("stake_test", append([]byte{0xe0}, h[:]...))
		if err != nil {
			t.Fatal(err)
		}
		stake[chain.StakeAddress(a)] = chain.PoolID(hash(p))
	}
	if len(pools) == 0 || len(stake) == 0 {
		t.Fatal("the genesis names no pools")
	}
	return pools, stake
}

// until asks again until ok, for at most d.
func until(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !ok(); time.Sleep(500 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not within %s", what, d)
		}
	}
}

func bounded(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), d)
	t.Cleanup(cancel)
	return ctx
}
