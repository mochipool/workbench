package n2c

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
)

// Every read of the client against a real node: the check a new gouroboros
// needs, because the fixtures of this package are only as good as our reading
// of the wire. Set SPO_N2C_SOCKET to the socket of a Conway node on this
// machine and SPO_N2C_MAGIC to its network magic; a local cluster made with
// cardano-testnet is enough and touches no public network. Optional:
// SPO_N2C_POOL (hex id of a registered pool) and SPO_N2C_ADDRESS (an address
// that holds an output). It only reads.
func TestAgainstARealNode(t *testing.T) {
	socket := os.Getenv("SPO_N2C_SOCKET")
	if socket == "" {
		t.Skip("set SPO_N2C_SOCKET (and SPO_N2C_MAGIC) to run the client against a real node")
	}
	magic, err := strconv.ParseUint(os.Getenv("SPO_N2C_MAGIC"), 10, 32)
	if err != nil {
		t.Fatalf("SPO_N2C_MAGIC: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, err := Dial(ctx, Config{Address: socket, NetworkMagic: uint32(magic)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	show := func(name string, v any, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			return
		}
		b, _ := json.Marshal(v)
		if len(b) > 400 {
			b = append(b[:400], "..."...)
		}
		t.Logf("%s: %s", name, b)
	}
	tip, err := c.Tip(ctx)
	show("tip", tip, err)
	epoch, err := c.Epoch(ctx)
	show("epoch", epoch, err)
	synced, err := c.Synced(ctx)
	show("synced", synced, err)
	gen, err := c.Genesis(ctx)
	show("genesis", gen, err)
	pp, err := c.ProtocolParameters(ctx)
	show("protocol parameters", pp, err)

	acts, err := c.GovActions(ctx, nil)
	reading(t, "governance actions", acts, err)
	con, err := c.Constitution(ctx)
	reading(t, "constitution", con, err)
	com, err := c.CommitteeComposition(ctx)
	reading(t, "committee", com, err)
	member, err := c.CommitteeMember(ctx, governance.Credential{})
	reading(t, "a committee member who is none", member, err)
	for _, p := range []governance.Purpose{governance.PurposeCommittee, governance.PurposeConstitution, governance.PurposeHardFork, governance.PurposePParamUpdate} {
		last, err := c.LastEnacted(ctx, p)
		reading(t, "last enacted "+string(p), last, err)
	}
	dreps, err := c.DRepDistribution(ctx)
	reading(t, "DRep distribution", dreps, err)
	pools, err := c.PoolDistribution(ctx)
	reading(t, "pool distribution", pools, err)

	if s := os.Getenv("SPO_N2C_POOL"); s != "" {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 28 {
			t.Fatalf("SPO_N2C_POOL is not 56 hex digits: %v", err)
		}
		id := chain.PoolID(b)
		st, err := c.PoolState(ctx, id)
		reading(t, "pool state", st, err)
		info, err := c.PoolInfo(ctx, id)
		reading(t, "pool info", info, err)
		n, err := c.OpCertCounter(ctx, id)
		reading(t, "operational certificate counter", n, err)
	}
	if a := os.Getenv("SPO_N2C_ADDRESS"); a != "" {
		us, err := c.Utxos(ctx, chain.Address(a))
		show("outputs", us, err)
		if err == nil && len(us) == 0 {
			t.Error("no output at SPO_N2C_ADDRESS")
		}
	}
}

// reading fails when a node's answer was not understood. "None" is an answer.
func reading[T any](t *testing.T, name string, r chain.Reading[T], err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	if r.IsUnknown() {
		t.Errorf("%s is unknown: %s", name, r.Why())
		return
	}
	v, some := r.Get()
	b, _ := json.Marshal(v)
	if len(b) > 400 {
		b = append(b[:400], "..."...)
	}
	t.Logf("%s: found=%v %s", name, some, b)
}
