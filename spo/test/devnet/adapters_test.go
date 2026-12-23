package devnet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/native/n2c"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// reader is what both adapters can be asked.
type reader interface {
	chainport.TipReader
	chainport.SyncChecker
	chainport.ProtocolParametersReader
	chainport.UtxoReader
	chainport.UtxoResolver
	chainport.RewardAccountReader
	chainport.TxSubmitter
	chainport.TxStatusReader
	chainport.OpCertCounterReader
	PoolState(context.Context, chain.PoolID) (chain.Reading[chain.PoolState], error)
	DRepState(context.Context, chain.DRepID) (chain.Reading[chain.DRepState], error)
	Constitution(context.Context) (chain.Reading[governance.Constitution], error)
	GovActions(context.Context, *governance.ActionID) (chain.Reading[[]governance.ActionState], error)
	CommitteeMember(context.Context, governance.Credential) (chain.Reading[governance.CommitteeMember], error)
	Epoch(context.Context) (uint64, error)
}

// both runs f against each adapter that is configured.
func both(t *testing.T, f func(t *testing.T, r reader)) {
	t.Run("node", func(t *testing.T) { f(t, theNode(t)) })
	t.Run("ogmios", func(t *testing.T) { f(t, theOgmios(t)) })
}

func TestTheAdaptersReadTheChain(t *testing.T) {
	both(t, func(t *testing.T, r reader) {
		ctx := t.Context()
		if ok, err := r.Synced(ctx); err != nil || !ok {
			t.Fatalf("synced: %v %v", ok, err)
		}
		a, err := r.Tip(ctx)
		if err != nil || a.Slot == 0 {
			t.Fatalf("tip: %+v %v", a, err)
		}
		epoch, err := r.Epoch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		pp, err := r.ProtocolParameters(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if pp.TxFeePerByte == 0 || pp.TxFeeFixed == 0 || pp.CoinsPerUTxOByte == 0 || pp.StakeAddressDeposit == 0 || pp.StakePoolDeposit == 0 ||
			pp.DRepDeposit == 0 || pp.GovActionDeposit == 0 || pp.MaxTxSize == 0 || pp.MaxValueSize == 0 || pp.ProtocolMajor < 9 ||
			pp.MinFeeRefScriptCostPerByte.Num == 0 || pp.MinPoolCost == 0 || pp.PoolRetireMaxEpoch == 0 {
			t.Errorf("a parameter is not stated: %+v", pp)
		}
		if pp.Epoch < epoch {
			t.Errorf("the parameters are of epoch %d, the epoch is %d", pp.Epoch, epoch)
		}
		t.Logf("tip %+v, epoch %d, protocol %d.%d", a, epoch, pp.ProtocolMajor, pp.ProtocolMinor)
		if c, err := r.Constitution(ctx); err != nil {
			t.Error(err)
		} else if v, ok := c.Get(); !ok || v.Anchor.URL == "" {
			t.Errorf("constitution: %+v", c)
		}
		if as, err := r.GovActions(ctx, nil); err != nil || as.IsUnknown() {
			t.Errorf("governance actions: %+v %v", as, err)
		}
		// A pool, a stake key and a DRep nobody has.
		nobody := [28]byte{0xde, 0xad, 1}
		if p, err := r.PoolState(ctx, chain.PoolID(nobody)); err != nil || !p.IsNone() {
			t.Errorf("a pool that does not exist: %+v %v", p, err)
		}
		if d, err := r.DRepState(ctx, chain.DRepID{Hash: nobody}); err != nil || !d.IsNone() {
			t.Errorf("a DRep that does not exist: %+v %v", d, err)
		}
		hrp, header := "stake_test", byte(0xe0)
		if network(t) == "mainnet" {
			hrp, header = "stake", 0xe1
		}
		sa, err := chain.Bech32Encode(hrp, append([]byte{header}, nobody[:]...))
		if err != nil {
			t.Fatal(err)
		}
		_, isNode := r.(*n2c.Client)
		if a, err := r.RewardAccount(ctx, chain.StakeAddress(sa)); err != nil || (isNode && !a.IsNone()) || (!isNode && !a.IsUnknown()) {
			// Ogmios leaves out an idle account too, so it may not say "none"
			// (SPO-Xchain-INV-748).
			t.Errorf("a stake key that is not registered: %+v %v", a, err)
		}
		ref := chain.OutRef{TxID: chain.TxID{1, 2, 3}}
		if m, err := r.ResolveUtxos(ctx, []chain.OutRef{ref}); err != nil || !m[ref].IsNone() {
			t.Errorf("an output that does not exist: %+v %v", m, err)
		}
		if st, err := r.TxStatus(ctx, chainport.TxStatusQuery{ID: ref.TxID, Depth: 3}); err != nil || !st.IsUnknown() {
			t.Errorf("a transaction that does not exist: %+v %v", st, err)
		} else {
			t.Log(st.Why())
		}
		// Refused, and known to be refused: nothing was submitted. A cardano-node
		// hangs up on bytes it cannot decode and gives no reason, so there the
		// adapter can only say that the outcome is not known.
		for i, tx := range [][]byte{{0x80}, {0x84, 0xa0, 0xa0, 0xf5, 0xf6}} {
			hungUp := isNode && i == 1
			if _, err := r.Submit(ctx, tx); err == nil || errors.Is(err, chain.ErrSubmitOutcomeUnknown) != hungUp {
				t.Errorf("a transaction that is none (%x): %v", tx, err)
			} else {
				t.Log(err)
			}
		}
	})
}

// The chain can be followed over a WebSocket: what --wait-confirmations needs.
func TestOgmiosFollows(t *testing.T) {
	c := theOgmios(t)
	if err := c.Follow(bounded(t, time.Minute)); err != nil {
		t.Fatal(err)
	}
}

// The two decoders say the same of the same ledger, for the pools and stake keys
// the private network began with.
func TestTheAdaptersAgree(t *testing.T) {
	n, o := theNode(t), theOgmios(t)
	ctx := t.Context()
	pools, stake := genesisPools(t)
	np, err := n.ProtocolParameters(ctx)
	if err != nil {
		t.Fatal(err)
	}
	op, err := o.ProtocolParameters(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if op.Epoch == np.Epoch {
		np.Raw, op.Raw = nil, nil
		if !reflect.DeepEqual(np, op) {
			t.Errorf("protocol parameters\nnode   %+v\nogmios %+v", np, op)
		}
	}
	cp := cardanoCLI(t, "query", "protocol-parameters")
	for k, v := range map[string]uint64{"txFeePerByte": uint64(np.TxFeePerByte), "txFeeFixed": uint64(np.TxFeeFixed), "utxoCostPerByte": uint64(np.CoinsPerUTxOByte),
		"stakePoolDeposit": uint64(np.StakePoolDeposit), "stakeAddressDeposit": uint64(np.StakeAddressDeposit), "dRepDeposit": uint64(np.DRepDeposit),
		"govActionDeposit": uint64(np.GovActionDeposit), "maxTxSize": np.MaxTxSize, "maxValueSize": np.MaxValueSize, "minPoolCost": uint64(np.MinPoolCost), "poolRetireMaxEpoch": np.PoolRetireMaxEpoch} {
		if got, _ := cp[k].(float64); got != float64(v) {
			t.Errorf("%s: cardano-cli says %v, the node adapter %d", k, cp[k], v)
		}
	}
	for _, p := range pools {
		a, e1 := n.PoolState(ctx, p)
		b, e2 := o.PoolState(ctx, p)
		x, ok1 := a.Get()
		y, ok2 := b.Get()
		if e1 != nil || e2 != nil || !ok1 || !ok2 {
			t.Errorf("pool %s: %v %v %v %v", p.Bech32(), a, e1, b, e2)
			continue
		}
		if x.Pledge != y.Pledge || x.Cost != y.Cost || x.MetaURL != y.MetaURL || x.MetaHash != y.MetaHash || x.RewardAddress != y.RewardAddress {
			t.Errorf("pool %s\nnode   %+v\nogmios %+v", p.Bech32(), x, y)
		}
		t.Logf("pool %s\nnode   %+v\nogmios %+v", p.Bech32(), x, y)
		c1, e1 := n.OpCertCounter(ctx, p)
		c2, e2 := o.OpCertCounter(ctx, p)
		if e1 != nil || e2 != nil || c1.IsUnknown() || c2.IsUnknown() {
			t.Errorf("counter of %s: %v %v %v %v", p.Bech32(), c1, e1, c2, e2)
		}
	}
	for s, p := range stake {
		a, e1 := n.RewardAccount(ctx, s)
		b, e2 := o.RewardAccount(ctx, s)
		x, ok1 := a.Get()
		y, ok2 := b.Get()
		if e1 != nil || e2 != nil || !ok1 || !ok2 {
			t.Errorf("%s: %v %v %v %v", s, a, e1, b, e2)
			continue
		}
		if d, _ := x.DelegatedPool.Get(); d != p {
			t.Errorf("%s: delegated to %x", s, d)
		}
		if d, _ := y.DelegatedPool.Get(); d != p {
			t.Errorf("%s: ogmios: delegated to %x", s, d)
		}
		if x.Deposit != y.Deposit || x.VoteDelegation != y.VoteDelegation {
			t.Errorf("%s\nnode   %+v\nogmios %+v", s, x, y)
		}
	}
	// the committee member and the DRep of the genesis
	cc := cardanoCLI(t, "conway", "query", "committee-state")
	for name := range cc["committee"].(map[string]any) {
		h, err := hex.DecodeString(name[len("keyHash-"):])
		if err != nil || len(h) != 28 {
			t.Fatal(name)
		}
		cold := governance.Credential{Hash: [28]byte(h)}
		a, e1 := n.CommitteeMember(ctx, cold)
		b, e2 := o.CommitteeMember(ctx, cold)
		x, ok1 := a.Get()
		y, ok2 := b.Get()
		// The genesis gives a term without an end: unknown on both, each in its
		// own words.
		if x.Expiry.IsUnknown() && y.Expiry.IsUnknown() {
			x.Expiry = y.Expiry
		}
		if e1 != nil || e2 != nil || !ok1 || !ok2 || !reflect.DeepEqual(x, y) {
			t.Errorf("committee member\nnode   %+v %v\nogmios %+v %v", a, e1, b, e2)
		}
	}
}

// The same transaction twice. The node's answer the second time is that its inputs
// are spent: it is most likely in a block already, and whoever reads "rejected"
// would pay again.
//
// spec: SPO-Xchain-INV-753
func TestASecondSubmissionIsNotARejection(t *testing.T) {
	state := private(t)
	if _, err := os.Stat(filepath.Join(state, "faucet.skey")); err != nil {
		t.Skip(err)
	}
	dir, err := os.MkdirTemp(state, "twice")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	in := func(name string) string { return "/state/" + filepath.Base(dir) + "/" + name }
	script(t, "cli", "conway", "key", "verification-key", "--signing-key-file", "/state/faucet.skey", "--verification-key-file", in("vkey"))
	addr := strings.TrimSpace(script(t, "cli", "conway", "address", "build", "--payment-verification-key-file", in("vkey")))
	for ref := range cardanoCLI(t, "conway", "query", "utxo", "--output-json", "--address", addr) {
		script(t, "cli", "conway", "transaction", "build", "--tx-in", ref, "--change-address", addr, "--out-file", in("body"))
		break
	}
	script(t, "cli", "conway", "transaction", "sign", "--tx-body-file", in("body"), "--signing-key-file", "/state/faucet.skey", "--out-file", in("tx"))
	b, err := os.ReadFile(filepath.Join(dir, "tx"))
	if err != nil {
		t.Fatal(err)
	}
	var env struct{ CborHex string }
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	tx, err := hex.DecodeString(env.CborHex)
	if err != nil {
		t.Fatal(err)
	}
	id, err := theNode(t).Submit(t.Context(), tx)
	if err != nil {
		t.Fatal(err)
	}
	for when, wait := range map[string]func(){"at once": func() {}, "from a block": func() { located(t, id, 2) }} {
		wait()
		for name, r := range map[string]reader{"node": theNode(t), "ogmios": theOgmios(t)} {
			_, err := r.Submit(t.Context(), tx)
			t.Logf("%s, %s: %v", when, name, err)
			if !errors.Is(err, chain.ErrSubmitOutcomeUnknown) || !strings.Contains(err.Error(), "inputs are spent") {
				t.Errorf("%s, %s: %v", when, name, err)
			}
			var rej *n2c.RejectedError
			if errors.As(err, &rej) {
				t.Logf("%x", rej.CBOR)
			}
		}
	}
}

// located is what both adapters say of a transaction that is in a block.
func located(t *testing.T, id chain.TxID, depth uint64) chain.TxStatus {
	t.Helper()
	n := theNode(t)
	var got chain.TxStatus
	until(t, id.String()+" in a block", 2*time.Minute, func() bool {
		r, err := n.TxStatus(t.Context(), chainport.TxStatusQuery{ID: id, Outputs: 1, Depth: depth})
		if err != nil {
			t.Fatal(err)
		}
		st, ok := r.Get()
		got = st
		return ok && st.State == chain.TxInBlock && st.Confirmations >= depth
	})
	if r, err := theOgmios(t).TxStatus(t.Context(), chainport.TxStatusQuery{ID: id, Outputs: 1}); err != nil {
		t.Error(err)
	} else if st, ok := r.Get(); !ok || st.State != chain.TxInBlock {
		t.Logf("ogmios: %+v (%s): outputs may be spent", st, r.Why())
	}
	return got
}
