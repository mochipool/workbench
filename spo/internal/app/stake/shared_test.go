package stake

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	stk "github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

func sharedRig(t *testing.T, staked bool) (r *rig, uc SharedStake, w sharedwallet.Wallet, got *txflow.Collecting) {
	t.Helper()
	r = newRig(t)
	e, err := keyfile.ParseEnvelope(r.store.files[ports.NamedRef{Name: "w.payment", Kind: ports.AddrVKey}])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := e.Key32()
	if err != nil {
		t.Fatal(err)
	}
	w, err = sharedwallet.New(2, []sharedwallet.Member{{Name: "me", Key: [32]byte(raw)}, {Name: "bob", Key: [32]byte{2}}, {Name: "carol", Key: [32]byte{3}}})
	if err != nil {
		t.Fatal(err)
	}
	w.Staked = staked
	r.store.files[ports.NamedRef{Name: "coop", Kind: ports.SharedWallet}] = w.Render()
	got = &txflow.Collecting{}
	r.base.Pipeline.Collect = func(_ context.Context, c txflow.Collecting) error { *got = c; return nil }
	uc = SharedStake{Base: r.base, Certs: r.certs, Rewards: r.rewards, Pools: &fakePools{r: chain.Value(chain.PoolState{})}, DReps: &fakeDReps{r: chain.None[chain.DRepState]()},
		Sources: SingleSourceAcknowledged, OnSingle: noopHook}
	return r, uc, w, got
}

// Whatever a shared stake part gives back goes to the wallet: the change, the rewards
// and the deposit. The credential of every part is the script, exactly M members
// have a slot, and the script goes along.
//
// spec: SPO-Xparty-PRE-603, SPO-Xparty-OUT-602
func TestSharedStakePaysOnlyTheWallet(t *testing.T) {
	voting := func(rewards chain.Lovelace) chain.Reading[chain.RewardAccount] {
		return registered(func(a *chain.RewardAccount) {
			a.Withdrawable, a.VoteDelegation = rewards, chain.Value("drep_always_abstain")
		})
	}
	for _, c := range []struct {
		name  string
		acc   chain.Reading[chain.RewardAccount]
		req   SharedStakeRequest
		certs []stk.CertKind
		in    chain.Lovelace // what comes back beside the inputs
		out   chain.Lovelace
	}{
		{"a delegation registers first", chain.None[chain.RewardAccount](), SharedStakeRequest{Action: SharedDelegate, DRep: "always-abstain"}, []stk.CertKind{stk.CertRegistration, stk.CertVoteDelegation}, 0, 2_000_000},
		{"and does not when registered", registered(nil), SharedStakeRequest{Action: SharedDelegate, DRep: "always-abstain"}, []stk.CertKind{stk.CertVoteDelegation}, 0, 0},
		{"rewards", voting(7_000_000), SharedStakeRequest{Action: SharedClaim}, nil, 7_000_000, 0},
		{"the deposit", registered(nil), SharedStakeRequest{Action: SharedDeregister}, []stk.CertKind{stk.CertDeregistration}, 2_000_000, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, uc, w, got := sharedRig(t, true)
			r.rewards.r = c.acc
			c.req.Wallet, c.req.Signers = "coop", []string{"me", "bob"}
			if _, err := uc.Run(bg, c.req); err != nil {
				t.Fatal(err)
			}
			body := bodyOf(t, txport.QueuedTx{Tx: txbuild.SignedTx{CBOR: got.Body.CBOR}})
			addr, _ := w.Address(0)
			var sum chain.Lovelace
			for _, o := range body.Outputs {
				if sum += o.Lovelace; o.Address != addr {
					t.Errorf("%d goes to %s", o.Lovelace, o.Address)
				}
			}
			if sum != 50_000_000+c.in-c.out-body.Fee {
				t.Errorf("the wallet has %d after a fee of %d", sum, body.Fee)
			}
			if len(got.Slots) != 2 || len(body.SpendScripts) != 1 || len(body.Certificates) != len(c.certs) {
				t.Fatalf("%d slots, %d scripts, %d certificates", len(got.Slots), len(body.SpendScripts), len(body.Certificates))
			}
			for i, k := range c.certs {
				if s := body.Certificates[i].Spec; s.Kind != k || !s.Script || s.Stake != stk.KeyHash(w.ScriptHash()) {
					t.Errorf("certificate %+v", s)
				}
			}
			for _, x := range body.Withdrawals {
				if !x.Script || x.Amount != c.in || x.Credential != stk.KeyHash(w.ScriptHash()) {
					t.Errorf("withdrawal %+v", x)
				}
			}
		})
	}
}

// spec: SPO-Xparty-OUT-602, SPO-Xparty-OUT-302
func TestSharedStakeRefusals(t *testing.T) {
	two := []string{"me", "bob"}
	for _, c := range []struct {
		name   string
		staked bool
		acc    chain.Reading[chain.RewardAccount]
		req    SharedStakeRequest
		want   error
	}{
		{"no stake part", false, registered(nil), SharedStakeRequest{Action: SharedClaim, Signers: two}, sharedwallet.ErrNoStake},
		{"nothing to delegate to", true, registered(nil), SharedStakeRequest{Action: SharedDelegate, Signers: two}, ErrNoTarget},
		{"a claim with a pool", true, registered(nil), SharedStakeRequest{Action: SharedClaim, Pool: "mypool", Signers: two}, ErrBadWord},
		{"no rewards", true, registered(func(a *chain.RewardAccount) { a.VoteDelegation = chain.Value("drep_always_abstain") }), SharedStakeRequest{Action: SharedClaim, Signers: two}, ErrNoRewards},
		{"no vote", true, registered(func(a *chain.RewardAccount) { a.Withdrawable = 5 }), SharedStakeRequest{Action: SharedClaim, Signers: two}, ErrNoVote},
		{"rewards left behind", true, registered(func(a *chain.RewardAccount) { a.Withdrawable = 5 }), SharedStakeRequest{Action: SharedDeregister, Signers: two}, stk.ErrHasRewards},
		{"too few members", true, registered(nil), SharedStakeRequest{Action: SharedDeregister, Signers: two[:1]}, nil},
		{"an unknown account", true, chain.Unknown[chain.RewardAccount]("down"), SharedStakeRequest{Action: SharedDelegate, DRep: "always-abstain", Signers: two}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, uc, _, got := sharedRig(t, c.staked)
			r.rewards.r = c.acc
			c.req.Wallet = "coop"
			if _, err := uc.Run(bg, c.req); err == nil || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("got %v", err)
			}
			if got.Slots != nil {
				t.Error("a collection was opened")
			}
			r.nothingWritten(t)
		})
	}
}
