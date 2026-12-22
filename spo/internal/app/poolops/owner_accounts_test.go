package poolops

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

type paccounts struct {
	src chain.Source
	// none and unknown name the owners it says that about, by address.
	none, unknown map[chain.StakeAddress]bool
	err           error
	asked         int
}

func (f *paccounts) Source() chain.Source { return f.src }
func (f *paccounts) RewardAccount(_ context.Context, a chain.StakeAddress) (chain.Reading[chain.RewardAccount], error) {
	f.asked++
	switch {
	case f.err != nil:
		return chain.Reading[chain.RewardAccount]{}, f.err
	case f.unknown[a]:
		return chain.Unknown[chain.RewardAccount]("no answer"), nil
	case f.none[a]:
		return chain.None[chain.RewardAccount](), nil
	}
	return chain.Value(chain.RewardAccount{Address: a}), nil
}

// An owner whose stake address is not on the chain is found before anybody signs;
// what could not be read is listed, and never taken for a yes or a no.
//
// spec: SPO-Xparty-PRE-201
func TestAnOwnerWhoIsNotRegisteredIsFoundBeforeAnybodySigns(t *testing.T) {
	r := ready(t)
	r.setOwnerWitness("external")
	bob, err := chain.KeyStakeAddress(0, r.hashOf("bob.staking.vkey"))
	if err != nil || !strings.HasPrefix(string(bob), "stake_test1u") {
		t.Fatal(bob, err)
	}
	only := map[chain.StakeAddress]bool{bob: true}
	run := func(first, second *paccounts) (RegisterResult, error) {
		r.conf.got = nil
		return r.register(false, func(uc *RegisterPool) {
			uc.AllowPending, uc.Accounts = true, first
			if second != nil {
				uc.AccountCross = second
			}
		}).Run(context.Background(), RegisterRequest{Pool: "mypool", Payer: "pay"})
	}
	refused := func(what string, want error, first, second *paccounts, texts ...string) {
		t.Helper()
		before := r.snapshot()
		_, err := run(first, second)
		if !errors.Is(err, want) || len(r.conf.got) != 0 {
			t.Fatalf("%s: %v, %d questions", what, err, len(r.conf.got))
		}
		for _, x := range texts {
			if !strings.Contains(err.Error(), x) {
				t.Errorf("%s: no %q in: %v", what, x, err)
			}
		}
		r.nothingChanged(before, what)
	}
	yes := func(s chain.Source) *paccounts { return &paccounts{src: s} }
	no := func(s chain.Source) *paccounts { return &paccounts{src: s, none: only} }
	silent := func(s chain.Source) *paccounts { return &paccounts{src: s, unknown: only} }

	refused("one source says no", ErrOwnerNotRegistered, no("koios"), nil, "bob ("+string(bob)+"): spo stake register bob.staking PAYER, on the computer that holds the key")
	refused("the second says no, the first nothing", ErrOwnerNotRegistered, silent("koios"), no("ogmios"))
	refused("they disagree", ErrSourcesDisagree, yes("koios"), no("ogmios"), "koios says that the stake address of owner bob is registered, ogmios that it is not registered")

	unchecked := func(what string, first, second *paccounts, want bool) {
		t.Helper()
		res, err := run(first, second)
		if err != nil {
			t.Fatal(what, err)
		}
		if got := strings.Contains(strings.Join(res.Unchecked, "\n"), "whether the stake address of owner bob is registered"); got != want {
			t.Errorf("%s: listed as not checked %v, want %v: %q", what, got, want, res.Unchecked)
		}
		if strings.Contains(strings.Join(res.Unchecked, "\n"), "owner alice") && first.err == nil {
			t.Errorf("%s: alice was read: %q", what, res.Unchecked)
		}
		d := r.descriptor()
		d.ClearCollection()
		r.write("mypool.pool.json", d.Render())
	}
	unchecked("both yes", yes("koios"), yes("ogmios"), false)
	unchecked("no answer", silent("koios"), nil, true)
	unchecked("the provider fails", &paccounts{src: "koios", err: errors.New("HTTP 503")}, nil, true)
	unchecked("the second answers", silent("koios"), yes("ogmios"), false)
}
