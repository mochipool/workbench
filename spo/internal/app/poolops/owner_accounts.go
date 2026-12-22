package poolops

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// ErrOwnerNotRegistered refuses a registration that the ledger would refuse, before
// anybody signs it.
var ErrOwnerNotRegistered = errors.New("the stake address of an owner is not registered on the chain, and the ledger refuses the whole transaction then")

func stakeAddressOf(network uint8, h txbuild.KeyHash) (chain.StakeAddress, error) {
	hrp := "stake"
	if network == 0 {
		hrp = "stake_test"
	}
	a, err := chain.Bech32Encode(hrp, append([]byte{0xe0 | network}, h[:]...))
	return chain.StakeAddress(a), err
}

// ownerAccounts reads whether the stake address of every owner is registered: the
// transaction delegates each of them. A definite no of any source refuses; two
// sources that differ refuse; no answer is listed as not checked, never taken for a
// yes or a no.
//
// spec: SPO-Xparty-PRE-201
func (uc RegisterPool) ownerAccounts(ctx context.Context, in regInputs, res *RegisterResult) error {
	const how = "the ledger refuses the whole transaction when one is not (each owner: spo stake status NAME, then spo stake register NAME.staking PAYER)"
	if uc.Accounts == nil {
		// spec: SPO-Xparty-OUT-008
		res.Unchecked = append(res.Unchecked, "whether the stake address of every owner is registered on the chain: "+how)
		return nil
	}
	var missing []string
	for _, o := range in.owners {
		name := o.desc.Name
		addr, err := stakeAddressOf(uc.NetworkID, o.hash)
		if err != nil {
			return err
		}
		read := func(rd interface {
			Source() chain.Source
			RewardAccount(context.Context, chain.StakeAddress) (chain.Reading[chain.RewardAccount], error)
		}) (chain.Reading[chain.RewardAccount], error) {
			r, err := rd.RewardAccount(ctx, addr)
			if err != nil {
				if ctx.Err() != nil {
					return r, err
				}
				return chain.Unknown[chain.RewardAccount](err.Error()), nil
			}
			return r, nil
		}
		r, err := read(uc.Accounts)
		if err != nil {
			return err
		}
		if uc.AccountCross != nil {
			r2, err := read(uc.AccountCross)
			if err != nil {
				return err
			}
			if !r.IsUnknown() && !r2.IsUnknown() && r.IsNone() != r2.IsNone() {
				say := func(r chain.Reading[chain.RewardAccount]) string {
					if r.IsNone() {
						return "is not registered"
					}
					return "is registered"
				}
				return fmt.Errorf("%w: %s says that the stake address of owner %s %s, %s that it %s", ErrSourcesDisagree, uc.Accounts.Source(), name, say(r), uc.AccountCross.Source(), say(r2))
			}
			if r.IsUnknown() {
				r = r2
			}
		}
		switch {
		case r.IsNone():
			at := "here"
			if !o.desc.IsLocal() {
				at = "on the computer that holds the key"
			}
			missing = append(missing, fmt.Sprintf("  %s (%s): spo stake register %s.staking PAYER, %s", name, addr, name, at))
		case r.IsUnknown():
			res.Unchecked = append(res.Unchecked, fmt.Sprintf("whether the stake address of owner %s is registered on the chain (%s): %s", name, r.Why(), how))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w. Register it, wait until it is in a block, and run this again:\n%s", ErrOwnerNotRegistered, strings.Join(missing, "\n"))
	}
	return nil
}
