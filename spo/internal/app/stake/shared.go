package stake

import (
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/app/wallet"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	stk "github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/poolport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// SharedStakeAction is what is done with the stake part of a shared wallet.
type SharedStakeAction string

// The actions.
const (
	// SharedDelegate delegates to a pool, to a DRep or to both, and registers the stake
	// address first when it is not registered.
	SharedDelegate SharedStakeAction = "delegate"
	// SharedClaim withdraws the rewards into the wallet.
	SharedClaim SharedStakeAction = "claim-rewards"
	// SharedDeregister ends the registration; the deposit returns to the wallet.
	SharedDeregister SharedStakeAction = "deregister"
)

var (
	// ErrNoTarget: a delegation names neither a pool nor a DRep.
	ErrNoTarget = errors.New("a delegation names a pool, a DRep or both")
	// ErrNoVote: rewards cannot be withdrawn without a vote delegation.
	ErrNoVote = errors.New("the stake address has no vote delegation, which protocol version 10 and later require for a withdrawal: delegate to a DRep first")
	// ErrNoRewards: there is nothing to withdraw.
	ErrNoRewards = errors.New("the stake address has no rewards to claim")
)

// SharedStake acts with the stake part of a shared wallet. The stake credential is
// the script of the wallet, so the same M members decide with the same signatures.
// The wallet pays the fee and the deposit, and whatever comes back, the change, a
// refund or the rewards, goes to its own address and nowhere else.
type SharedStake struct {
	Base
	Certs     poolport.CertificateBuilder
	Pools     chainport.PoolStateReader
	PoolCross chainport.PoolStateReader
	DReps     chainport.DRepStateReader
	// Rewards reads the stake account, and CrossCheck is an optional second source for
	// the deposit that a deregistration takes back.
	Rewards    chainport.RewardAccountReader
	CrossCheck chainport.RewardAccountReader
	Sources    SourcePolicy
	OnSingle   chainport.SingleSourceHook
}

// SharedStakeRequest is one action. Pool and DRep are words as in GenerateDelegationCertificate
// and GenerateVoteDelegationCertificate, for SharedDelegate only.
type SharedStakeRequest struct {
	Wallet     string
	Action     SharedStakeAction
	Pool, DRep string
	Signers    []string
	Message    []string
}

// Run builds the transaction, and signs it or opens its collection.
//
// spec: SPO-Xparty-OUT-602
func (uc SharedStake) Run(ctx context.Context, req SharedStakeRequest) (Result, error) {
	if err := txbuild.ValidateMessage(req.Message); err != nil {
		return Result{}, err
	}
	if err := uc.Pipeline.Check(); err != nil {
		return Result{}, err
	}
	name, err := payerName(req.Wallet)
	if err != nil {
		return Result{}, fmt.Errorf("shared wallet: %w", err)
	}
	w, addr, err := wallet.SharedWallets{Store: uc.Store, NetworkID: uc.NetworkID}.Get(ctx, name)
	if err != nil {
		return Result{}, err
	}
	reward, err := w.StakeAddress(uc.NetworkID)
	if err != nil {
		return Result{}, err
	}
	// As a payment out of it: with collected signatures more members can be asked than
	// must sign, and the first M of them are enough (SPO-Xparty-INV-605). Its members
	// are asked over a session too (SPO-Xparty-SEC-606).
	pick := w.Signers
	if uc.Pipeline.Collect != nil {
		pick = w.Asked
	}
	signers, err := pick(req.Signers)
	if err != nil {
		return Result{}, err
	}
	slots, err := wallet.MemberSlots(signers)
	if err != nil {
		return Result{}, err
	}
	hash := stk.KeyHash(w.ScriptHash())
	specs, err := uc.targets(ctx, req, hash)
	if err != nil {
		return Result{}, err
	}
	params, err := uc.params(ctx)
	if err != nil {
		return Result{}, err
	}
	ans, err := accountReads{Primary: uc.Rewards, CrossCheck: uc.CrossCheck, Policy: uc.Sources, OnSingle: uc.OnSingle}.read(ctx, reward, req.Action == SharedDeregister)
	if err != nil {
		return Result{}, err
	}
	out := Result{Sources: ans.Sources, SingleSource: ans.Single, Unchecked: ans.Notes}
	var withdraw chain.Lovelace
	kind := "shared wallet delegation"
	switch req.Action {
	case SharedDelegate:
		if ans.Account.CanDelegate() != nil {
			if params.StakeAddressDeposit == 0 {
				return Result{}, ErrNoDeposit
			}
			specs = append([]stk.Spec{{Kind: stk.CertRegistration, Script: true, Stake: hash, Deposit: params.StakeAddressDeposit}}, specs...)
		}
	case SharedClaim:
		kind = "shared wallet rewards withdrawal"
		if err := ans.Account.CanDelegate(); err != nil {
			return Result{}, err
		}
		if params.ProtocolMajor >= 10 && !stk.HasVoteDelegation(ans.Account.Vote) {
			if !ans.Known.Vote {
				return Result{}, fmt.Errorf("%w: the source did not state the vote delegation of the stake address", stk.ErrUnknown)
			}
			return Result{}, ErrNoVote
		}
		if withdraw = ans.Account.Rewards; withdraw == 0 {
			return Result{}, ErrNoRewards
		}
	case SharedDeregister:
		kind = "shared wallet stake deregistration"
		out.Unchecked = ans.deregisterNotes()
		deposit, err := refundOf(ans)
		if err != nil {
			return Result{}, err
		}
		if err := ans.Account.CanDeregister(); err != nil {
			return Result{}, err
		}
		specs = []stk.Spec{{Kind: stk.CertDeregistration, Script: true, Stake: hash, Deposit: deposit}}
	}
	for _, s := range specs {
		switch s.Kind {
		case stk.CertPoolDelegation:
			srcs, single, _, err := poolRegistered(ctx, uc.Pools, uc.PoolCross, uc.Sources, uc.OnSingle, s.Pool, false)
			if err != nil {
				return Result{}, err
			}
			out.Sources, out.SingleSource = append(out.Sources, srcs...), out.SingleSource || single
		case stk.CertVoteDelegation:
			srcs, _, err := drepRegistered(ctx, uc.DReps, s.DRep, false)
			if err != nil {
				return Result{}, err
			}
			out.Sources = append(out.Sources, srcs...)
		}
	}

	tip, err := uc.Tip.Tip(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("current slot: %w", err)
	}
	ttl, err := txbuild.TTL(tip, uc.DefTTL)
	if err != nil {
		return Result{}, err
	}
	utxos, err := uc.Utxos.Utxos(ctx, addr)
	if err != nil {
		return Result{}, fmt.Errorf("the UTxOs of %s: %w", name, err)
	}
	inputs, err := txbuild.SelectAll.Select(utxos)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w", name, err)
	}
	var draft txbuild.Draft
	if withdraw > 0 {
		draft, err = txbuild.NewClaimDraft(addr, addr, inputs, txbuild.Withdrawal{Reward: reward, Credential: hash, Script: true, Amount: withdraw}, req.Message)
	} else {
		var certs []stk.Certificate
		for _, s := range specs {
			c, err := uc.Certs.BuildCertificate(s)
			if err != nil {
				return Result{}, err
			}
			certs = append(certs, c)
		}
		draft, err = txbuild.NewCertificateDraft(addr, inputs, certs, req.Message)
	}
	if err != nil {
		return Result{}, err
	}
	draft.SpendScripts = [][]byte{w.ScriptJSON()}
	draft.HeldBack = txbuild.HeldBack(utxos)
	if out.Deposit, err = draft.Deposits(); err != nil {
		return Result{}, err
	}
	if out.Refund, err = draft.Refunds(); err != nil {
		return Result{}, err
	}
	n := uint(w.Required)
	prep, err := uc.Pipeline.PrepareWith(draft, slots, n, txflow.PrepareOptions{Needed: n})
	if err != nil {
		return Result{}, err
	}
	out.Result, err = uc.Pipeline.Execute(ctx, txflow.Input{Draft: draft, Params: params, TTL: ttl, Prepared: prep, Witnesses: n,
		Summary: txport.TxSummary{Kind: kind, Source: name, SourceAddr: addr, Destination: name, DestAddr: addr, Account: name, StakeAddr: reward, Withdrawal: withdraw,
			Deposit: out.Deposit, Refund: out.Refund, Attachments: draft.AttachmentLines(), Sources: out.Sources, SingleSource: out.SingleSource, Unchecked: out.Unchecked},
		Queued: txport.QueuedTx{Type: "Transaction", FromName: name, FromAddr: addr, ToName: name, ToAddr: addr, Description: fmt.Sprintf("signed %s of '%s'", kind, name)}})
	if err != nil {
		return Result{}, err
	}
	return out, nil
}

// targets reads the words of a delegation; the other actions take none.
func (uc SharedStake) targets(ctx context.Context, req SharedStakeRequest, hash stk.KeyHash) (specs []stk.Spec, err error) {
	switch req.Action {
	case SharedDelegate:
		if req.Pool == "" && req.DRep == "" {
			return nil, ErrNoTarget
		}
	case SharedClaim, SharedDeregister:
		if req.Pool != "" || req.DRep != "" {
			return nil, fmt.Errorf("%w: only a delegation names a pool or a DRep", ErrBadWord)
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrBadWord, req.Action)
	}
	err = uc.Store.View(ctx, func(r ports.NamedReader) error {
		if req.Pool != "" {
			id, err := poolOfWord(r, req.Pool)
			if err != nil {
				return err
			}
			specs = append(specs, stk.Spec{Kind: stk.CertPoolDelegation, Script: true, Stake: hash, Pool: id})
		}
		if req.DRep != "" {
			d, err := drepOfWord(r, req.DRep)
			if err != nil {
				return err
			}
			specs = append(specs, stk.Spec{Kind: stk.CertVoteDelegation, Script: true, Stake: hash, DRep: d})
		}
		return nil
	})
	return specs, err
}

// poolOfWord reads a pool word: an id, or the name of a stored pool.
func poolOfWord(r ports.NamedReader, s string) (chain.PoolID, error) {
	word, err := stk.ParsePoolWord(s)
	if err != nil || word.IsID {
		return word.Pool, err
	}
	cold, err := get(r, ports.NamedRef{Name: word.Name, Kind: ports.NodeVKey})
	if err != nil {
		// A pool imported without its keys has a name here and no cold key, so
		// the refusal says how such a pool is named (SPO-05b-IF-003 knows a
		// name only by its cold verification key).
		return chain.PoolID{}, fmt.Errorf("the pool word %q is neither a pool id nor a pool whose cold verification key is stored here; a pool that is here without its keys is named by its id, which `spo pool status %s` prints: %w", s, word.Name, err)
	}
	env, err := keyfile.ParseEnvelope(cold)
	if err != nil {
		return chain.PoolID{}, err
	}
	raw, err := env.Key32()
	if err != nil {
		return chain.PoolID{}, err
	}
	return chain.PoolIDOf(raw)
}

// drepOfWord reads a DRep word: an id, a stored DRep, or a keyword. A stored DRep wins
// over the keywords (SPO-22a-IF-002, form 5).
func drepOfWord(r ports.NamedReader, s string) (stk.DRep, error) {
	word, err := stk.ParseDRepWord(s)
	if err != nil || word.IsID {
		return word.DRep, err
	}
	if word.Name != "" {
		dk, err := r.Get(ports.NamedRef{Name: word.Name, Kind: ports.DRepVKey})
		if err == nil {
			h, err := vkeyHash(dk)
			if err != nil {
				return stk.DRep{}, fmt.Errorf("%s.drep.vkey: %w", word.Name, err)
			}
			return stk.DRep{Kind: stk.DRepKey, Hash: h}, nil
		}
		if !errors.Is(err, ports.ErrNotFound) {
			return stk.DRep{}, err
		}
	}
	if word.Keyword == "" {
		return stk.DRep{}, fmt.Errorf("%w: %q is not a DRep id, a stored DRep (%s.drep.vkey), always-abstain or always-no-confidence", ErrBadWord, s, word.Name)
	}
	return stk.DRep{Kind: word.Keyword}, nil
}
