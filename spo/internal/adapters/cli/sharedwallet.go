package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/stake"
	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/app/wallet"
	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
)

// maxVKeyFile bounds a public key file.
const maxVKeyFile = 4096

func (a *app) walletExportKeyCommand() *cobra.Command {
	var overwrite bool
	cmd := &cobra.Command{
		Use:   "export-key <name> <file>",
		Short: "Write the PUBLIC payment key of a wallet, to become a member of a shared wallet",
		Long: `Write the public (verification) key of the payment account <name> to <file>. It
holds no secret. The members of a shared wallet give each other these files and
each run spo wallet shared new. Take a wallet of its own for this: whoever may ask
you to sign for the shared wallet asks the same key.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{}, func(ctx context.Context, s *session, _ *Env, _ WireOptions) error {
				_, env, err := wallet.SharedWallets{Store: s.Store}.PaymentKey(ctx, args[0])
				if err != nil {
					return err
				}
				if err := writeNew(args[1], env, overwrite); err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Wrote the PUBLIC payment key of %s to %s. It holds no secret.\n", args[0], args[1])
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace the file")
	return cmd
}

func (a *app) walletSharedCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "shared",
		Short: "Wallets that several people spend from together (M of N keys): new, show, send, and its stake",
		Long: `A shared wallet is an address that a native script guards: M of the N payment keys
of its members must sign to spend from it. Every member creates it from the same
public keys and must see the same address before money goes there.

Anybody pays to it as to any address. To spend from it one member builds the
payment, and the others sign it over a session (spo tx witness assign) or by
witness file (spo tx witness export).

Made with --stake its address also has a stake part, which the same M of N members
decide over: spo wallet shared delegate, claim-rewards and deregister. Without
it, what the wallet holds is delegated to nobody, and that cannot be changed later.`,
	}
	c.AddCommand(a.sharedNewCommand(), a.sharedShowCommand(), a.sharedSendCommand(), a.sharedStakeCommand(stake.SharedDelegate),
		a.sharedStakeCommand(stake.SharedClaim), a.sharedStakeCommand(stake.SharedDeregister))
	return c
}

func (a *app) printShared(ctx context.Context, s *session, name string, w sharedwallet.Wallet, addr string) {
	var here [][28]byte
	if keys, err := loadStoreKeys(ctx, s.Store); err == nil {
		here = keys.Owned().Payment
	}
	fmt.Fprintf(a.d.Out, "Shared wallet %s: %d of %d members sign\n  address  %s\n", safePlain(name), w.Required, len(w.Members), addr)
	if network := uint8(0); w.Staked {
		if strings.HasPrefix(addr, "addr1") {
			network = 1
		}
		if at, err := w.StakeAddress(network); err == nil {
			fmt.Fprintf(a.d.Out, "  stake    %s  (the same %d members sign for it)\n", at, w.Required)
		}
	} else {
		fmt.Fprintln(a.d.Out, "  stake    none: what it holds is delegated to nobody")
	}
	fmt.Fprintf(a.d.Out, "  script   %x\n", w.ScriptHash())
	for _, m := range w.Members {
		where := ""
		for _, h := range here {
			if h == [28]byte(m.Hash()) {
				where = "  (key here)"
			}
		}
		h := m.Hash()
		fmt.Fprintf(a.d.Out, "  member   %-20s %x%s\n", m.Name, h[:], where)
	}
}

func (a *app) sharedNewCommand() *cobra.Command {
	var members []string
	var required int
	var staked bool
	cmd := &cobra.Command{
		Use:   "new <name> --required M --member NAME[=FILE]... [--stake]",
		Short: "Make a shared wallet from the public payment keys of its members",
		Long: `Compute the address that --required of the given members spend from, and store it
as <name>. --member NAME takes the payment key of the stored wallet NAME;
--member NAME=FILE takes the public key in FILE (spo wallet export-key, or a
.vkey file of the upstream scripts) for the member you call NAME.

--stake gives the address a stake part that the same members decide over with the
same keys, so that the money can be delegated to a pool and a DRep. It is another
address than without --stake, and an address cannot be changed later.

Every member runs this with the same keys, the same --required and the same choice
of --stake; the order and the names do not matter. Compare the whole address with every member over the phone
before anybody pays to it: a swapped key file gives another address.

Lost keys cannot be replaced: when fewer than M are left, the money is gone.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{config: true, needs: []Need{CapAddress}}, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				uc := wallet.SharedWallets{Store: s.Store, NetworkID: env.NetworkID}
				var ms []sharedwallet.Member
				for _, word := range members {
					name, file, isFile := strings.Cut(word, "=")
					m := sharedwallet.Member{Name: name}
					var err error
					if isFile {
						var b []byte
						if b, err = readBounded(file, maxVKeyFile); err == nil {
							m.Key, _, err = wallet.ParsePaymentVKey(b)
						}
					} else {
						m.Key, _, err = uc.PaymentKey(ctx, name)
					}
					if err != nil {
						return fmt.Errorf("member %s: %w", name, err)
					}
					ms = append(ms, m)
				}
				w, err := sharedwallet.New(required, ms)
				if err != nil {
					return err
				}
				w.Staked = staked
				addr, err := uc.Create(ctx, args[0], w)
				if err != nil {
					return err
				}
				a.printShared(ctx, s, args[0], w, string(addr))
				fmt.Fprintln(a.d.Out, "Before anybody pays to it: every member makes it from the same keys, and you compare the whole address over the phone.")
				return nil
			})
		},
	}
	cmd.Flags().IntVar(&required, "required", 0, "how many members must sign (required)")
	cmd.Flags().StringArrayVar(&members, "member", nil, "a member: NAME of a stored wallet, or NAME=FILE with a public payment key (repeatable)")
	cmd.Flags().BoolVar(&staked, "stake", false, "give the address a stake part that the same members decide over (default: none, for ever)")
	_ = cmd.MarkFlagRequired("required")
	_ = cmd.MarkFlagRequired("member")
	return cmd
}

func (a *app) sharedShowCommand() *cobra.Command {
	var script string
	cmd := &cobra.Command{
		Use:   "show <name> [--script FILE]",
		Short: "Show the address and members of a shared wallet",
		Long: `Show the address, computed from the stored member keys. --script FILE writes the
native script as cardano-cli reads it, for other software.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{config: true, needs: []Need{CapAddress}}, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				w, addr, err := wallet.SharedWallets{Store: s.Store, NetworkID: env.NetworkID}.Get(ctx, args[0])
				if err != nil {
					return err
				}
				a.printShared(ctx, s, args[0], w, string(addr))
				if script == "" {
					return nil
				}
				if err := writeNew(script, w.ScriptJSON(), false); err != nil {
					if errors.Is(err, os.ErrExist) {
						return fmt.Errorf("%s exists", script)
					}
					return err
				}
				fmt.Fprintf(a.d.Out, "Wrote the script to %s.\n", script)
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&script, "script", "", "write the native script (JSON) to this new file")
	return cmd
}

func (a *app) sharedSendCommand() *cobra.Command {
	var f stakeFlags
	var signers, named []string
	cmd := &cobra.Command{
		Use:   "send <shared-wallet> <to> [amount] [--asset ASSET[=AMOUNT]]... [--signer MEMBER]... [--collect NAME] [--message TEXT]...",
		Short: "Pay lovelace or native assets out of a shared wallet",
		Long: `Build a payment out of <shared-wallet>, which also pays the fee. <to> and <amount>
are as in spo wallet send; the change and every other asset return to the shared
wallet. --asset sends native assets, named as in spo wallet send-assets
(ID=100, ID=ALL); then <amount> is the lovelace to go along, and may be left out
for the least that the ledger asks for.

When all keys are here, --signer names the members who sign, exactly as many as the
wallet requires. --collect NAME signs with the keys that are here and keeps the
payment under NAME until enough others have signed. Then --signer names the members
who are asked, at least as many as must sign (without it all of them), and the first
to sign are enough. Over a session, with a member who is an enrolled party:
  spo tx witness assign NAME MEMBER PARTY      here, for each member
  spo party request queue NAME                 here; it goes out in a session
  spo party approve                            on the member's computer
  spo tx witness send NAME                     here
The member's workspace must have the same shared wallet: its device compares the
request with it. By file:
  spo tx witness export NAME MEMBER FILE       here
  spo tx witness sign FILE --key THEIR-WALLET  on the member's computer
  spo tx witness import NAME FILE              here
Nothing else may be spent from the wallet meanwhile.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(named) > 0 {
				return cobra.RangeArgs(2, 3)(cmd, args)
			}
			return cobra.ExactArgs(3)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			req := wallet.SharedRequest{Wallet: args[0], Destination: args[1], Signers: signers, Message: f.messages}
			if len(args) == 3 {
				req.Amount = args[2]
			}
			if len(named) > 0 {
				var err error
				if req.Assets, err = assets.ParseSelections(selectionWords(named), ""); err != nil {
					return err
				}
			}
			spec := collectSpec(envSpec{flags: &f.chain, config: true, needs: stakeTxNeeds()}, f.collect)
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, wo WireOptions) error {
				pl := a.pipeline(s, env, false)
				pl.Collect = a.collector(s, env, wo, f.collect)
				uc := wallet.SendShared{Store: s.Store, Utxos: env.Utxos, Params: env.Params, Tip: env.Tip, Addresses: env.AddressInspector,
					Handles: env.Handles, Pipeline: pl, NetworkID: env.NetworkID}
				res, err := uc.Run(ctx, req)
				if err != nil {
					return sharedErr(err, f.collect)
				}
				a.printDelivered(res, env, wo)
				return nil
			})
		},
	}
	cmd.Flags().StringArrayVar(&named, "asset", nil, "a native asset to send, ID=AMOUNT, ID=ALL or NAME.asset=AMOUNT (repeatable)")
	cmd.Flags().StringArrayVar(&signers, "signer", nil, "a member who signs this payment, or with --collect is asked to (repeatable)")
	cmd.Flags().StringVar(&f.collect, "collect", "", collectHelp)
	cmd.Flags().StringArrayVar(&f.messages, "message", nil, "CIP-20 message line, at most 64 bytes (repeatable)")
	addSubmitFlags(cmd, &f.chain, true)
	return cmd
}

// sharedErr adds the way of --collect to the refusals of a shared wallet.
func sharedErr(err error, collect string) error {
	var no *custody.UnsupportedError
	switch {
	case errors.Is(err, wallet.ErrDeclined), errors.Is(err, stake.ErrDeclined):
		return fmt.Errorf("%w: nothing was signed, submitted or queued", err)
	case collect == "" && errors.As(err, &no):
		return fmt.Errorf("%w. Is a member's key on another computer? Pass --collect NAME", err)
	}
	return err
}

func (a *app) printDelivered(res txflow.Result, env *Env, wo WireOptions) {
	switch {
	case res.Submitted:
		fmt.Fprintf(a.d.Out, "Submitted transaction %s through %s.\n", res.TxID, env.Source(CapSubmit))
	case res.Queued:
		fmt.Fprintf(a.d.Out, "Queued transaction %s in %s. Submit it from an online machine.\n", res.TxID, wo.TransferFile)
	}
}

const sharedStakeSigners = `

--signer names the members who sign, as in spo wallet shared send, and --collect
NAME keeps the transaction under NAME until they have signed: by witness file, or
over a session (spo tx witness assign NAME MEMBER PARTY, then spo party request
queue NAME), when the member's device holds the wallet and its holder granted it
to you (--shared-wallet). With --collect more members than must sign can be
asked, and the first of them to sign are enough. The shared wallet pays the fee,
and the change returns to it.`

func (a *app) sharedStakeCommand(action stake.SharedStakeAction) *cobra.Command {
	var f stakeFlags
	req := stake.SharedStakeRequest{Action: action}
	cmd := &cobra.Command{Use: string(action) + " <shared-wallet>", Args: cobra.ExactArgs(1)}
	const tail = " [--signer MEMBER]... [--collect NAME] [--message TEXT]..."
	needs := stakeTxNeeds(CapRewards, CapCerts)
	switch action {
	case stake.SharedDelegate:
		cmd.Use += " [--pool POOL] [--drep DREP]" + tail
		cmd.Short = "Delegate the stake of a shared wallet to a pool, a DRep or both"
		cmd.Long = `Delegate what <shared-wallet> holds: --pool is a pool id or the name of a stored
pool, --drep a DRep id, a stored DRep, always-abstain or always-no-confidence. One
transaction does both. When the stake address is not registered yet, the same
transaction registers it first and pays the deposit. The wallet must have been made
with --stake. Without a DRep its rewards cannot be withdrawn.

The pool's registration is a read where a false answer is costly, so it needs a
second source or --single-source.` + sharedStakeSigners
	case stake.SharedClaim:
		cmd.Use += tail
		cmd.Short = "Withdraw the rewards of a shared wallet into that wallet"
		cmd.Long = `Withdraw the whole reward balance of <shared-wallet> to its own address. It goes
nowhere else: pay it out from there with spo wallet shared send.` + sharedStakeSigners
	case stake.SharedDeregister:
		cmd.Use += tail
		cmd.Short = "End the stake registration of a shared wallet and take the deposit back"
		cmd.Long = `End the registration of the stake address of <shared-wallet>, and with it its
delegations. The deposit returns to the wallet. Rewards must have been claimed.

The deposit is a read where a false answer is costly, so it needs a second source or
--single-source.` + sharedStakeSigners
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if req.Pool != "" {
			needs = append(needs, CapPools)
		}
		if req.DRep != "" {
			needs = append(needs, CapDReps)
		}
		spec := collectSpec(envSpec{flags: &f.chain, config: true, needs: needs}, f.collect)
		return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, wo WireOptions) error {
			uc := stake.SharedStake{Base: a.stakeTxBase(s, env, &f, wo), Certs: env.Certs, Pools: env.Pools, PoolCross: env.PoolCross, DReps: env.DReps,
				Rewards: env.Rewards, CrossCheck: env.CrossCheck, Sources: f.policy(), OnSingle: a.singleSourceHook(s, "spo wallet shared "+string(action))}
			req.Wallet, req.Message = args[0], f.messages
			res, err := uc.Run(ctx, req)
			if err != nil {
				if e := f.hint(err); e != err {
					return e
				}
				return sharedErr(err, f.collect)
			}
			a.printDelivered(res.Result, env, wo)
			return nil
		})
	}
	if action == stake.SharedDelegate {
		cmd.Flags().StringVar(&req.Pool, "pool", "", "the pool: an id or the name of a stored pool")
		cmd.Flags().StringVar(&req.DRep, "drep", "", "who votes: a DRep id, a stored DRep, always-abstain or always-no-confidence")
	}
	cmd.Flags().StringArrayVar(&req.Signers, "signer", nil, "a member who signs, or with --collect is asked to (repeatable)")
	cmd.Flags().StringVar(&f.collect, "collect", "", collectHelp)
	cmd.Flags().StringArrayVar(&f.messages, "message", nil, "CIP-20 message line, at most 64 bytes (repeatable)")
	if action != stake.SharedClaim {
		f.hasSingle = true
		cmd.Flags().BoolVar(&f.singleSource, "single-source", false, singleSourceHelp)
	}
	addSubmitFlags(cmd, &f.chain, true)
	return cmd
}
