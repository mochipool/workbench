package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/wallet"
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
		Short: "Wallets that several people spend from together (M of N keys): new, show, send",
		Long: `A shared wallet is an address that a native script guards: M of the N payment keys
of its members must sign to spend from it. Every member creates it from the same
public keys and must see the same address before money goes there.

Anybody pays to it as to any address. To spend from it one member builds the
payment, and the others sign witness files (spo tx witness). It has no stake part:
what it holds is delegated to nobody.`,
	}
	c.AddCommand(a.sharedNewCommand(), a.sharedShowCommand(), a.sharedSendCommand())
	return c
}

func (a *app) printShared(ctx context.Context, s *session, name string, w sharedwallet.Wallet, addr string) {
	var here [][28]byte
	if keys, err := loadStoreKeys(ctx, s.Store); err == nil {
		here = keys.Owned().Payment
	}
	fmt.Fprintf(a.d.Out, "Shared wallet %s: %d of %d members sign\n  address  %s\n", safePlain(name), w.Required, len(w.Members), addr)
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
	cmd := &cobra.Command{
		Use:   "new <name> --required M --member NAME[=FILE]...",
		Short: "Make a shared wallet from the public payment keys of its members",
		Long: `Compute the address that --required of the given members spend from, and store it
as <name>. --member NAME takes the payment key of the stored wallet NAME;
--member NAME=FILE takes the public key in FILE (spo wallet export-key, or a
.vkey file of the upstream scripts) for the member you call NAME.

Every member runs this with the same keys and the same --required; the order and
the names do not matter. Compare the whole address with every member over the phone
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
	var signers []string
	cmd := &cobra.Command{
		Use:   "send <shared-wallet> <to> <amount> [--signer MEMBER]... [--collect NAME] [--message TEXT]...",
		Short: "Pay lovelace out of a shared wallet",
		Long: `Build a payment out of <shared-wallet>, which also pays the fee. <to> and <amount>
are as in spo wallet send; the change and every asset return to the shared wallet.

--signer names the members who sign this payment, exactly as many as the wallet
requires (all of them when all must sign): the fee counts the signatures, so who
signs is decided first. --collect NAME signs with the keys that are here and keeps
the payment under NAME until the others have signed:
  spo tx witness export NAME MEMBER FILE       here
  spo tx witness sign FILE --key THEIR-WALLET  on the member's computer
  spo tx witness import NAME FILE              here
  spo tx witness send NAME                     here
Members sign by file: a request over a session is refused for a script wallet.
Nothing else may be spent from the wallet meanwhile.`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			spec := collectSpec(envSpec{flags: &f.chain, config: true, needs: stakeTxNeeds()}, f.collect)
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, wo WireOptions) error {
				pl := a.pipeline(s, env, false)
				pl.Collect = a.collector(s, env, wo, f.collect)
				uc := wallet.SendShared{Store: s.Store, Utxos: env.Utxos, Params: env.Params, Tip: env.Tip, Addresses: env.AddressInspector,
					Handles: env.Handles, Pipeline: pl, NetworkID: env.NetworkID}
				res, err := uc.Run(ctx, wallet.SharedRequest{Wallet: args[0], Destination: args[1], Amount: args[2], Signers: signers, Message: f.messages})
				if err != nil {
					var no *custody.UnsupportedError
					switch {
					case errors.Is(err, wallet.ErrDeclined):
						return fmt.Errorf("%w: nothing was signed, submitted or queued", err)
					case f.collect == "" && errors.As(err, &no):
						return fmt.Errorf("%w. Is a member's key on another computer? Pass --collect NAME", err)
					}
					return err
				}
				switch {
				case res.Submitted:
					fmt.Fprintf(a.d.Out, "Submitted transaction %s through %s.\n", res.TxID, env.Source(CapSubmit))
				case res.Queued:
					fmt.Fprintf(a.d.Out, "Queued transaction %s in %s. Submit it from an online machine.\n", res.TxID, wo.TransferFile)
				}
				return nil
			})
		},
	}
	cmd.Flags().StringArrayVar(&signers, "signer", nil, "a member who signs this payment (repeatable)")
	cmd.Flags().StringVar(&f.collect, "collect", "", collectHelp)
	cmd.Flags().StringArrayVar(&f.messages, "message", nil, "CIP-20 message line, at most 64 bytes (repeatable)")
	addSubmitFlags(cmd, &f.chain, true)
	return cmd
}
