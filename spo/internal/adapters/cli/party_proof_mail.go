package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/app/proofsign"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The standing wallet proof after enrollment (issue #46): send a renewed one, take
// a peer's, and withdraw one. All of it travels as envelopes, over the link or by
// file.

func (a *app) partyProofCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "proof",
		Short: "Renew and withdraw wallet proofs after enrollment: send, accept, reject, revoke",
		Long: `A wallet proof (spo party bind) says that a wallet key vouches for a device until a
date. These commands carry a newer one to the parties that enrolled you, take the
one a peer sends, and withdraw one when a device is lost or replaced.

To renew yours:    spo party bind --key NAME, then spo party proof send
To take a peer's:  spo party proof accept NAME (you confirm its fingerprint again)
To withdraw yours: spo party proof revoke --key NAME

A wallet proof is a label for the operator. It never gives a party a right, and
withdrawing it takes none: to shut a party out, use spo party revoke.`,
	}
	c.AddCommand(a.partyProofSendCommand(), a.partyProofAcceptCommand(), a.partyProofRejectCommand(), a.partyProofRevokeCommand())
	return c
}

// activeNames is the given names, or every active enrolled party.
func (r *partyRun) activeNames(ctx context.Context, given []string) ([]string, error) {
	if len(given) > 0 {
		return given, nil
	}
	ps, err := parties.List{Store: r.s.Store, Registry: r.kit().Registry}.Run(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range ps {
		if p.Active() {
			out = append(out, p.Name)
		}
	}
	return out, nil
}

func (a *app) partyProofSendCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "send [NAME]...",
		Short: "Send this device's wallet proof to the parties that enrolled it",
		Long: `Queue the wallet proof made last with spo party bind for each NAME, or for every
active enrolled party. Nothing is signed. It travels like all mail (spo session,
or spo outbox export DIR) and changes nothing at the peer until its operator
accepts it.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				svc, err := r.self(ctx)
				if err != nil {
					return err
				}
				st, err := svc.Status(ctx)
				if err != nil {
					return err
				}
				b := st.Binding
				if b == nil {
					return errors.New("this device has no wallet proof to send: make one with spo party bind")
				}
				left := time.Unix(b.Until, 0).Sub(r.env.Clock.Now())
				if st.Expired || left < mail.MinTTL {
					return errors.New("this device's wallet proof has ended: make a new one with spo party bind")
				}
				names, err := r.activeNames(ctx, args)
				if err != nil {
					return err
				}
				if len(names) == 0 {
					return errors.New("no active enrolled party to send it to")
				}
				items, err := r.node().QueueMail(ctx, names, party.WalletBinding{Statement: b.Statement, Key: b.Key}, min(left, mail.DefaultTTL))
				if err != nil {
					return err
				}
				if st.RenewDue {
					fmt.Fprintf(a.d.Err, "note: this wallet proof ends in %d day(s): make a new one with spo party bind before you send it\n", st.DaysLeft)
				}
				return r.printQueued(ctx, items)
			})
		},
	}
}

func (a *app) partyProofAcceptCommand() *cobra.Command {
	var bindingFile string
	cmd := &cobra.Command{
		Use:   "accept NAME [--binding BFILE]",
		Short: "Record a peer's newer wallet proof, after you confirm its fingerprint",
		Long: `Show the newer wallet proof that NAME sent (or the binding file BFILE), checked: the
wallet key, its dates, and whether it is another wallet than before. Then type the
first four groups of NAME's fingerprint, which its operator reads out to you over
another channel. There is no flag for them, and with no terminal nothing changes.

It replaces the wallet proof recorded for NAME and nothing else: roles and scope
stay.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var ev *parties.BindingEvidence
			if bindingFile != "" {
				var err error
				if ev, err = readBindingFile(bindingFile); err != nil {
					return err
				}
			}
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				p, err := r.byName(ctx, args[0])
				if err != nil {
					return err
				}
				offered := ev == nil
				if offered {
					if ev, err = r.offerOf(ctx, p.Name); err != nil {
						return err
					}
				}
				var existing []party.Party
				if err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
					var err error
					existing, err = r.kit().Registry.List(rd)
					return err
				}); err != nil {
					return err
				}
				_, view, err := r.proofCheck().CheckOffer(ctx, ev, p.Fingerprint, existing, r.env.Clock.Now())
				if err != nil {
					return fmt.Errorf("the wallet proof is refused, nothing changed: %w", err)
				}
				w := a.d.Out
				fmt.Fprintf(w, "A wallet proof for %s, label %s\n", p.Name, safeText(p.Identity.Label))
				printEvidence(w, view)
				switch {
				case p.Proof == nil:
					fmt.Fprintln(w, "  recorded now  none")
				case p.Proof.WalletKey == party.WalletKey(view.WalletKey):
					fmt.Fprintf(w, "  recorded now  the same wallet key, until %s\n", utcText(p.Proof.Until))
				default:
					fmt.Fprintf(w, "  recorded now  ANOTHER wallet key, %x: ask %s's operator why it changed\n", p.Proof.WalletKey[:], p.Name)
				}
				fmt.Fprintf(w, "  last four groups of the fingerprint  %s\n", p.Fingerprint.Tail())
				typed, err := a.term.ReadLine(ctx, fmt.Sprintf("Type the first %d groups of %s's fingerprint, as its operator reads them to you: ", party.ConfirmGroups, p.Name))
				if errors.Is(err, ErrNoTerminal) {
					return errors.New("no terminal: the first four groups of the fingerprint are typed by the operator, and there is no flag for them. Nothing changed")
				}
				if err != nil {
					return err
				}
				k := r.kit()
				out, err := parties.SetPeerProof{Store: r.s.Store, Registry: k.Registry, SetProof: k.SetProof, Clock: r.env.Clock, Proof: r.proofCheck()}.Run(ctx, p.Name, typed, ev)
				if errors.Is(err, party.ErrConfirmation) {
					return errors.New("the groups you typed are not the first four groups of that fingerprint: nothing changed")
				}
				if err != nil {
					return err
				}
				if err := r.node().DropOffer(ctx, p.Name, ev.Statement); err != nil && !errors.Is(err, multisig.ErrNoOffer) {
					return fmt.Errorf("the wallet proof is recorded, but the offer is still listed: %w", err)
				}
				fmt.Fprintf(w, "Recorded. The wallet key %x vouches for %s until %s.\n", out.Proof.WalletKey[:], out.Name, utcText(out.Proof.Until))
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&bindingFile, "binding", "", "a wallet binding file (spo party export FILE --binding BFILE) instead of the one that was sent")
	return cmd
}

// offerOf is the newer wallet proof that a party sent.
func (r *partyRun) offerOf(ctx context.Context, name string) (*parties.BindingEvidence, error) {
	offers, err := r.node().ProofOffers(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range offers {
		if o.Name == name {
			return &parties.BindingEvidence{Statement: o.Statement, Key: o.Key}, nil
		}
	}
	return nil, fmt.Errorf("%w: %s sends one with spo party proof send, or give a file with --binding BFILE", multisig.ErrNoOffer, name)
}

func (a *app) partyProofRejectCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "reject NAME",
		Short: "Drop a peer's newer wallet proof; the recorded one stays",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				ev, err := r.offerOf(ctx, args[0])
				if err != nil {
					return err
				}
				if err := r.node().DropOffer(ctx, args[0], ev.Statement); err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Dropped the wallet proof that %s sent. What is recorded is unchanged, and nothing is sent back.\n", safePlain(args[0]))
				return nil
			})
		},
	}
}

func (a *app) partyProofRevokeCommand() *cobra.Command {
	var wf walletFlags
	var all, yes bool
	var of string
	var to []string
	cmd := &cobra.Command{
		Use:   "revoke (--key NAME [--role payment|stake] | --print --wallet HEX | --import --sign1 HEX --cose-key HEX) [--of NAME | --all-devices] [--to NAME]... [--yes]",
		Short: "Withdraw your wallet's word for a device, and tell the peers",
		Long: `Sign, with the wallet key that vouched for it, that a device is not yours any more
as of now, and queue that for every active enrolled party (or each --to NAME). The
device is this one, or with --of NAME another device of yours that you enrolled
here (a lost laptop), or with --all-devices every device this wallet key ever
vouched for.

A peer's device checks the wallet's signature and marks the proof REVOKED when it
arrives, without asking: it only takes a label away. The enrollment stays; a peer
that should shut the device out runs spo party revoke. A proof made later with spo
party bind counts again.

The key is given as for spo party bind: --key signs in the vault or on the
hardware wallet, --print and --import use an external wallet (give the same --of,
--all-devices and --to again with --import).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mode, err := wf.mode()
			if err != nil {
				return err
			}
			if all && of != "" {
				return errors.New("give --of NAME or --all-devices, not both")
			}
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				svc, err := r.self(ctx)
				if err != nil {
					return err
				}
				target, what := proofsign.RevokeTarget{Device: svc.Device}, "this device"
				switch {
				case all:
					target, what = proofsign.RevokeTarget{All: true}, "EVERY device this wallet key vouched for"
				case of != "":
					p, err := r.byName(ctx, of)
					if err != nil {
						return err
					}
					target, what = proofsign.RevokeTarget{Device: p.Fingerprint}, p.Name+" ("+p.Fingerprint.String()+")"
				}
				names, err := r.activeNames(ctx, to)
				if err != nil {
					return err
				}
				for _, n := range names { // before anything is signed
					if p, err := r.byName(ctx, n); err != nil {
						return err
					} else if !p.Active() {
						return fmt.Errorf("%s is revoked here: nothing is sent to it", p.Name)
					}
				}
				w := a.d.Out
				var res proofsign.RevokeResult
				switch mode {
				case "key":
					if _, err := r.signing(); err != nil {
						return err
					}
					k, err := r.vaultKey(ctx, wf.key, wf.role)
					if err != nil {
						return err
					}
					ok, err := a.confirm(ctx, fmt.Sprintf("Withdraw the wallet's word for %s, and tell %d enrolled part(ies)?", what, len(names)), yes)
					if err != nil {
						return err
					}
					if !ok {
						return errors.New("not revoked: nothing was signed")
					}
					if res, err = svc.Revoke(ctx, k, target); err != nil {
						return proveErr(err)
					}
				case "print":
					ext, err := wf.externalWallet()
					if err != nil {
						return err
					}
					if err := a.confirmExternalKey(ctx, svc, ext); err != nil {
						return err
					}
					p, err := svc.PrintRevoke(ctx, ext, target)
					if err != nil {
						return bindErr(err)
					}
					fmt.Fprintf(w, "This withdraws the wallet's word for %s, as of %s.\n", what, utcText(p.Revoke.NotBefore))
					fmt.Fprintf(w, "Sign this with the wallet whose key hash is %x.\n  payload (sign exactly this one line, not hashed):\n    %s\n  payload (hex)\n    %s\n  address to sign for (hex)\n    %s\n",
						p.WalletKey[:], p.PayloadText(), p.PayloadHex(), p.SignForHex())
					fmt.Fprintf(w, "Then, within %d minutes: the same command with --import --sign1 HEX --cose-key HEX\n", int(proofsign.PreparedLifetime/time.Minute))
					return nil
				case "import":
					s1, key, err := wf.answer()
					if err != nil {
						return err
					}
					if res, err = svc.ImportRevoke(ctx, s1, key); err != nil {
						return bindErr(err)
					}
					what = "the device named in the request you printed"
					if res.Revoke.All {
						what = "EVERY device this wallet key vouched for"
					} else if res.Revoke.Device == svc.Device {
						what = "this device"
					}
				}
				fmt.Fprintf(w, "Revoked: the wallet key %x does not vouch for %s any more, as of %s.\n", res.WalletKey[:], what, utcText(res.Revoke.NotBefore))
				if len(names) == 0 {
					fmt.Fprintln(w, "No active enrolled party to tell.")
					return nil
				}
				items, err := r.node().QueueMail(ctx, names, party.WalletRevoke{Statement: res.Statement, Key: res.COSEKey}, mail.DefaultTTL)
				if err != nil {
					return fmt.Errorf("the revoke is signed, but NOT queued for the peers: run the command again to sign and queue another: %w", err)
				}
				return r.printQueued(ctx, items)
			})
		},
	}
	wf.addKey(cmd)
	cmd.Flags().StringVar(&of, "of", "", "another device of yours, by the name you enrolled it under (default: this device)")
	cmd.Flags().BoolVar(&all, "all-devices", false, "every device this wallet key vouched for")
	cmd.Flags().StringArrayVar(&to, "to", nil, "tell only this enrolled party (repeatable; default: every active one)")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask")
	return cmd
}
