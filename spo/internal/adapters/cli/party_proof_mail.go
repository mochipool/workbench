package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/ownproof"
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
		Short: "Renew and withdraw wallet proofs after enrollment: send, ask, accept, reject, revoke",
		Long: `A wallet proof (spo party bind) says that a wallet key vouches for a device until a
date. These commands carry a newer one to the parties that enrolled you, take the
one a peer sends, and withdraw one when a device is lost or replaced.

To renew yours:    spo party bind --key NAME, then spo party proof send
To have a peer renew: spo party proof ask NAME (spo party list says when one ends)
To take a peer's:  spo party proof accept NAME (you confirm its fingerprint again)
To withdraw yours: spo party proof revoke --key NAME
To withdraw yours without the wallet key: spo party proof revoke --by-device

A wallet proof is a label for the operator. It never gives a party a right, and
withdrawing it takes none: to shut a party out, use spo party revoke.`,
	}
	c.AddCommand(a.partyProofSendCommand(), a.partyProofAskCommand(), a.partyProofAcceptCommand(), a.partyProofRejectCommand(), a.partyProofRevokeCommand())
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

// partyProofAskCommand asks peers for a newer standing proof.
//
// spec: SPO-Xmail-IF-049
func (a *app) partyProofAskCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "ask [NAME]...",
		Short: "Ask peers for a newer wallet proof before theirs ends",
		Long: `Ask each NAME for a newer wallet proof of its device. With no NAME, ask every
active party whose recorded proof has ended or ends within 14 days, and that was
not asked yet.

The question travels like all mail and shows in the peer's inbox with the commands
that answer it. Nothing answers it by itself. What the peer then sends waits here:
spo party proof accept NAME, where you confirm its fingerprint again. A device with
an older version of this program refuses the question, and spo outbox still says
that it was delivered.

This asks for the standing proof, which is signed for up to 180 days. To see that a
peer holds its wallet key now, use spo party challenge NAME.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				names := args
				if len(names) == 0 {
					var err error
					if names, err = r.toRenew(ctx); err != nil {
						return err
					}
					if len(names) == 0 {
						fmt.Fprintln(a.d.Out, "No recorded wallet proof ends soon, or its party was asked already. Name a party to ask it anyway.")
						return nil
					}
				}
				items, err := r.node().AskRenewal(ctx, names)
				if err != nil {
					return partyIdentityErr(err)
				}
				return r.printQueued(ctx, items)
			})
		},
	}
}

// toRenew names the active parties whose recorded wallet proof has ended or ends
// soon, that were not asked for a newer one and offer none.
func (r *partyRun) toRenew(ctx context.Context) ([]string, error) {
	ps, err := parties.List{Store: r.s.Store, Registry: r.kit().Registry}.Run(ctx)
	if err != nil {
		return nil, err
	}
	v, err := r.peerView(ctx, false, "")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range ps {
		if !p.Active() || p.Proof == nil || p.Proof.Unverified != "" {
			continue
		}
		_, asked := v.asked[p.Fingerprint]
		_, offered := v.offers[p.Name]
		if _, soon := v.ending(p); !asked && !offered && (soon || v.now.Unix() > p.Proof.Until) {
			out = append(out, p.Name)
		}
	}
	return out, nil
}

// renewalWanted is a party's question for a newer proof, with what answers it.
type renewalWanted struct {
	multisig.Renewal
	text string
	path []string
	args []string
}

// ownProof is how this device's own standing proof is.
func (r *partyRun) ownProof(ctx context.Context) (ownproof.Status, error) {
	l, err := r.kit().Kit.Local(ctx)
	if err != nil {
		return ownproof.Status{}, partyIdentityErr(err)
	}
	fp := l.Identity().Fingerprint()
	l.Destroy()
	return ownproof.Service{Store: r.s.Store, Clock: r.env.Clock, Device: fp}.Status(ctx)
}

// renewalsWanted lists what peers asked for and what the operator can do about it.
//
// spec: SPO-Xmail-IF-049
func (r *partyRun) renewalsWanted(ctx context.Context) ([]renewalWanted, error) {
	wanted, _, err := r.node().Renewals(ctx)
	if err != nil || len(wanted) == 0 {
		return nil, err
	}
	own, err := r.ownProof(ctx)
	if err != nil {
		return nil, err
	}
	var out []renewalWanted
	for _, q := range wanted {
		x := renewalWanted{Renewal: q, path: []string{"party", "bind"}, text: "sign one with spo party bind --key WALLET, then spo party proof send " + q.Name}
		if b := own.Binding; b != nil && !own.Expired && (q.Has.IsZero() || b.Until > q.Has.Unix()) {
			x.path, x.args, x.text = []string{"party", "proof", "send"}, []string{q.Name}, "you have one: spo party proof send "+q.Name
		}
		if !q.Has.IsZero() {
			x.text = "the one it has ends " + mail.Clock(q.Has) + "; " + x.text
		}
		out = append(out, x)
	}
	return out, nil
}

// proofNotices says which wallet proofs end soon or have ended: this device's own,
// and those of the active peers.
//
// spec: SPO-Xmail-OUT-012
func (r *partyRun) proofNotices(ctx context.Context) (out []string) {
	if s := r.ownProofNotice(ctx); s != "" {
		out = append(out, s)
	}
	ps, err := parties.List{Store: r.s.Store, Registry: r.kit().Registry}.Run(ctx)
	if err != nil {
		return out // a courtesy: the commands about proofs report the error
	}
	v, err := r.peerView(ctx, false, "")
	if err != nil {
		return out
	}
	for _, p := range ps {
		if days, soon := v.ending(p); p.Active() && soon {
			out = append(out, fmt.Sprintf("The wallet proof of %s ends %s; %s", p.Name, endsIn(days), v.renewText(p)))
		}
	}
	return out
}

func (r *partyRun) ownProofNotice(ctx context.Context) string {
	st, err := r.ownProof(ctx)
	switch {
	case err != nil || st.Binding == nil || !st.RenewDue:
		return ""
	case st.Expired:
		return "This device's own wallet proof has ended: renew it with spo party bind --key WALLET, then spo party proof send"
	}
	return "This device's own wallet proof ends " + endsIn(st.DaysLeft) + ": renew it with spo party bind --key WALLET, then spo party proof send"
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
		Short: "Drop a peer's newer wallet proof, or its question for one of yours",
		Long: `Drop the newer wallet proof that NAME sent, and its question for a newer one of
this device, whichever of them waits. The recorded proof stays, and nothing is sent
back.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				asked := r.node().DropRenewal(ctx, args[0])
				if asked == nil {
					fmt.Fprintf(a.d.Out, "Dropped the question of %s for a newer wallet proof. Nothing is sent back.\n", safePlain(args[0]))
				} else if !errors.Is(asked, multisig.ErrNoRenewal) {
					return asked
				}
				ev, err := r.offerOf(ctx, args[0])
				if errors.Is(err, multisig.ErrNoOffer) && asked == nil {
					return nil
				}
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
	var all, yes, byDevice bool
	var of string
	var to []string
	cmd := &cobra.Command{
		Use:   "revoke (--key NAME [--role payment|stake] | --print --wallet HEX | --import --sign1 HEX --cose-key HEX | --by-device) [--of NAME | --all-devices] [--to NAME]... [--yes]",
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
--all-devices and --to again with --import).

When the wallet key is lost or out of reach, --by-device withdraws every wallet
proof of THIS device with the device's own key, and the peers show it as revoked by
the device. It cannot speak for another device: for a lost laptop you need the
wallet key, or each peer runs spo party revoke.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mode, err := "by-device", error(nil)
			if byDevice {
				if all || of != "" || wf.any() {
					return errors.New("--by-device withdraws the proofs of this device with its own key: it goes with --to and --yes only")
				}
			} else if mode, err = wf.mode(); err != nil {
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
				var body party.Body
				switch mode {
				case "by-device":
					ok, err := a.confirm(ctx, fmt.Sprintf("Withdraw every wallet proof of this device with its own key, and tell %d enrolled part(ies)?", len(names)), yes)
					if err != nil {
						return err
					}
					if !ok {
						return errors.New("not revoked: nothing was signed")
					}
					local, err := r.kit().Kit.Local(ctx)
					if err != nil {
						return partyIdentityErr(err)
					}
					rv, err := svc.RevokeByDevice(ctx, local.SignDeviceRevoke)
					local.Destroy()
					if err != nil {
						return err
					}
					body = rv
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
				if rv, ok := body.(party.DeviceRevoke); ok {
					fmt.Fprintf(w, "Revoked: no wallet proof made for this device until %s counts any more.\n", utcText(rv.NotBefore))
				} else {
					body = party.WalletRevoke{Statement: res.Statement, Key: res.COSEKey}
					fmt.Fprintf(w, "Revoked: the wallet key %x does not vouch for %s any more, as of %s.\n", res.WalletKey[:], what, utcText(res.Revoke.NotBefore))
				}
				if len(names) == 0 {
					fmt.Fprintln(w, "No active enrolled party to tell.")
					return nil
				}
				items, err := r.node().QueueMail(ctx, names, body, mail.DefaultTTL)
				if err != nil {
					return fmt.Errorf("the revoke is signed, but NOT queued for the peers: run the command again to sign and queue another: %w", err)
				}
				return r.printQueued(ctx, items)
			})
		},
	}
	wf.addKey(cmd)
	cmd.Flags().BoolVar(&byDevice, "by-device", false, "withdraw this device's wallet proofs with the device's own key, without the wallet key")
	cmd.Flags().StringVar(&of, "of", "", "another device of yours, by the name you enrolled it under (default: this device)")
	cmd.Flags().BoolVar(&all, "all-devices", false, "every device this wallet key vouched for")
	cmd.Flags().StringArrayVar(&to, "to", nil, "tell only this enrolled party (repeatable; default: every active one)")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask")
	return cmd
}
