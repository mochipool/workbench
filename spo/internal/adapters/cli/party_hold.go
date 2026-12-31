package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// `spo party hold`: holder peers (ADR 0017). The commands give and take back this
// device's own yes; the session does the rest.

func (a *app) partyHoldCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "hold",
		Short: "Keeper peers: let a party keep mail for another who is away",
		Long: `Mail goes directly from device to device, so two parties who are never in a
session at the same time cannot write to each other. A third party of the group,
whose device runs spo session or spo serve, can hold the sealed mail between the
two and hand it over when the other one comes online.

All three operators must agree, each on their own device, in any order. For mail
between alice and carol that bob holds:

  alice: spo party hold allow bob --for carol
  carol: spo party hold allow bob --for alice
  bob:   spo party hold offer alice carol

It is off until then, and any of the three can end it. It works in both
directions. Mail still goes directly whenever the two meet.

What the holder learns: who of the two writes to whom, when, roughly how large
each envelope is (they are filled up to one of four sizes, unless config.toml says
[mail] hold_padding = false), how long it may wait, and that it was taken. It cannot read, change
or invent anything. It can lose or delay what it holds, so "held" is never
"delivered": spo outbox says "delivered" only after the recipient's own device
signed for it. The holder has the encrypted envelope itself: should the
recipient's identity key ever leak, a holder that kept copies could read them.

Never held: anything for a pool cold key, a new identity, a link card.`,
	}
	c.AddCommand(a.partyHoldAllowCommand(), a.partyHoldDenyCommand(), a.partyHoldOfferCommand(), a.partyHoldWithdrawCommand(), a.partyHoldListCommand())
	return c
}

// printEndedHolds says which hold grants a new identity ended, and how each is given
// again: a grant names a fingerprint and is never carried over.
//
// spec: SPO-Xmail-INV-028
func printEndedHolds(w io.Writer, qs []multisig.HoldRequest, others string) {
	if len(qs) == 0 {
		return
	}
	fmt.Fprintf(w, "  %d hold grant(s) named the old identity and ended. Give those you still want again:\n", len(qs))
	for _, q := range qs {
		if q.Keeper == "" {
			fmt.Fprintf(w, "    spo party hold offer %s %s\n", safePlain(q.One), safePlain(q.Other))
		} else {
			fmt.Fprintf(w, "    spo party hold allow %s --for %s\n", safePlain(q.Keeper), safePlain(q.One))
		}
	}
	fmt.Fprintf(w, "  %s\n", others)
}

// changeHold gives or ends this device's part and prints what it did. choose says
// which grants, and asks when there is something to ask, before anything changes.
func (a *app) changeHold(cmd *cobra.Command, end bool, choose func(ctx context.Context, n multisig.Node) (qs []multisig.HoldRequest, said string, err error)) error {
	return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
		n := r.node()
		qs, said, err := choose(ctx, n)
		if err != nil {
			return partyIdentityErr(err)
		}
		if len(qs) == 0 {
			fmt.Fprintln(a.d.Out, said)
			return nil
		}
		do := n.GrantHold
		if end {
			do = n.EndHold
		}
		if err := do(ctx, qs...); err != nil {
			if errors.Is(err, mail.ErrNoHoldGrant) {
				return fmt.Errorf("%w: see spo party hold list", err)
			}
			return partyIdentityErr(err)
		}
		fmt.Fprintf(a.d.Out, "%s\nTheir devices learn it in the next session with each. See: spo party hold list\n", said)
		return nil
	})
}

// oneHold is a choice that was made on the command line.
func oneHold(q multisig.HoldRequest, said string) func(context.Context, multisig.Node) ([]multisig.HoldRequest, string, error) {
	return func(context.Context, multisig.Node) ([]multisig.HoldRequest, string, error) {
		return []multisig.HoldRequest{q}, said, nil
	}
}

// pairFlags are --for NAME and --for-all, of which one is given.
func pairFlags(cmd *cobra.Command, peer *string, all *bool, what string) func() error {
	cmd.Flags().StringVar(peer, "for", "", "the party at the other end of the mail")
	cmd.Flags().BoolVar(all, "for-all", false, what)
	return func() error {
		if (*peer != "") == *all {
			return errors.New("say for whose mail: --for NAME, or --for-all")
		}
		return nil
	}
}

func pairNames(qs []multisig.HoldRequest) string {
	var out []string
	for _, q := range qs {
		out = append(out, safePlain(q.One))
	}
	return strings.Join(out, ", ")
}

func (a *app) partyHoldAllowCommand() *cobra.Command {
	var peer string
	var yes, all bool
	cmd := &cobra.Command{
		Use:   "allow HOLDER --for NAME | --for-all [--yes]",
		Short: "Allow a party to hold the mail between you and another party",
		Long: `Allow the device of HOLDER to keep sealed mail between you and the party NAME, in
both directions, while the other one is away. Nothing is given to HOLDER, and
nothing is taken from it, before you allow it. It starts when NAME has allowed
HOLDER for you and HOLDER has offered it for the two of you.

With --for-all it is every party you have enrolled now, HOLDER aside. HOLDER
then learns the fingerprint of each party you have enrolled, whether or not it
ever holds for the two of you, so each pair is listed before you are asked. A
party you enrol later is not included.

Before you agree, the command says what HOLDER will learn. More about it:
spo party hold --help`,
		Args: cobra.ExactArgs(1),
	}
	check := pairFlags(cmd, &peer, &all, "every party enrolled now; each pair is listed before you are asked")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := check(); err != nil {
			return err
		}
		holder := safePlain(args[0])
		// spec: SPO-Xmail-IF-064
		return a.changeHold(cmd, false, func(ctx context.Context, n multisig.Node) ([]multisig.HoldRequest, string, error) {
			qs, name, question := []multisig.HoldRequest{{Keeper: args[0], One: peer}}, safePlain(peer), ""
			w := a.d.Out
			if all {
				v, err := n.PairsFor(ctx, args[0])
				if err != nil {
					return nil, "", err
				}
				if qs = v.New; len(qs) == 0 {
					return nil, fmt.Sprintf("There is no pair to add: %s may hold for %d already.", holder, len(v.Allowed)), nil
				}
				name = "each of them"
				question = fmt.Sprintf("Allow %s to hold the mail of these %d pairs?", holder, len(qs))
				fmt.Fprintf(w, "%s learns of these %d pairs that you two exchange mail:\n", holder, len(qs))
				for _, q := range qs {
					fmt.Fprintf(w, "  you and %s\n", safePlain(q.One))
				}
				if len(v.Allowed) > 0 {
					fmt.Fprintf(w, "Allowed already: %s\n", pairNames(v.Allowed))
				}
			} else {
				question = fmt.Sprintf("Allow %s to hold the mail between you and %s?", holder, name)
			}
			size := "roughly how large each envelope is (one of four sizes)"
			if n.HoldUnpadded {
				size = "how large each envelope is"
			}
			fmt.Fprintf(w, `%[1]s's device will keep sealed mail between you and %[2]s while one of you is away.
  It learns who of you writes to whom, when, %[3]s,
  how long it may wait, and that it was taken.
  It cannot read, change or invent mail. It can lose or delay what it holds.
  If your identity key or that of %[2]s ever leaks, a holder that kept copies
  can read what was sent to that key.
`, holder, name, size)
			ok, err := a.confirm(ctx, question, yes)
			if err == nil && !ok {
				err = errors.New("not allowed: nothing was changed")
			}
			return qs, fmt.Sprintf("%s may hold the mail between you and %s.", holder, pairNames(qs)), err
		})
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask (what the holder learns is still printed)")
	return cmd
}

func (a *app) partyHoldDenyCommand() *cobra.Command {
	var peer string
	var all bool
	cmd := &cobra.Command{
		Use:   "deny HOLDER --for NAME | --for-all",
		Short: "Take back what spo party hold allow gave",
		Long: `HOLDER may not hold the mail between you and NAME any more, or with --for-all
between you and anybody. From now on this device gives it nothing and takes
nothing from it for that pair. Its device is asked to delete what it holds; that
it does cannot be checked. What waits in your outbox goes on waiting for NAME
itself.`,
		Args: cobra.ExactArgs(1),
	}
	check := pairFlags(cmd, &peer, &all, "every party you allowed HOLDER for")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := check(); err != nil {
			return err
		}
		return a.changeHold(cmd, true, func(ctx context.Context, n multisig.Node) ([]multisig.HoldRequest, string, error) {
			qs := []multisig.HoldRequest{{Keeper: args[0], One: peer}}
			if all {
				v, err := n.PairsFor(ctx, args[0])
				if err != nil {
					return nil, "", err
				}
				if qs = v.Allowed; len(qs) == 0 {
					return nil, "", mail.ErrNoHoldGrant
				}
			}
			return qs, fmt.Sprintf("%s may no longer hold the mail between you and %s.", safePlain(args[0]), pairNames(qs)), nil
		})
	}
	return cmd
}

func (a *app) partyHoldOfferCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "offer NAME NAME",
		Short: "Offer to hold the mail between two parties on this device",
		Long: fmt.Sprintf(`Keep sealed mail between the two parties on this device while its recipient is
away, and hand it over when they come online. It starts when both have allowed
it. Your device does so while spo session or spo serve runs, so this is for a
device that is on often.

You cannot read what you hold. It is deleted when it is handed over or its time
runs out. At most %d envelopes and %d MiB are held in all, %d and %d MiB of them
from one party. That room is shared out among the parties the sender may have mail
held for, so that one of them cannot use it up.`, mail.MaxHeld, mail.MaxHeldBytes>>20, mail.MaxHeldPerSender, mail.MaxHeldBytesPerSender>>20),
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.changeHold(cmd, false, oneHold(multisig.HoldRequest{One: args[0], Other: args[1]},
				fmt.Sprintf("This device holds the mail between %s and %s, once both allow it.", safePlain(args[0]), safePlain(args[1]))))
		},
	}
}

func (a *app) partyHoldWithdrawCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "withdraw NAME NAME",
		Short: "Stop holding the mail between two parties",
		Long: `This device stops holding mail between the two parties and deletes what it holds
between them. The sender's device still has each item and goes on trying.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.changeHold(cmd, true, oneHold(multisig.HoldRequest{One: args[0], Other: args[1]},
				fmt.Sprintf("This device holds nothing between %s and %s any more.", safePlain(args[0]), safePlain(args[1]))))
		},
	}
}

func holdNames(ps ...party.Party) string {
	var out []string
	for _, p := range ps {
		n := safePlain(p.Name)
		if n == "" {
			n = p.Fingerprint.String()
		}
		out = append(out, n)
	}
	return strings.Join(out, " and ")
}

// partyHoldListCommand is spo party hold list.
//
// spec: SPO-Xmail-IF-044
func (a *app) partyHoldListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Who may hold your mail, for whom you hold, and what you hold now",
		Long: `Three lists: the holders you allowed and whether each has said that it holds; the
pairs you offered to hold for and who of them has not allowed it yet; and what
this device holds now, with all that it knows of each envelope.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				v, err := r.node().Holds(ctx)
				if err != nil {
					return partyIdentityErr(err)
				}
				names, err := r.peerNames(ctx)
				if err != nil {
					return err
				}
				w := a.d.Out
				if len(v.Allowed)+len(v.Offered) == 0 {
					fmt.Fprintln(w, "Nobody holds mail for you, and you hold none. How it works: spo party hold --help")
				}
				for _, g := range v.Allowed {
					state := "active"
					if !g.Ready {
						state = fmt.Sprintf("not active: %s has not said that it holds (it must offer it, and %s must allow it)", holdNames(g.Keeper), holdNames(g.Peer))
					}
					fmt.Fprintf(w, "%s may hold the mail between you and %s: %s\n", holdNames(g.Keeper), holdNames(g.Peer), state)
				}
				for _, g := range v.Offered {
					state := "active"
					if len(g.Missing) > 0 {
						state = "not active: not yet allowed by " + holdNames(g.Missing...)
					}
					fmt.Fprintf(w, "You hold the mail between %s and %s: %s\n", holdNames(g.One), holdNames(g.Other), state)
				}
				for i, h := range v.Held {
					if i == 0 {
						fmt.Fprintf(w, "Held now (%d):\n", len(v.Held))
					}
					fmt.Fprintf(w, "  from %s for %s, %d bytes, since %s, until %s\n", peerName(names, h.From), peerName(names, h.To), h.Size, mail.Clock(h.Since), mail.Clock(h.Until))
				}
				return nil
			})
		},
	}
}
