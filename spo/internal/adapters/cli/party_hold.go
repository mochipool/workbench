package cli

import (
	"context"
	"errors"
	"fmt"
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

What the holder learns: who of the two writes to whom, when, how large each
envelope is, how long it may wait, and that it was taken. It cannot read, change
or invent anything. It can lose or delay what it holds, so "held" is never
"delivered": spo outbox says "delivered" only after the recipient's own device
signed for it. The holder has the encrypted envelope itself: should the
recipient's identity key ever leak, a holder that kept copies could read them.

Never held: anything for a pool cold key, a new identity, a link card.`,
	}
	c.AddCommand(a.partyHoldAllowCommand(), a.partyHoldDenyCommand(), a.partyHoldOfferCommand(), a.partyHoldWithdrawCommand(), a.partyHoldListCommand())
	return c
}

// changeHold gives or ends this device's part and prints what it did. ask, when it
// is given, is answered before anything changes.
func (a *app) changeHold(cmd *cobra.Command, q multisig.HoldRequest, end bool, said string, ask func(context.Context) error) error {
	return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
		if ask != nil {
			if err := ask(ctx); err != nil {
				return err
			}
		}
		do := r.node().GrantHold
		if end {
			do = r.node().EndHold
		}
		if err := do(ctx, q); err != nil {
			if errors.Is(err, mail.ErrNoHoldGrant) {
				return fmt.Errorf("%w: see spo party hold list", err)
			}
			return partyIdentityErr(err)
		}
		fmt.Fprintf(a.d.Out, "%s\nTheir devices learn it in the next session with each. See: spo party hold list\n", said)
		return nil
	})
}

func (a *app) partyHoldAllowCommand() *cobra.Command {
	var peer string
	var yes bool
	cmd := &cobra.Command{
		Use:   "allow HOLDER --for NAME [--yes]",
		Short: "Allow a party to hold the mail between you and another party",
		Long: `Allow the device of HOLDER to keep sealed mail between you and the party NAME, in
both directions, while the other one is away. Nothing is given to HOLDER, and
nothing is taken from it, before you allow it. It starts when NAME has allowed
HOLDER for you and HOLDER has offered it for the two of you.

Before you agree, the command says what HOLDER will learn. More about it:
spo party hold --help`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			holder, name := safePlain(args[0]), safePlain(peer)
			ask := func(ctx context.Context) error {
				fmt.Fprintf(a.d.Out, `%[1]s's device will keep sealed mail between you and %[2]s while one of you is away.
  It learns who of you writes to whom, when, how large each envelope is, how
  long it may wait, and that it was taken.
  It cannot read, change or invent mail. It can lose or delay what it holds.
  If your identity key or that of %[2]s ever leaks, a holder that kept copies
  can read what was sent to that key.
`, holder, name)
				ok, err := a.confirm(ctx, fmt.Sprintf("Allow %s to hold the mail between you and %s?", holder, name), yes)
				if err == nil && !ok {
					err = errors.New("not allowed: nothing was changed")
				}
				return err
			}
			return a.changeHold(cmd, multisig.HoldRequest{Keeper: args[0], One: peer}, false,
				fmt.Sprintf("%s may hold the mail between you and %s.", holder, name), ask)
		},
	}
	cmd.Flags().StringVar(&peer, "for", "", "the party at the other end of the mail")
	_ = cmd.MarkFlagRequired("for")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask (what the holder learns is still printed)")
	return cmd
}

func (a *app) partyHoldDenyCommand() *cobra.Command {
	var peer string
	cmd := &cobra.Command{
		Use:   "deny HOLDER --for NAME",
		Short: "Take back what spo party hold allow gave",
		Long: `HOLDER may not hold the mail between you and NAME any more. From now on this
device gives it nothing and takes nothing from it for that pair. Its device is
asked to delete what it holds; that it does cannot be checked. What waits in
your outbox goes on waiting for NAME itself.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.changeHold(cmd, multisig.HoldRequest{Keeper: args[0], One: peer}, true,
				fmt.Sprintf("%s may no longer hold the mail between you and %s.", safePlain(args[0]), safePlain(peer)), nil)
		},
	}
	cmd.Flags().StringVar(&peer, "for", "", "the party at the other end of the mail")
	_ = cmd.MarkFlagRequired("for")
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
			return a.changeHold(cmd, multisig.HoldRequest{One: args[0], Other: args[1]}, false,
				fmt.Sprintf("This device holds the mail between %s and %s, once both allow it.", safePlain(args[0]), safePlain(args[1])), nil)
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
			return a.changeHold(cmd, multisig.HoldRequest{One: args[0], Other: args[1]}, true,
				fmt.Sprintf("This device holds nothing between %s and %s any more.", safePlain(args[0]), safePlain(args[1])), nil)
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
