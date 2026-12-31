package cli

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/catalyst"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
	"github.com/mochipool/workbench/spo/internal/ports/catalystport"
)

func (a *app) catalystStatusCommand() *cobra.Command {
	var req catalyst.StatusRequest
	var cf chainFlags
	cmd := &cobra.Command{
		Use:   "status (<voting-key> | --stake NAME | --registration NAME)",
		Short: "Show the voting power and delegation the Catalyst service reports",
		Long: `Ask the Catalyst service (upstream 09a query) and print what it reports:

  <voting-key>        a stored voting key, 64 or 128 hex digits, or a bech32
                      key: its voting power and the delegators counted for it
  --stake NAME        a stake account of the workspace: the voting keys the
                      service holds for it, and the power of each
  --registration NAME a registration made by catalyst register: the same for
                      its stake key, and whether the service holds the
                      delegation of the file

The numbers are the service's own, from the snapshot it names, by its own rules;
spo verifies none of them against the chain. The service learns the keys asked
about. Its host is [catalyst] url in config.toml ("off" switches it off); mainnet
and preprod default to the Catalyst API upstream uses, preview has none. Not in
offline mode.

NOT VERIFIED against the real service: built from upstream's requests and
tested against a stand-in.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				req.VoteKey = args[0]
			}
			n := 0
			for _, s := range []string{req.VoteKey, req.Stake, req.Registration} {
				if s != "" {
					n++
				}
			}
			if n != 1 {
				return catalyst.ErrOneSubject
			}
			return a.withEnv(cmd, envSpec{flags: &cf, needs: []Need{CapCatalystStatus}}, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				res, err := catalyst.QueryVotingPower{Store: s.Store, Service: env.Catalyst, NetworkID: env.NetworkID}.Run(ctx, req)
				if err != nil {
					return err
				}
				printCatalystStatus(a.d.Out, res)
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&req.Stake, "stake", "", "a stake account of the workspace")
	cmd.Flags().StringVar(&req.Registration, "registration", "", "a stored registration")
	addChainFlags(cmd, &cf, false)
	return cmd
}

func snapshotText(s catalystport.CatalystSnapshot) string {
	stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	out := "no snapshot time stated"
	if !s.AsAt.IsZero() {
		out = "snapshot of " + stamp(s.AsAt)
	}
	out += ", last updated " + stamp(s.LastUpdated)
	if s.Final {
		return out + ", final"
	}
	return out + ", not final"
}

func cvote(k [32]byte) string {
	s, err := chain.Bech32Encode("cvote_vk", k[:])
	if err != nil {
		return hex.EncodeToString(k[:])
	}
	return s
}

// printCatalystStatus says whose numbers these are and of which snapshot.
//
// spec: SPO-Xcatalyst-OUT-566, SPO-Xcatalyst-OUT-569, SPO-09a-OUT-008
func printCatalystStatus(w io.Writer, res catalyst.Status) {
	fmt.Fprintf(w, "Reported by the Catalyst service %s. spo verifies none of it against the chain.\n", textsafe.Quote(res.Service))
	if res.Registration != nil {
		fmt.Fprintf(w, "\nRegistration %s, nonce %d\n", textsafe.Text(res.Registration.Name+".vote-registration.cbor"), res.Nonce)
	}
	if res.StakeAddress != "" {
		fmt.Fprintf(w, "\nStake address  %s\n", res.StakeAddress)
		if s := res.Stake; s != nil {
			fmt.Fprintf(w, "  %s\n  stake counted    %s\n  rewards address  %s\n", snapshotText(s.CatalystSnapshot), adaText(s.RawPower), textsafe.Text(s.RewardAddress))
			if s.Delegations == nil {
				fmt.Fprintln(w, "  delegation       the service lists no voting keys")
			}
			for _, d := range s.Delegations {
				line := fmt.Sprintf("  delegated to     %s weight %d", cvote(d.VotingKey), d.Weight)
				if d.HasValue {
					line += ", " + adaText(d.Value)
				}
				if d.Group != "" {
					line += ", group " + textsafe.Text(d.Group)
				}
				fmt.Fprintln(w, line)
			}
		} else {
			fmt.Fprintln(w, "  The service reports no delegation for this stake key (yet).")
		}
	}
	switch res.Compared {
	case catalyst.SameDelegation:
		fmt.Fprintln(w, "The service holds the voting keys and weights of this registration.")
	case catalyst.OtherDelegation:
		fmt.Fprintln(w, "The service holds OTHER voting keys or weights than this registration: the snapshot is older than it, a later registration replaced it, or it was never sent.")
	}
	for _, v := range res.Voters {
		src := ""
		if v.Key.Source == "registration" {
			src = " (named in the registration)"
		}
		fmt.Fprintf(w, "\nVoting key  %s%s\n", cvote(v.Key.PublicKey), src)
		d := v.Data
		if d == nil {
			fmt.Fprintln(w, "  The service reports no data for this key (yet).")
			continue
		}
		fmt.Fprintf(w, "  %s\n  voting power  %s\n  delegators    %d\n", snapshotText(d.CatalystSnapshot), adaText(d.VotingPower), len(d.Delegators))
		if d.Group != "" {
			fmt.Fprintf(w, "  group         %s\n", textsafe.Text(d.Group))
		}
		for _, x := range v.Delegators {
			fmt.Fprintf(w, "  delegator  %s\n    public key       %s\n", x.Address, hex.EncodeToString(x.PublicKey[:]))
			if x.Stake == nil {
				fmt.Fprintf(w, "    query error      %s\n", textsafe.Text(strings.TrimSpace(x.Err.Error())))
				continue
			}
			fmt.Fprintf(w, "    rewards address  %s\n    stake counted    %s\n", textsafe.Text(x.Stake.RewardAddress), adaText(x.Stake.RawPower))
		}
		if v.Unlisted > 0 {
			fmt.Fprintf(w, "  %d more delegators were not asked about.\n", v.Unlisted)
		}
	}
}
