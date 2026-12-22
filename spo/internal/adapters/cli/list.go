package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
)

// listClasses are the lines of `spo list`, in order; a class marked optional is
// printed only when the workspace has one.
var listClasses = []struct {
	class, title string
	optional     bool
}{
	{uihint.ClassWallet, "wallets", false},
	{uihint.ClassStake, "stake accounts", false},
	{uihint.ClassPool, "pools", false},
	{uihint.ClassDRep, "DReps", false},
	{uihint.ClassParty, "parties", false},
	{uihint.ClassPolicy, "policies", true},
	{uihint.ClassAsset, "assets", true},
	{uihint.ClassCommitteeCold, "committee cold", true},
	{uihint.ClassCommitteeHot, "committee hot", true},
	{uihint.ClassCalidus, "Calidus keys", true},
	{uihint.ClassVotingKey, "voting keys", true},
}

// spec: SPO-Xcustody-IF-013
func (a *app) listCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List what this workspace holds, by name: wallets, stake accounts, pools, DReps, parties",
		Long: `The names of what this workspace holds, and their kinds. Nothing else is
printed: no key, no address, no balance. It asks no chain. A name is what the
other commands take: a wallet is named without .payment, a stake account without
.staking.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withEnv(cmd, envSpec{}, func(ctx context.Context, s *session, _ *Env, _ WireOptions) error {
				names, err := namesIn(ctx, a.d, a, s.Store, s.Anchored)
				if err != nil {
					return err
				}
				for _, c := range listClasses {
					got := names[c.class]
					if len(got) == 0 && c.optional {
						continue
					}
					line := "-"
					if len(got) > 0 {
						safe := make([]string, len(got))
						for i, n := range got {
							safe[i] = textsafe.Text(n)
						}
						line = strings.Join(safe, ", ")
					}
					fmt.Fprintf(a.d.Out, "%-16s %s\n", c.title, line)
				}
				return nil
			})
		},
	}
}
