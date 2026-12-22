package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/wallet"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
)

// The public half of a key goes from the computer that signs to the one that builds
// the transaction and collects the signature (--collect).

type publicKeyNoun struct {
	role custody.Role
	// noun is the command group, what the key in words, id the name of what is compared.
	noun, what, id string
	suffix         string // of the command names: "" or "-cold", "-hot"
}

var (
	drepKeyNoun   = publicKeyNoun{custody.RoleDRep, "drep", "DRep key", "DRep id", ""}
	ccColdKeyNoun = publicKeyNoun{custody.RoleCommitteeCold, "committee keys", "committee cold key", "member id", "-cold"}
	ccHotKeyNoun  = publicKeyNoun{custody.RoleCommitteeHot, "committee keys", "committee hot key", "hot key id", "-hot"}
	policyKeyNoun = publicKeyNoun{custody.RolePolicy, "policy", "policy key", "policy id", ""}
	walletKeyNoun = publicKeyNoun{custody.RolePayment, "wallet", "payment key", "address", ""}
)

func (a *app) exportPublicKeyCommand(n publicKeyNoun) *cobra.Command {
	var overwrite bool
	cmd := &cobra.Command{
		Use:   "export-key" + n.suffix + " <name> <file>",
		Short: "Write the PUBLIC " + n.what + ", for the computer that builds a transaction",
		Long: fmt.Sprintf(`Write the public (verification) %s of <name> to <file>. It holds no secret. The
computer that builds the transaction takes it in with spo %s import-key%s, builds
with --collect, and gives you a witness file to sign here.`, n.what, n.noun, n.suffix),
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{}, func(ctx context.Context, s *session, _ *Env, _ WireOptions) error {
				k, err := wallet.PublicKeys{Store: s.Store}.Export(ctx, n.role, args[0])
				if err != nil {
					return err
				}
				if err := writeNew(args[1], k.Envelope, overwrite); err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Wrote the PUBLIC %s of %s to %s. It holds no secret.\n  %s  %s\nThe other computer must show the same.\n", n.what, shown(k.Name), args[1], n.id, shown(k.ID))
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace the file")
	return cmd
}

func (a *app) importPublicKeyCommand(n publicKeyNoun) *cobra.Command {
	var until uint64
	var address string
	cmd := &cobra.Command{
		Use:   "import-key" + n.suffix + " <name> <file>",
		Short: "Take in the PUBLIC " + n.what + " of a key that is on another computer",
		Long: fmt.Sprintf(`Store the public %s in <file> (made by spo %s export-key%s, or the .vkey file of
the upstream scripts) as <name>. This workspace can then build transactions that
need the key, with --collect NAME, and can never sign with it. A file with a signing
key is refused, and nothing that is stored is replaced.

Compare the %s that is printed with the one on the other computer: it is computed
from the key.`, n.what, n.noun, n.suffix, n.id),
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readBounded(args[1], maxVKeyFile)
			if err != nil {
				return err
			}
			var spec envSpec
			if n.role == custody.RolePayment {
				spec = envSpec{config: true, needs: []Need{CapAddress, CapAddressMake}}
			}
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				uc := wallet.PublicKeys{Store: s.Store}
				if n.role == custody.RolePayment {
					uc.Addresses, uc.Builder, uc.NetworkID = env.AddressInspector, env.Addresses, env.NetworkID
				}
				req := wallet.PublicKeyImport{Role: n.role, Name: args[0], File: raw, Address: address}
				if cmd.Flags().Changed("valid-until") {
					req.ValidUntil = &until
				}
				k, err := uc.Import(ctx, req)
				if err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Stored the public %s of %s. Its signing key is not here.\n  %s  %s\nCompare this with the computer that holds the key, before you use it.\n", n.what, shown(k.Name), n.id, shown(k.ID))
				return nil
			})
		},
	}
	switch n.role {
	case custody.RolePolicy:
		cmd.Flags().Uint64Var(&until, "valid-until", 0, "the slot at which the policy ends, as spo policy new --lifetime printed it (default: a policy without a time limit)")
	case custody.RolePayment:
		cmd.Flags().StringVar(&address, "address", "", "the address of the wallet, when it has a stake part (default: the address without one)")
	}
	return cmd
}
