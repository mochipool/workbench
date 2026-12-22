package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/poolops"
)

// poolExportKeyCommand and poolImportKeyCommand carry the public half of a pool's
// cold key from the computer without a network to the one that builds the
// registration.

func (a *app) poolExportKeyCommand() *cobra.Command {
	var overwrite bool
	cmd := &cobra.Command{
		Use:   "export-key <pool> <file>",
		Short: "Write the PUBLIC cold key of a pool, for the computer that builds its registration",
		Long: `Write the public (verification) cold key of <pool> to <file>. It holds no secret.
The computer with a network takes it in with spo pool import-key, builds the
registration there (spo pool register --allow-pending) and gives you a witness file
to sign here. The cold signing key never leaves this computer.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{}, func(ctx context.Context, s *session, _ *Env, _ WireOptions) error {
				k, err := poolops.PublicKeys{Store: s.Store}.Export(ctx, args[0])
				if err != nil {
					return err
				}
				if err := writeNew(args[1], k.Envelope, overwrite); err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Wrote the PUBLIC cold key of %s to %s. It holds no secret.\n  pool id  %s\nThe other computer takes it in with: spo pool import-key %s FILE\nand must show this same pool id.\n", shown(k.Pool), args[1], k.ID.Bech32(), k.Pool)
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace the file")
	return cmd
}

func (a *app) poolImportKeyCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "import-key <pool> <file>",
		Short: "Take in the PUBLIC cold key of a pool whose cold key is on another computer",
		Long: `Store the public cold key in <file> (made by spo pool export-key on the computer that
holds the key, or a <pool>.node.vkey of the upstream scripts) as the cold key of
<pool>. This workspace can then make the pool's certificates and collect the
signatures of its registration, and can never sign for the pool. A file with a
signing key is refused, and nothing that is stored is replaced.

Compare the pool id that is printed with the one on the other computer.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readBounded(args[1], poolops.MaxPublicKeyFile)
			if err != nil {
				return err
			}
			return a.withEnv(cmd, envSpec{}, func(ctx context.Context, s *session, _ *Env, _ WireOptions) error {
				k, err := poolops.PublicKeys{Store: s.Store}.Import(ctx, args[0], raw)
				if err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, `Stored the public cold key of %[1]s. Its signing key is not here.
  pool id  %[2]s
Compare this pool id with the one on the computer that holds the key.

Next: spo pool vrf generate %[1]s, spo pool descriptor new %[1]s ..., spo pool cert generate %[1]s,
and spo pool register %[1]s PAYER --allow-pending: the cold key's signature then comes by file.
`, k.Pool, k.ID.Bech32())
				return nil
			})
		},
	}
}
