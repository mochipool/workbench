package cli

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/stake"
)

// stakeExportKeyCommand and stakeImportKeyCommand carry the public half of a stake
// key from the owner who holds it to the operator who builds the registration.

// writeNew writes a file of the operator's, which replaces one only when asked to.
func writeNew(path string, b []byte, overwrite bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%w (use --overwrite to replace it)", err)
	}
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (a *app) stakeExportKeyCommand() *cobra.Command {
	var overwrite bool
	cmd := &cobra.Command{
		Use:   "export-key <name> <file>",
		Short: "Write the PUBLIC stake key of an account, to give to another operator",
		Long: `Write the public (verification) key of the stake account <name> to <file>. It holds
no secret. An operator who builds a pool registration with you as an owner takes
it in with: spo stake import-key NAME FILE. Your signing key stays here, and your
device is asked for a signature (spo party review).

Compare the stake address that is printed with what the other operator sees, over
the phone.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{needs: []Need{CapAddressMake}}, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				k, err := stake.PublicKeys{Store: s.Store, Addresses: env.Addresses, NetworkID: env.NetworkID}.Export(ctx, args[0])
				if err != nil {
					return err
				}
				if err := writeNew(args[1], k.Envelope, overwrite); err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Wrote the PUBLIC stake key of %s to %s. It holds no secret.\n  stake address  %s\nThe other operator takes it in with: spo stake import-key NAME FILE\nand reads you the stake address they see: it must be this one.\n", k.Name, args[1], k.Address)
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace the file")
	return cmd
}

func (a *app) stakeImportKeyCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "import-key <name> <file>",
		Short: "Take in the PUBLIC stake key of an owner who signs on another device",
		Long: `Store the public stake key in <file> (made by spo stake export-key on the owner's
device, or a <name>.staking.vkey of the upstream scripts) as the stake account
<name>. This workspace can then name the owner in a pool descriptor and make the
delegation certificate, and can never sign for them. A file with a signing key is
refused, and nothing that is stored is replaced.

Read the stake address that is printed to the owner over the phone. A wrong key here
makes somebody else an owner of your pool.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readBounded(args[1], stake.MaxPublicKeyFile)
			if err != nil {
				return err
			}
			return a.withEnv(cmd, envSpec{needs: []Need{CapAddressMake}}, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				k, err := stake.PublicKeys{Store: s.Store, Addresses: env.Addresses, NetworkID: env.NetworkID}.Import(ctx, args[0], raw)
				if err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, `Stored the public stake key of %[1]s. Its signing key is not here.
  stake address  %[2]s
Read this address to the owner over the phone before you go on.

Next, for a pool with this owner:
  spo stake delegation-cert POOL %[1]s
  spo pool descriptor new POOL --owner YOU --owner %[1]s:PARTY ...   (PARTY: the name you enrolled the owner's device under)
`, k.Name, k.Address)
				return nil
			})
		},
	}
}
