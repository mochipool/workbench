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

Read the four groups that are printed to the other operator over the phone: they type
them, and a swapped file is then refused.`,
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
				fmt.Fprintf(a.d.Out, "Wrote the PUBLIC stake key of %s to %s. It holds no secret.\n  stake address  %s\nThe other operator takes it in with: spo stake import-key NAME FILE\nand asks you on the phone for these four groups of the address. Read them out:\n  %s\n", k.Name, args[1], k.Address, k.Groups())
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

A wrong key here makes somebody else an owner of your pool, so you type four groups of
the stake address that the owner reads to you over the phone (spo stake export-key
prints them there). There is no flag for them.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readBounded(args[1], stake.MaxPublicKeyFile)
			if err != nil {
				return err
			}
			return a.withEnv(cmd, envSpec{needs: []Need{CapAddressMake}}, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				uc := stake.PublicKeys{Store: s.Store, Addresses: env.Addresses, NetworkID: env.NetworkID}
				seen, err := uc.Inspect(ctx, args[0], raw)
				if err != nil {
					return err
				}
				// The address is not shown before the groups are typed, or they would be
				// copied from this screen.
				end := string(seen.Address)
				end = end[max(0, len(end)-4):]
				fmt.Fprintf(a.d.Out, "The public stake key of %s; its address ends in ...%s\nThe owner reads you FOUR groups of the stake address over the phone (their spo stake export-key prints them), not from a message that came with the file.\n", seen.Name, end)
				typed, err := a.term.ReadLine(ctx, "Type the four groups: ")
				if errors.Is(err, ErrNoTerminal) {
					return errors.New("no terminal: four groups of the stake address are typed by the operator from what the owner reads out, and there is no flag for them. Nothing was stored")
				}
				if err != nil {
					return err
				}
				k, err := uc.Import(ctx, args[0], raw, typed)
				if err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, `Stored the public stake key of %[1]s. Its signing key is not here.
  stake address  %[2]s

Next, for a pool with this owner:
  spo stake delegation-cert POOL %[1]s
  spo pool descriptor new POOL --owner YOU --owner %[1]s:PARTY ...   (PARTY: the name you enrolled the owner's device under)
`, k.Name, k.Address)
				return nil
			})
		},
	}
}
