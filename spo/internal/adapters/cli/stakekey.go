package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/app/stake"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// stakeExportKeyCommand and stakeImportKeyCommand carry the public half of a stake
// key from the owner who holds it to the operator who builds the registration.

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
				flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
				if overwrite {
					flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
				}
				f, err := os.OpenFile(args[1], flags, 0o600)
				if err != nil {
					return fmt.Errorf("%w (use --overwrite to replace it)", err)
				}
				if _, err = f.Write(k.Envelope); err != nil {
					f.Close()
					return err
				}
				if err := f.Close(); err != nil {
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

<file> may also be a link card of an enrolled party that shares the key (spo party
card export --stake-key): the card's signature and its maker are checked, and the
key is the one called <name> in it, or its only one.

Read the stake address that is printed to the owner over the phone. A wrong key here
makes somebody else an owner of your pool.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readBounded(args[1], peerlink.MaxCardFile)
			if err != nil {
				return err
			}
			needs := []Need{CapAddressMake}
			_, _, isCard := peerlink.SplitCard(raw)
			if isCard {
				needs = append(needs, CapParty, CapClock)
			}
			return a.withEnv(cmd, envSpec{needs: needs, sealed: isCard}, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				raw := raw
				if isCard {
					var from string
					if raw, from, err = stakeKeyOfCard(ctx, s, env, args[0], raw); err != nil {
						return err
					}
					fmt.Fprintf(a.d.Out, "From the link card of %s, whose signature was checked.\n", from)
				}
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

// stakeKeyOfCard is the public stake key a link card offers under name (or the
// only one it offers), when the card verifies and its maker is an enrolled,
// active party. It returns the key file and the party's local name.
//
// spec: SPO-Xpeerlink-INV-207
func stakeKeyOfCard(ctx context.Context, s *session, env *Env, name string, file []byte) ([]byte, string, error) {
	c, err := peerlink.ReadCard(env.Party.Kit, file, env.Clock.Now())
	if err != nil {
		return nil, "", fmt.Errorf("the link card is refused: %w", err)
	}
	var from string
	if err := s.Store.(ports.NamedStore).View(ctx, func(rd ports.NamedReader) error {
		p, err := env.Party.Registry.ByFingerprint(rd, c.Document.Identity.Fingerprint())
		if err != nil || !p.Active() {
			return errors.New("the card is not from an enrolled party: enroll its maker first (spo party enroll FILE --as NAME --role ROLE), then take the key in")
		}
		from = p.Name
		return nil
	}); err != nil {
		return nil, "", err
	}
	var names []string
	for _, o := range c.Stake {
		if o.Name == name || len(c.Stake) == 1 {
			return o.Key, from, nil
		}
		names = append(names, o.Name)
	}
	if len(names) == 0 {
		return nil, "", errors.New("that card shares no stake key: its maker shares one with spo party card export FILE --stake-key NAME")
	}
	return nil, "", fmt.Errorf("the card shares no stake key called %s; it has: %s", name, strings.Join(names, ", "))
}
