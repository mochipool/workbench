package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/poolops"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The pool descriptor commands print and change `<pool>.pool.json`, the file 05a
// reads. What a field may hold is a rule of domain/pool.

func poolArg(s string) (string, error) {
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimSuffix(strings.TrimSuffix(s, ".json"), ".pool")
	if s == "" || strings.ContainsAny(s, "/\\") {
		return "", fmt.Errorf("the pool name must be a plain name without a directory part: %q", s)
	}
	return s, nil
}

var errNoDescriptor = errors.New("there is no pool descriptor: create it with `spo pool descriptor new <pool>`")

func readDescriptorOf(ctx context.Context, store ports.NamedStore, name string) (*pool.Descriptor, error) {
	var d *pool.Descriptor
	err := store.View(ctx, func(r ports.NamedReader) error {
		b, err := r.Get(ports.NamedRef{Name: name, Kind: ports.PoolDescriptor})
		if errors.Is(err, ports.ErrNotFound) {
			return fmt.Errorf("%w (pool %s)", errNoDescriptor, name)
		}
		if err != nil {
			return err
		}
		d, err = pool.ParseDescriptor(b)
		return err
	})
	return d, err
}

type descriptorNew struct {
	owners, relays                      []string
	reward, pledge, cost, margin        string
	metaName, metaDesc, metaTicker      string
	metaHomepage, metaURL, extendedMeta string
}

func (a *app) poolDescriptorCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "descriptor", Short: "The pool descriptor (<pool>.pool.json): new, show, set"}
	var f descriptorNew
	newCmd := &cobra.Command{
		Use:   "new <pool>",
		Short: "Write a template pool descriptor into the workspace",
		Long: `Write <pool>.pool.json with the operator fields of the upstream template, filled
from the flags. A field you do not give keeps a CHANGE-ME placeholder (owner, reward
account, relay, metadata) or the template default (pledge, cost, margin); the output
lists both. Certificate generation refuses a descriptor that still holds a placeholder.

--owner is NAME or NAME:WITNESS (repeatable). WITNESS says who signs for the owner:
  local     this workspace (the default)
  PARTY     the enrolled party of that name (spo party enroll): the request goes to
            their device with spo party request queue or export
  external  anybody else: the signature comes back as a witness file
The public stake key of an owner who signs elsewhere is taken in with
spo stake import-key NAME FILE.
--relay is TYPE:ENTRY:PORT (repeatable); TYPE is IP, IP6, DNS or SRV (SRV has no port).`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{}, func(ctx context.Context, s *session, _ *Env, _ WireOptions) error {
				name, err := poolArg(args[0])
				if err != nil {
					return err
				}
				var edits []poolops.FieldEdit
				var defaulted []string
				if len(f.owners) > 0 {
					edits = append(edits, poolops.FieldEdit{Field: pool.FieldOwner, Value: strings.Join(f.owners, ",")})
				}
				if len(f.relays) > 0 {
					edits = append(edits, poolops.FieldEdit{Field: pool.FieldRelays, Value: strings.Join(f.relays, ",")})
				}
				for _, e := range []poolops.FieldEdit{
					{Field: pool.FieldRewards, Value: f.reward}, {Field: pool.FieldPledge, Value: f.pledge}, {Field: pool.FieldCost, Value: f.cost},
					{Field: pool.FieldMargin, Value: f.margin}, {Field: pool.FieldMetaName, Value: f.metaName}, {Field: pool.FieldMetaDesc, Value: f.metaDesc},
					{Field: pool.FieldMetaTicker, Value: f.metaTicker}, {Field: pool.FieldMetaHomepage, Value: f.metaHomepage},
					{Field: pool.FieldMetaURL, Value: f.metaURL}, {Field: pool.FieldExtendedURL, Value: f.extendedMeta},
				} {
					switch {
					case e.Value != "" || (e.Field == pool.FieldExtendedURL && cmd.Flags().Changed("extended-meta-url")):
						edits = append(edits, e)
					case e.Field == pool.FieldPledge || e.Field == pool.FieldCost || e.Field == pool.FieldMargin:
						defaulted = append(defaulted, e.Field)
					}
				}
				d, err := poolops.NewDescriptor{Store: s.Store}.Run(ctx, name, edits)
				if errors.Is(err, poolops.ErrDescriptorExists) {
					return fmt.Errorf("%w. Change it with `spo pool descriptor set`", err)
				}
				if err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Stored %s.pool.json.\n", name)
				if ph := d.Placeholders(); len(ph) > 0 {
					fmt.Fprintf(a.d.Out, "Still placeholders (replace with `spo pool descriptor set %s KEY=VALUE`): %s\n", name, strings.Join(ph, ", "))
				}
				if len(defaulted) > 0 {
					fmt.Fprintf(a.d.Out, "Template defaults, check them: %s\n", strings.Join(defaulted, ", "))
				}
				return nil
			})
		},
	}
	fl := newCmd.Flags()
	fl.StringArrayVar(&f.owners, "owner", nil, "owner stake account NAME or NAME:WITNESS, witness \"local\" or \"external\" (repeatable)")
	fl.StringVar(&f.reward, "reward", "", "name of the reward account")
	fl.StringVar(&f.pledge, "pledge", "", "pledge, in lovelace")
	fl.StringVar(&f.cost, "cost", "", "fixed cost per epoch, in lovelace")
	fl.StringVar(&f.margin, "margin", "", "margin, a decimal from 0.00 to 1.00")
	fl.StringArrayVar(&f.relays, "relay", nil, "relay TYPE:ENTRY:PORT (repeatable)")
	fl.StringVar(&f.metaName, "meta-name", "", "metadata name (at most 50 characters)")
	fl.StringVar(&f.metaDesc, "meta-description", "", "metadata description (at most 255 characters)")
	fl.StringVar(&f.metaTicker, "meta-ticker", "", "metadata ticker (3 to 5 letters or digits)")
	fl.StringVar(&f.metaHomepage, "meta-homepage", "", "metadata homepage URL")
	fl.StringVar(&f.metaURL, "meta-url", "", "URL where <pool>.metadata.json will be published (at most 128 characters)")
	fl.StringVar(&f.extendedMeta, "extended-meta-url", "", "URL of the extended metadata (empty for none)")

	show := &cobra.Command{
		Use:   "show <pool>",
		Short: "Print the pool descriptor (without the registration protection key)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{}, func(ctx context.Context, s *session, _ *Env, _ WireOptions) error {
				name, err := poolArg(args[0])
				if err != nil {
					return err
				}
				d, err := readDescriptorOf(ctx, s.Store, name)
				if err != nil {
					return err
				}
				hidden := d.Text(pool.FieldRegProtection) != ""
				a.d.Out.Write(d.Without(pool.FieldRegProtection).Render())
				a.printPoolPending(ctx, a.d.Err, s, name)
				if hidden {
					fmt.Fprintf(a.d.Err, "%s is set and is not shown.\n", pool.FieldRegProtection)
				}
				return nil
			})
		},
	}

	setCmd := &cobra.Command{
		Use:   "set <pool> KEY=VALUE...",
		Short: "Change operator fields of the pool descriptor",
		Long: `Change operator fields: ` + strings.Join(pool.EditableFields(), ", ") + `.
Each value is validated as certificate generation would. poolOwner takes
NAME[:WITNESS],... (WITNESS: local, the name of an enrolled party, or external;
see spo pool descriptor new --help) and poolRelays takes TYPE:ENTRY:PORT,... (comma separated).
Fields the scripts write (ids, hashes, certificate and registration records) are
refused, and so is any change while a witness collection is open.`,
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{}, func(ctx context.Context, s *session, _ *Env, _ WireOptions) error {
				name, err := poolArg(args[0])
				if err != nil {
					return err
				}
				var edits []poolops.FieldEdit
				for _, kv := range args[1:] {
					key, v, ok := strings.Cut(kv, "=")
					if !ok {
						return fmt.Errorf("%q is not KEY=VALUE", kv)
					}
					edits = append(edits, poolops.FieldEdit{Field: key, Value: v})
				}
				d, err := poolops.EditDescriptor{Store: s.Store}.Run(ctx, name, edits)
				if errors.Is(err, poolops.ErrNoDescriptor) {
					return fmt.Errorf("%w (pool %s)", errNoDescriptor, name)
				}
				if err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Updated %s.pool.json.\n", name)
				if d.Has(pool.FieldRegCertFile) {
					fmt.Fprintf(a.d.Out, "The certificate was generated before this change: run `spo pool cert generate %s` again, or it still carries the old values.\n", name)
				}
				return nil
			})
		},
	}
	cmd.AddCommand(newCmd, show, setCmd)
	return cmd
}
