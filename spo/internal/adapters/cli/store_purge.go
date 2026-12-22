package cli

// ADR 0016 removed the relay client. What it left in a workspace is never read;
// this command deletes it, above all the sealed relay addresses, which hold a
// pre-shared key (SPO-Xparty-INV-043).

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/labels"
)

// purgeWord is what is typed to delete the records.
const purgeWord = "delete"

var retiredKinds = []ports.Kind{ports.RetiredRelayList, ports.RetiredRelayAddr}

func (a *app) storePurgeRetired() *cobra.Command {
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "purge-retired [--dry-run]",
		Short: "Delete the records the removed relay client left in the workspace",
		Long: `The relay client was removed, and no command reads what it stored: the list of
relays (relay.list) and each relay's address (relay.addr, which holds a
pre-shared key). This command lists those records and, after you type the word
"delete", removes them and writes an entry to the workspace's audit log. No
flag answers the question. --dry-run only lists.

Backups and exports made before keep their copies, and so may the disk. If
someone else may have had one, treat the pre-shared key as known to them.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			ctx := cmd.Context()
			s, err := a.openSealed(ctx)
			if err != nil {
				return err
			}
			defer s.closeInto(&err)
			return a.purgeRetired(ctx, s, dryRun)
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "list the records and change nothing")
	return cmd
}

func (a *app) purgeRetired(ctx context.Context, s *session, dryRun bool) error {
	w := a.d.Out
	var refs []ports.NamedRef
	var names, counts []string
	for _, k := range retiredKinds {
		ns, err := labels.Named(s.Anchored).NamedRecords(ctx, k)
		if err != nil {
			return err
		}
		for _, n := range ns {
			refs = append(refs, ports.NamedRef{Name: n, Kind: k})
			names = append(names, n)
		}
		counts = append(counts, string(k)+": "+strconv.Itoa(len(ns)))
	}
	if len(refs) == 0 {
		fmt.Fprintln(w, "No records of the removed relay client are stored.")
		return nil
	}
	fmt.Fprintln(w, "Records of the removed relay client:")
	for _, r := range refs {
		what := "the list of relays"
		if r.Kind == ports.RetiredRelayAddr {
			what = "a relay's address, with its pre-shared key (sealed; not shown)"
		}
		fmt.Fprintf(w, "  %-10s %s  %s\n", r.Kind, shown(r.Name), what)
	}
	if dryRun {
		fmt.Fprintln(w, "Nothing was changed. Without --dry-run the records are deleted, after you confirm.")
		return nil
	}
	if a.d.WorkspaceAuditor == nil {
		return errors.New("this build cannot record the deletion in the audit log, so nothing was deleted")
	}
	typed, err := a.term.ReadLine(ctx, fmt.Sprintf("Type %q to delete these %d record(s): ", purgeWord, len(refs)))
	if errors.Is(err, ErrNoTerminal) {
		return errors.New("no terminal to confirm on: nothing was deleted, and no flag answers this question")
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(typed) != purgeWord {
		return errors.New("not confirmed: nothing was deleted")
	}
	// The entry comes first: what cannot be recorded does not happen.
	if err := a.d.WorkspaceAuditor(a.workspace, s.Store, "").Record(ctx, ports.AuditEvent{
		Operation: "purge-retired-relay", Owners: names, Detail: counts, Acknowledged: true,
	}); err != nil {
		return err
	}
	if err := s.Store.Update(ctx, func(nw ports.NamedWriter) error {
		for _, r := range refs {
			if err := nw.Delete(r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("the records were not deleted: %w", err)
	}
	fmt.Fprintf(w, "Deleted %d record(s). Backups made before still hold them.\n", len(refs))
	return nil
}
