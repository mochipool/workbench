package peerlink

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/mochipool/workbench/spo/internal/ports"
)

// retiredKinds are the records the relay client left (ADR 0016 removed it).
// Nothing reads them; an address holds a pre-shared key (SPO-Xparty-INV-043).
var retiredKinds = []ports.Kind{ports.RetiredRelayList, ports.RetiredRelayAddr}

// ErrRetiredChanged: a record that was listed is gone.
var ErrRetiredChanged = errors.New("the records changed since they were listed; run the command again")

// NameLister lists the names of the records of a kind.
type NameLister interface {
	NamedRecords(ctx context.Context, kind ports.Kind) ([]string, error)
}

// ListRetired lists what the removed relay client left, never its content.
type ListRetired struct{ Names NameLister }

// spec: SPO-Xparty-IF-103
func (uc ListRetired) Run(ctx context.Context) (refs []ports.NamedRef, err error) {
	for _, k := range retiredKinds {
		names, err := uc.Names.NamedRecords(ctx, k)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			refs = append(refs, ports.NamedRef{Name: n, Kind: k})
		}
	}
	return refs, nil
}

// PurgeRetired deletes records that ListRetired gave and the operator confirmed.
type PurgeRetired struct {
	Store ports.NamedStore
	// Audit makes the recorder of dangerous operations over a store. It is given
	// the transaction of the deletion as one.
	Audit func(ports.NamedStore) ports.WorkspaceAuditor
}

// Run writes the audit entry and deletes exactly the given records, all in one
// transaction: what cannot be recorded does not happen, and what did not happen
// is not recorded.
//
// spec: SPO-Xparty-IF-103, SPO-Xparty-INV-801
func (uc PurgeRetired) Run(ctx context.Context, refs []ports.NamedRef) error {
	var names, counts []string
	for _, k := range retiredKinds {
		n := 0
		for _, r := range refs {
			if r.Kind == k {
				names = append(names, r.Name)
				n++
			}
		}
		counts = append(counts, string(k)+": "+strconv.Itoa(n))
	}
	if len(names) != len(refs) {
		return errors.New("only the records of the removed relay client are deleted here: nothing was deleted")
	}
	var auditErr error
	err := uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		for _, r := range refs {
			if ok, err := w.Exists(r); err != nil {
				return err
			} else if !ok {
				return fmt.Errorf("%w (%s)", ErrRetiredChanged, r)
			}
		}
		if auditErr = uc.Audit(within{w}).Record(ctx, ports.AuditEvent{
			Operation: "purge-retired-relay", Owners: names, Detail: counts, Acknowledged: true,
		}); auditErr != nil {
			return auditErr
		}
		for _, r := range refs {
			if err := w.Delete(r); err != nil {
				return err
			}
		}
		return nil
	})
	switch {
	case auditErr != nil:
		return auditErr
	case err != nil:
		return fmt.Errorf("the records were not deleted: %w", err)
	}
	return nil
}

// within is an open transaction as a store: what is written through it is
// committed or dropped with the transaction.
type within struct{ w ports.NamedWriter }

func (s within) View(_ context.Context, f func(ports.NamedReader) error) error   { return f(s.w) }
func (s within) Update(_ context.Context, f func(ports.NamedWriter) error) error { return f(s.w) }
