// Package owners names the owners of a workspace: wallets, pools, DReps,
// committee members and policies. A name is a label (ADR 0010 decision 2), so
// what is here changes one record and no key, descriptor or certificate.
package owners

import (
	"context"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/labels"
)

// Stem takes the name of a wallet with or without the suffix of one of its
// accounts: `apay`, `apay.payment` and `apay.staking` name one wallet.
//
// spec: SPO-Xcustody-IF-014
func Stem(kind identity.OwnerKind, name string) string {
	if kind == identity.OwnerWallet {
		for _, suffix := range []string{".payment", ".staking"} {
			if stem, ok := strings.CutSuffix(name, suffix); ok && stem != "" {
				return stem
			}
		}
	}
	return name
}

// Rename gives an owner another name: one label record is replaced and no other
// record of the workspace is touched.
type Rename struct{ Store ports.Store }

// Run refuses a name that another owner of the kind has; it looks and writes in
// one transaction.
//
// spec: SPO-Xidentity-IF-003
func (uc Rename) Run(ctx context.Context, kind identity.OwnerKind, from, to string) error {
	return uc.Store.Update(ctx, func(w ports.Writer) error {
		return labels.Rename(w, kind, Stem(kind, from), Stem(kind, to))
	})
}

// Directory is an upstream directory that is only read.
type Directory interface {
	ports.NamedReadStore
	ports.SourceLister
}

// FindIn looks for an owner of an upstream directory by the keys it holds there.
type FindIn struct{ Source Directory }

// Run reports false when no owner of the name has a key that anchors it.
func (uc FindIn) Run(ctx context.Context, kind identity.OwnerKind, name string) (o labels.DerivedOwner, ok bool, err error) {
	listing, err := uc.Source.List(ctx)
	if err != nil {
		return o, false, err
	}
	var d *labels.Derived
	if err := uc.Source.View(ctx, func(r ports.NamedReader) (err error) { d, err = labels.Derive(r, listing.Entries); return err }); err != nil {
		return o, false, err
	}
	o, ok = d.Owner(kind, name)
	return o, ok, nil
}

// Merge declares an owner found elsewhere (FindIn) the same as one of this
// workspace: its anchor becomes an alias. Only identical member sets merge.
type Merge struct{ Store ports.Store }

// Run compares the member sets and records the alias in one transaction.
//
// spec: SPO-Xidentity-IF-004
func (uc Merge) Run(ctx context.Context, kind identity.OwnerKind, name string, other labels.DerivedOwner) error {
	return uc.Store.Update(ctx, func(w ports.Writer) error { return labels.Merge(w, kind, Stem(kind, name), other) })
}
