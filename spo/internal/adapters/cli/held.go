package cli

import (
	"context"
	"errors"
	"slices"

	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/platform/workflow"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// heldWords are the words of the workflows for the records of a workspace.
var heldWords = map[ports.Kind]string{
	ports.AddrFile: workflow.Wallet, ports.AddrVKey: workflow.Wallet, ports.AddrSKey: workflow.Wallet, ports.AddrHwsFile: workflow.Wallet,
	ports.StakingVKey: workflow.StakeKey, ports.StakingSKey: workflow.StakeKey, ports.StakingHwsFile: workflow.StakeKey,
	ports.NodeVKey: workflow.Pool,
	ports.NodeSKey: workflow.ColdKey, ports.NodeHwsFile: workflow.ColdKey,
	ports.VrfSKey:        workflow.VRFKey,
	ports.OpCert:         workflow.Certificate,
	ports.PoolDescriptor: workflow.Settings,
	ports.PoolCert:       workflow.PoolCert,
	ports.PoolDeregCert:  workflow.RetireCert,
	ports.VotePoolFile:   workflow.PoolVote,
	ports.DRepVKey:       workflow.DRep, ports.DRepSKey: workflow.DRep, ports.DRepHwsFile: workflow.DRep,
}

// heldIn says what the workspace holds under each name: that a record is there, and of
// a pool's settings whether they record a registration that stands. No key is read.
//
// spec: SPO-Xmail-IF-742
func heldIn(ctx context.Context, store ports.NamedStore, lister ports.SourceLister) (map[string][]string, error) {
	l, err := lister.List(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	add := func(name, word string) {
		if !slices.Contains(out[name], word) {
			out[name] = append(out[name], word)
		}
	}
	var pools []ports.NamedRef
	for _, e := range l.Entries {
		if e.Ref.Kind == ports.PartyIdentity {
			add("", workflow.Identity)
		}
		word := heldWords[e.Ref.Kind]
		if word == "" {
			continue
		}
		name := e.Ref.Name
		if word == workflow.Wallet {
			name = trimPayment(name)
		}
		add(name, word)
		if e.Ref.Kind == ports.PoolDescriptor {
			pools = append(pools, e.Ref)
		}
	}
	err = store.View(ctx, func(r ports.NamedReader) error {
		for _, ref := range pools {
			b, err := r.Get(ref)
			if errors.Is(err, ports.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			d, err := pool.ParseDescriptor(b)
			if err == nil && d.Has(pool.FieldRegSubmitted) && !d.Has(pool.FieldDeregSubmit) {
				add(ref.Name, workflow.Registered)
			}
		}
		return nil
	})
	return out, err
}
