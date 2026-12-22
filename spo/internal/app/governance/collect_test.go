package governance

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// A DRep or committee key of which only the public half is here: without a collection
// the command is refused, with one it opens it with a slot named after the key and its
// role, sends nothing and stores no certificate as if it had been sent.
//
// spec: SPO-Xparty-PRE-600, SPO-Xparty-PRE-301
func TestGovernanceKeysSignElsewhere(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		skey ports.NamedRef
		slot string
		role custody.Role
		cert ports.NamedRef
		run  func(r *rig) error
	}{
		{"drep register", ports.NamedRef{Name: "d", Kind: ports.DRepSKey}, "d.drep", custody.RoleDRep, ports.NamedRef{Name: "d", Kind: ports.DRepRegCert}, func(r *rig) error {
			_, err := r.registerDRep(&fakeDReps{src: "koios", l: r.l, r: chain.None[chain.DRepState]()}).Run(ctx, RegisterDRepRequest{DRep: "d", Payer: "w.payment"})
			return err
		}},
		{"committee authorize", ports.NamedRef{Name: "m", Kind: ports.CCColdSKey}, "m.cc-cold", custody.RoleCommitteeCold, ports.NamedRef{Name: "h", Kind: ports.CCHotCert}, func(r *rig) error {
			_, err := r.authorize(&fakeCommittee{l: r.l, cold: chain.None[governance.CommitteeMember]()}).Run(ctx, AuthorizeRequest{Cold: "m", Hot: "h", Payer: "w.payment"})
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			delete(r.store.files, c.skey)
			if err := c.run(r); err == nil {
				t.Fatal("no key, no collection, and no error")
			}
			r.nothingWritten(t)
			// The key is known by its public half: no signer, and no device either.
			inner := r.base.Pipeline.Signers
			r.base.Pipeline.Signers = ports.SignerFunc(func(k custody.KeyRef) (ports.Signer, error) {
				if k.Role == c.role {
					return nil, errors.New("not held here")
				}
				return inner.SignerFor(k)
			})
			var got *txflow.Collecting
			r.base.Pipeline.Collect = func(_ context.Context, x txflow.Collecting) error { got = &x; return nil }
			if err := c.run(r); err != nil {
				t.Fatal(err)
			}
			if got == nil || len(got.Slots) != 2 {
				t.Fatalf("collection %+v", got)
			}
			i := slices.IndexFunc(got.Slots, func(s txflow.Slot) bool { return s.Label == c.slot })
			if i < 0 || got.Slots[i].Key.Role != c.role {
				t.Errorf("slots %+v", got.Slots)
			}
			if r.l.count("submit") != 0 || r.l.count("enqueue") != 0 {
				t.Errorf("something was sent: %v", r.l.calls)
			}
			if _, ok := r.store.files[c.cert]; ok {
				t.Error("the certificate is stored as if it had been sent")
			}
			boom := errors.New("the name is taken")
			r.base.Pipeline.Collect = func(context.Context, txflow.Collecting) error { return boom }
			if err := c.run(r); !errors.Is(err, boom) {
				t.Errorf("a collection that does not open: %v", err)
			}
		})
	}
}
