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
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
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
		n    int // signatures
		run  func(r *rig) error
	}{
		{"drep register", ports.NamedRef{Name: "d", Kind: ports.DRepSKey}, "d.drep", custody.RoleDRep, ports.NamedRef{Name: "d", Kind: ports.DRepRegCert}, 2, func(r *rig) error {
			_, err := r.registerDRep(&fakeDReps{src: "koios", l: r.l, r: chain.None[chain.DRepState]()}).Run(ctx, RegisterDRepRequest{DRep: "d", Payer: "w.payment"})
			return err
		}},
		{"committee authorize", ports.NamedRef{Name: "m", Kind: ports.CCColdSKey}, "m.cc-cold", custody.RoleCommitteeCold, ports.NamedRef{Name: "h", Kind: ports.CCHotCert}, 2, func(r *rig) error {
			_, err := r.authorize(&fakeCommittee{l: r.l, cold: chain.None[governance.CommitteeMember]()}).Run(ctx, AuthorizeRequest{Cold: "m", Hot: "h", Payer: "w.payment"})
			return err
		}},
		{"drep retire", ports.NamedRef{Name: "d", Kind: ports.DRepSKey}, "d.drep", custody.RoleDRep, ports.NamedRef{Name: "d", Kind: ports.DRepRetCert}, 2, func(r *rig) error {
			_, err := RetireDRep{Base: r.base, Certs: r.certs, DReps: &fakeDReps{src: "koios", l: r.l, r: registeredDRep(500_000_000, "")}, Sources: SingleSourceAcknowledged, OnSingle: noopHook}.
				Run(ctx, RetireDRepRequest{DRep: "d", Payer: "w.payment"})
			return err
		}},
		{"committee resign", ports.NamedRef{Name: "m", Kind: ports.CCColdSKey}, "m.cc-cold", custody.RoleCommitteeCold, ports.NamedRef{Name: "m", Kind: ports.CCColdRetCert}, 2, func(r *rig) error {
			r.online() // it has no offline way
			_, err := ResignCommitteeColdKey{Base: r.base, Certs: r.certs, Committee: &fakeCommittee{l: r.l, cold: member(governance.HotAuthorized, r.hot)}}.
				Run(ctx, ResignRequest{Cold: "m", Payer: "w.payment"})
			return err
		}},
		{"a DRep's vote", ports.NamedRef{Name: "d", Kind: ports.DRepSKey}, "d.drep", custody.RoleDRep, ports.NamedRef{}, 2, func(r *rig) error {
			f := r.voteFile(t, "d_1", governance.RoleDRep, r.drep, 1, governance.Yes)
			_, err := RegisterVote{Base: r.base, Votes: fakeVotes{}}.Run(ctx, RegisterVoteRequest{Voter: "d.drep", Payer: "w.payment", Files: []string{f}})
			return err
		}},
		{"a committee member's vote", ports.NamedRef{Name: "h", Kind: ports.CCHotSKey}, "h.cc-hot", custody.RoleCommitteeHot, ports.NamedRef{}, 2, func(r *rig) error {
			f := r.voteFile(t, "c_1", governance.RoleCommitteeHot, r.hot, 1, governance.No)
			_, err := RegisterVote{Base: r.base, Votes: fakeVotes{}}.Run(ctx, RegisterVoteRequest{Voter: "h", Payer: "w.payment", Files: []string{f}})
			return err
		}},
		{"action submit", ports.NamedRef{Name: "w.payment", Kind: ports.AddrSKey}, "w.payment", custody.RolePayment, ports.NamedRef{}, 1, func(r *rig) error {
			r.chain.utxos[0].Lovelace = 500_000_000_000
			f := r.actionFile("a_1", governance.InfoAction)
			_, err := RegisterAction{Base: r.base, Actions: fakeActionFiles{}, Rewards: fakeRewards{registeredStake()}}.Run(ctx, RegisterActionRequest{Payer: "w.payment", Files: []string{f}})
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
			r.base.Pipeline.Signers = keyport.SignerFunc(func(k custody.KeyRef) (keyport.Signer, error) {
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
			if got == nil || len(got.Slots) != c.n {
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
