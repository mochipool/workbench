package multisig

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/signings"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// AssignedExternal is the word for a slot whose signature comes as a file from
// somebody who is no enrolled party.
const AssignedExternal = "external"

// ErrNotAssignable: only an owner's slot can be given to somebody else.
var ErrNotAssignable = errors.New("only the slot of an owner can be given to another signer")

// Assigned is what Assign did.
type Assigned struct {
	Slot string
	// From and To are the parties the slot was and is assigned to; zero for none.
	From, To party.Fingerprint
	// Unchanged: it was assigned that way already.
	Unchanged bool
	// Withdrawn: From had been sent a request, and a notice that takes it back waits
	// in the outbox.
	Withdrawn bool
}

// Assign says who is asked for an open slot of a pool's collection: an enrolled
// signer by name, or AssignedExternal. The witness is made by the slot's key
// whoever is asked, and who is asked is no part of the transaction, so the body and
// the signatures collected so far stay. In one transaction the slot, the
// descriptor's word for the owner, the coordinator's record of the request, the
// outbox and the audit log change; a party that had been sent a request is told
// that it is withdrawn, and an answer of it that is under way has no effect.
//
// spec: SPO-Xparty-INV-203
func (c Coordinator) Assign(ctx context.Context, ref CollectionRef, slotName, to string) (Assigned, error) {
	local, err := c.Kit.Local(ctx)
	if err != nil {
		return Assigned{}, err
	}
	defer local.Destroy()
	now := c.Clock.Now()
	slotNow, err := c.Chain.Slot(ctx, now)
	if err != nil {
		return Assigned{}, err
	}
	var out Assigned
	err = c.Store.Update(ctx, func(w ports.NamedWriter) error {
		out = Assigned{Slot: slotName}
		l, err := c.loadCollection(w, c.TxIDs, ref)
		if err != nil {
			return err
		}
		if st := l.coll.StateAtTip(slotNow); st != signing.OpenIncomplete {
			return notOpen(l.coll, st)
		}
		i := slices.IndexFunc(l.coll.Slots, func(s signing.Slot) bool { return s.Name == slotName })
		if i < 0 {
			return fmt.Errorf("%w: %q", signing.ErrUnknownSlot, slotName)
		}
		s := l.coll.Slots[i]
		if !s.MayAssign() {
			return fmt.Errorf("%w: %s is the %s key", ErrNotAssignable, slotName, s.Role)
		}
		if s.Member && to != AssignedExternal {
			// A member is asked only for what its device would accept (SPO-Xparty-INV-609).
			_, view, _, err := c.bodyOf(l.coll)
			if err != nil {
				return err
			}
			need, err := signings.Required(c.Viewer, l.coll.Body.CBOR)
			if err != nil {
				return err
			}
			if err := c.memberRule(l.coll, view, need); err != nil {
				return fmt.Errorf("%w: %w", ErrNotAssignable, err)
			}
		}
		_, ps, err := c.loadParties(w)
		if err != nil {
			return err
		}
		out.From = s.PartyFingerprint
		if to != AssignedExternal {
			j := slices.IndexFunc(ps, func(p party.Party) bool { return p.Name == to })
			if j < 0 {
				return fmt.Errorf("%w: %q is not enrolled", ErrNotSigner, to)
			}
			s.PartyFingerprint = ps[j].Fingerprint
			if _, err := assignable(ps, s); err != nil {
				return err
			}
			out.To = ps[j].Fingerprint
		}
		if l.coll, err = l.coll.Assign(slotName, out.To); err != nil {
			return err
		}
		wordChanged := false
		if ref.Kind == KindPool { // only a pool's descriptor has a word for it
			if wordChanged, err = setOwnerWitness(w, ref.Name, slotName, to); err != nil {
				return err
			}
		}
		if out.From == out.To && !wordChanged {
			out.Unchanged = true
			return nil
		}
		if err := c.saveCollection(w, l); err != nil {
			return err
		}
		id := collectionID(ref, l.coll)
		if out.From != out.To {
			if out.Withdrawn, err = c.withdrawRequest(w, local, id, i, out.To, now); err != nil {
				return err
			}
		}
		ev := eventOf(now, "slot-assigned", hexColl(id), i, [32]byte(l.coll.Body.ID))
		if out.To != (party.Fingerprint{}) {
			ev.Peer = out.To.String()
		}
		was := AssignedExternal
		if out.From != (party.Fingerprint{}) {
			was = out.From.String()
		}
		ev.Detail = slotName + ", before: " + was
		return appendEvent(w, ev)
	})
	return out, err
}

// setOwnerWitness writes the descriptor's word for who signs for an owner.
func setOwnerWitness(w ports.NamedWriter, poolN, slot, to string) (changed bool, err error) {
	at := ports.NamedRef{Name: poolN, Kind: ports.PoolDescriptor}
	raw, err := w.Get(at)
	if err != nil {
		return false, err
	}
	d, err := pool.ParseDescriptor(raw)
	if err != nil {
		return false, err
	}
	if changed, err = d.SetOwnerWitness(slot, to); err != nil || !changed {
		return false, err
	}
	return true, w.Put(at, d.Render())
}

// withdrawRequest takes back the request sent for a slot: what has not left stays
// here, and the party that may have it is told.
func (c Coordinator) withdrawRequest(w ports.NamedWriter, local partyport.LocalIdentity, id party.CollectionID, slot int, next party.Fingerprint, now time.Time) (bool, error) {
	st, err := readCoord(w)
	if err != nil {
		return false, err
	}
	cs := st.Find(hexColl(id))
	if cs == nil {
		return false, nil // nothing was ever requested
	}
	ss := cs.TakeBack(slot, hexFP(next))
	if err := writeJSON(w, coordRef, st); err != nil {
		return false, err
	}
	if ss.LastRequest == "" {
		return false, nil
	}
	sent, err := c.withdrawSlot(w, hexColl(id), slot, now)
	if err != nil || !sent {
		return false, err
	}
	return c.Outbox().TakeBack(w, local, OutItem{ID: ss.LastRequest, To: ss.To, Collection: hexColl(id), Slot: slot}, now)
}

// withdrawSlot ends what waits in the outbox for one slot of a collection. It says
// whether something of it had left this device.
func (n Node) withdrawSlot(w ports.NamedWriter, collection string, slot int, now time.Time) (left bool, err error) {
	return left, n.settle(w, func(b *mail.Outbox) { left = b.WithdrawSlot(collection, slot, now) })
}

// withdrawn applies the notice that one request is taken back.
//
// spec: SPO-Xparty-INV-203
func (s Signer) withdrawn(w ports.NamedWriter, o partyport.OpenedEnvelope, m party.CollectionClosed, now time.Time) error {
	st, err := readSigner(w)
	if err != nil {
		return err
	}
	from, coll := hexFP(o.Sender().Fingerprint), hexColl(m.Collection)
	q := st.ByID(hexMsg(m.Request))
	if q == nil || q.From != from || q.Collection != coll {
		return appmail.Refused(ErrNotAsked)
	}
	if err := s.accept(w, o, now, "the request was withdrawn: the coordinator does not ask you for it any more"); err != nil {
		return err
	}
	q.Close(string(party.OutcomeWithdrawn))
	if err := writeJSON(w, signerRef, st); err != nil {
		return err
	}
	if _, err := s.withdrawSlot(w, coll, q.Slot, now); err != nil {
		return err
	}
	ev := eventOf(now, "request-withdrawn", coll, q.Slot, [32]byte{})
	ev.Peer, ev.Detail = o.Sender().Fingerprint.String(), hex.EncodeToString(m.Request[:])
	return appendEvent(w, ev)
}
