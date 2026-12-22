package multisig

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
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
		if st := l.coll.StateAtTip(slotNow); st != pool.CollectionOpenIncomplete {
			return fmt.Errorf("%w: it is %s", ErrNotOpen, st)
		}
		i := slices.IndexFunc(l.coll.Slots, func(s pool.Slot) bool { return s.Name == slotName })
		if i < 0 {
			return fmt.Errorf("%w: %q", pool.ErrUnknownSlot, slotName)
		}
		s := l.coll.Slots[i]
		if s.Role != custody.RoleStake {
			return fmt.Errorf("%w: %s is the %s key", ErrNotAssignable, slotName, s.Role)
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
			if wordChanged, err = l.desc.SetOwnerWitness(slotName, to); err != nil {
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
			if out.Withdrawn, err = c.withdrawRequest(w, local, id, i, ps, out.To, now); err != nil {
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

// withdrawRequest takes back the request sent for a slot: what has not left stays
// here, and the party that may have it is told.
func (c Coordinator) withdrawRequest(w ports.NamedWriter, local ports.LocalIdentity, id party.CollectionID, slot int, ps []party.Party, next party.Fingerprint, now time.Time) (bool, error) {
	st, err := readCoord(w)
	if err != nil {
		return false, err
	}
	cs := st.find(id)
	if cs == nil {
		return false, nil // nothing was ever requested
	}
	ss := cs.Slots[slot]
	past := slices.DeleteFunc(slices.Clone(ss.WithdrawnFrom), func(to string) bool { return to == hexFP(next) })
	if ss.To != "" && !slices.Contains(past, ss.To) {
		past = append(past, ss.To)
	}
	cs.Slots[slot] = slotState{WithdrawnFrom: past}
	if err := writeJSON(w, coordRef, st); err != nil {
		return false, err
	}
	if ss.LastRequest == "" {
		return false, nil
	}
	sent, err := withdrawSlot(w, hexColl(id), slot, now)
	if err != nil || !sent {
		return false, err
	}
	request, err := msgOfHex(ss.LastRequest)
	if err != nil {
		return false, err
	}
	for _, p := range ps {
		if hexFP(p.Fingerprint) != ss.To || !p.Active() {
			continue
		}
		expires := now.Add(party.MaxRequestLifetime).Truncate(time.Second)
		env, mid, err := local.Seal(p.Identity, party.CollectionClosed{Collection: id, Outcome: party.OutcomeWithdrawn, Request: request}, now, expires)
		if err != nil {
			return false, err
		}
		return true, c.enqueue(w, now, local.Identity().Fingerprint(), OutItem{ID: hexMsg(mid), To: ss.To, Type: string(party.TypeCollectionClosed),
			Collection: hexColl(id), Slot: slot, Expires: expires.Unix(), Envelope: env})
	}
	return false, nil
}

// withdrawSlot ends what waits in the outbox for one slot of a collection. It says
// whether something of it had left this device.
func withdrawSlot(w ports.NamedWriter, collection string, slot int, now time.Time) (sent bool, err error) {
	all, err := readOutbox(w)
	if err != nil {
		return false, err
	}
	for i := range all {
		it := &all[i]
		if it.Collection != collection || it.Slot != slot || it.Type == string(party.TypeCollectionClosed) {
			continue
		}
		sent = sent || it.Sent || it.Delivered
		if !it.Delivered && !it.Expired {
			it.WithdrawnAt, it.Delivered = now.Unix(), true
		}
	}
	return sent, writeJSON(w, outboxRef, all)
}

// withdrawn applies the notice that one request is taken back.
//
// spec: SPO-Xparty-INV-203
func (s Signer) withdrawn(w ports.NamedWriter, o ports.OpenedEnvelope, m party.CollectionClosed, now time.Time) error {
	st, err := readSigner(w)
	if err != nil {
		return err
	}
	from, coll := hexFP(o.Sender().Fingerprint), hexColl(m.Collection)
	q := st.byID(hexMsg(m.Request))
	if q == nil || q.From != from || q.Collection != coll {
		return &refusal{errNotAsked}
	}
	if err := s.accept(w, o, now, "the request was withdrawn: somebody else is asked"); err != nil {
		return err
	}
	if q.Closed == "" {
		q.Closed = string(party.OutcomeWithdrawn)
	}
	if err := writeJSON(w, signerRef, st); err != nil {
		return err
	}
	if _, err := withdrawSlot(w, coll, q.Slot, now); err != nil {
		return err
	}
	ev := eventOf(now, "request-withdrawn", coll, q.Slot, [32]byte{})
	ev.Peer, ev.Detail = o.Sender().Fingerprint.String(), hex.EncodeToString(m.Request[:])
	return appendEvent(w, ev)
}
