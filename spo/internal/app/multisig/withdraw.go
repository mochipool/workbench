package multisig

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The operator takes an item out of the outbox.

var (
	// ErrKeepNotice: a notice that ends a request is not taken out.
	ErrKeepNotice = errors.New("that notice tells the peer that a request has ended, so that nobody signs for nothing: it stays until it is delivered or runs out")
	// ErrKeepRotation: an announcement of this device's new identity is not taken out.
	ErrKeepRotation = errors.New("that is the announcement of this device's new identity. It was signed with the old key, which is gone, and cannot be made again: it stays until it runs out")
	// ErrKeepHousekeeping: what this program sends by itself for a holder.
	ErrKeepHousekeeping = errors.New("this program sent that by itself for a holder of mail and would send it again. To end the holding: spo party hold deny, or withdraw")
	// ErrAnswerLeft: an answer to a signing request that may have left this device.
	ErrAnswerLeft = errors.New("that answer may have left this device already. A signature that left cannot be taken back: ask the coordinator to discard the transaction")
	// ErrAnswerKept: an answer whose request cannot be put back to undecided.
	ErrAnswerKept = errors.New("that answer cannot be taken back: its request is closed, or was refused by a check and not by you")
)

// find is the index of the one item whose id starts with prefix.
func findItem(all []OutItem, prefix string) (int, error) {
	at := -1
	for i, it := range all {
		if len(prefix) >= 4 && strings.HasPrefix(it.ID, prefix) {
			if at >= 0 {
				return -1, appmail.ErrAmbiguous
			}
			at = i
		}
	}
	if at < 0 {
		return -1, errors.New("no item of the outbox has that id")
	}
	return at, nil
}

// MayHaveLeft reports that a copy may be outside this device: at its recipient, with
// a holder, in a file or lost on the way.
func (o OutItem) MayHaveLeft() bool {
	return o.Sent || o.AckedAt != 0 || o.WrittenAt != 0 || o.LastTry != 0 || o.Leaving != 0 || len(o.Holders) > 0 || (o.Delivered && o.WithdrawnAt == 0)
}

// leave records that a copy of the item is about to leave this device, before it does,
// so that Remove, which may run in another process, never takes for unsent what is on
// its way. ErrNotDue: Remove, or something else, was first, and nothing is to be sent.
// What the operator cannot take out anyway needs no record.
//
// spec: SPO-Xmail-INV-860
func (o Outbox) leave(ctx context.Context, id string) error {
	now := o.Clock.Now()
	return o.Store.Update(ctx, func(w ports.NamedWriter) error {
		all, err := readOutbox(w)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(it OutItem) bool { return it.ID == id })
		if i < 0 || !all[i].waiting(now) || len(all[i].Envelope) == 0 {
			return ErrNotDue
		}
		all[i].Leaving++
		return writeJSON(w, outboxRef, all)
	})
}

// stayed takes back what leave recorded, for a send that failed with nothing sent. A
// send whose end is unknown keeps it.
func (o Outbox) stayed(ctx context.Context, id string) error {
	return o.Store.Update(context.WithoutCancel(ctx), func(w ports.NamedWriter) error {
		all, err := readOutbox(w)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(it OutItem) bool { return it.ID == id })
		if i < 0 || all[i].Leaving == 0 {
			return nil
		}
		all[i].Leaving--
		return writeJSON(w, outboxRef, all)
	})
}

// removableType reports a type that the operator may take out while it waits.
func removableType(t party.Type) bool {
	return !mail.Housekeeping(t) && t != party.TypeRotation && t != party.TypeCollectionClosed
}

// Removal says what became of an item that was taken out.
type Removal struct {
	Item OutItem
	// Forgotten: nothing of it was to be sent any more; only its line went.
	Forgotten bool
	// Told: its recipient may have the request, and a notice that takes it back waits.
	Told bool
	// Undecided: the request it answered waits for this operator again.
	Undecided bool
}

// CheckRemove finds the item and says whether Remove would refuse it, for a question
// to the operator.
func (n Node) CheckRemove(ctx context.Context, prefix string) (OutItem, error) {
	var out OutItem
	err := n.Store.View(ctx, func(r ports.NamedReader) error {
		all, err := readOutbox(r)
		if err != nil {
			return err
		}
		i, err := findItem(all, prefix)
		if err != nil {
			return err
		}
		out = all[i]
		return out.removable(n.Clock.Now())
	})
	return out, err
}

func (o OutItem) removable(now time.Time) error {
	left := o.Expires >= now.Unix()
	switch t := party.Type(o.Type); {
	case mail.Housekeeping(t):
		return ErrKeepHousekeeping
	case t == party.TypeRotation && left:
		return ErrKeepRotation
	case t == party.TypeCollectionClosed && o.waiting(now):
		return ErrKeepNotice
	case (t == party.TypeSigningResponse || t == party.TypeSigningRefusal) && o.waiting(now) && o.MayHaveLeft():
		return ErrAnswerLeft
	}
	return nil
}

// Remove takes the item whose id starts with prefix out of the outbox. What waits is
// withdrawn: it is not sent any more and stays listed with what its recipient may
// have of it. A signing request ends for its recipient too, also one that was
// delivered: if it may have the request it is told, and the slot can be asked for
// again. An answer that has not left puts its request back to undecided. An item
// that is done is only forgotten.
//
// spec: SPO-Xmail-IF-063
func (n Node) Remove(ctx context.Context, prefix string) (Removal, error) {
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return Removal{}, err
	}
	defer local.Destroy()
	now := n.Clock.Now()
	var out Removal
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		out = Removal{}
		all, err := readOutbox(w)
		if err != nil {
			return err
		}
		i, err := findItem(all, prefix)
		if err != nil {
			return err
		}
		it := &all[i]
		if err := it.removable(now); err != nil {
			return err
		}
		out.Item = *it
		waits, open := it.waiting(now), false
		switch party.Type(it.Type) {
		case party.TypeSigningRequest:
			if open, err = n.forgetRequest(w, *it, now); err != nil {
				return err
			}
		case party.TypeSigningResponse, party.TypeSigningRefusal:
			if waits {
				if err := unanswer(w, *it, now); err != nil {
					return err
				}
				out.Undecided = true
			}
		case party.TypeProofRenewal:
			if waits {
				if err := n.forgetRenewal(w, it.To, now); err != nil {
					return err
				}
			}
		}
		kind := "outbox-item-withdrawn"
		if !waits && !open {
			kind, out.Forgotten = "outbox-item-forgotten", true
			all = slices.Delete(all, i, i+1)
		} else {
			it.LeftBefore = it.MayHaveLeft()
			it.WithdrawnAt, it.ByOperator, it.Delivered, it.AckedAt, it.UncheckedAt, it.Envelope = now.Unix(), true, true, 0, 0, nil
		}
		ev := eventOf(now, kind, out.Item.Collection, out.Item.Slot, [32]byte{})
		ev.Peer, ev.Detail = out.Item.To, out.Item.Type+" "+out.Item.ID+", by the operator"
		if err := appendEvent(w, ev); err != nil {
			return err
		}
		if err := writeJSON(w, outboxRef, all); err != nil {
			return err
		}
		if open && out.Item.MayHaveLeft() {
			out.Told, err = n.takeBack(w, local, out.Item, now)
		}
		return err
	})
	return out, err
}

// forgetRequest makes the coordinator's record of a slot say that nobody is asked, if
// it was this item that asked and there is no answer. open is false when there is
// nothing to take back.
func (n Node) forgetRequest(w ports.NamedWriter, it OutItem, now time.Time) (open bool, err error) {
	id, err := hexCollOf(it.Collection)
	if err != nil {
		return false, err
	}
	if it.Expires < now.Unix() || it.DeclinedAt != 0 || it.WithdrawnAt != 0 {
		return false, nil
	}
	st, err := readCoord(w)
	if err != nil {
		return false, err
	}
	cs := st.find(id)
	if cs == nil || cs.Closed != "" {
		return it.waiting(now), nil
	}
	ss := cs.Slots[it.Slot]
	if ss.LastRequest != it.ID { // a later one asks: this one has no effect any more
		return true, nil
	}
	if ss.Answered != "" {
		return false, nil
	}
	if !slices.Contains(ss.WithdrawnFrom, it.To) {
		ss.WithdrawnFrom = append(slices.Clone(ss.WithdrawnFrom), it.To)
	}
	cs.Slots[it.Slot] = slotState{WithdrawnFrom: ss.WithdrawnFrom}
	return true, writeJSON(w, coordRef, st)
}

// takeBack queues the notice that one request is taken back, for the party it was
// sealed to. told is false when that party is not active any more.
//
// spec: SPO-Xparty-INV-203, SPO-Xmail-IF-063
func (n Node) takeBack(w ports.NamedWriter, local ports.LocalIdentity, it OutItem, now time.Time) (told bool, err error) {
	id, err := hexCollOf(it.Collection)
	if err != nil {
		return false, err
	}
	request, err := msgOfHex(it.ID)
	if err != nil {
		return false, err
	}
	to, err := fpOfHex(it.To)
	if err != nil {
		return false, err
	}
	_, ps, err := n.loadParties(w)
	if err != nil {
		return false, err
	}
	p := activeFP(ps, to)
	if p == nil {
		return false, nil
	}
	expires := now.Add(party.MaxRequestLifetime).Truncate(time.Second)
	env, mid, err := local.Seal(p.Identity, party.CollectionClosed{Collection: id, Outcome: party.OutcomeWithdrawn, Request: request}, now, expires)
	if err != nil {
		return false, err
	}
	return true, n.enqueue(w, now, local.Identity().Fingerprint(), OutItem{ID: hexMsg(mid), To: it.To, Type: string(party.TypeCollectionClosed),
		Collection: it.Collection, Slot: it.Slot, Expires: expires.Unix(), Envelope: env})
}

// unanswer puts the request that an unsent answer belongs to back to undecided.
func unanswer(w ports.NamedWriter, it OutItem, now time.Time) error {
	if it.Notice { // not an answer: the request is undecided still
		return nil
	}
	st, err := readSigner(w)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(st.Requests, func(q storedRequest) bool { return q.ResponseID == it.ID })
	if i < 0 {
		return ErrAnswerKept
	}
	q := &st.Requests[i]
	if q.Closed != "" || len(q.Body) == 0 || q.Expires < now.Unix() {
		return ErrAnswerKept
	}
	q.State, q.Reason, q.Reviewed, q.SigningSince, q.ResponseID, q.Response = reqPending, "", "", 0, "", nil
	return writeJSON(w, signerRef, st)
}

func (n Node) forgetRenewal(w ports.NamedWriter, to string, now time.Time) error {
	_, ps, err := n.loadParties(w)
	if err != nil {
		return err
	}
	st, err := readProofs(w, ps, now)
	if err != nil {
		return err
	}
	delete(st.RenewalAsked, to)
	return writeJSON(w, proofsRef, st)
}
