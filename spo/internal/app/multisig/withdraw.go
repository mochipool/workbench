package multisig

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The operator takes an item out of the outbox.

// ErrAnswerKept: an answer whose request cannot be put back to undecided.
var ErrAnswerKept = errors.New("that answer cannot be taken back: its request is closed, or was refused by a check and not by you")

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
		b, err := n.Outbox().Read(r)
		if err != nil {
			return err
		}
		out, err = b.Removable(prefix, n.Clock.Now())
		return err
	})
	return out, err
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
	told := false // a notice has to say that it is taken back
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		out = Removal{}
		if err := n.Outbox().Change(w, func(b *mail.Outbox) (bool, error) {
			it, err := b.Removable(prefix, now)
			if err != nil {
				return false, err
			}
			out.Item = it
			waits, open := it.Open(now), false
			switch party.Type(it.Type) {
			case party.TypeSigningRequest:
				if open, err = n.forgetRequest(w, it, now); err != nil {
					return false, err
				}
			case party.TypeSigningResponse, party.TypeSigningRefusal:
				if waits {
					if err := unanswer(w, it, now); err != nil {
						return false, err
					}
					out.Undecided = true
				}
			case party.TypeProofRenewal:
				if waits {
					if err := n.forgetRenewal(w, it.To, now); err != nil {
						return false, err
					}
				}
			}
			told = open && it.MayHaveLeft()
			out.Forgotten, err = b.Remove(it.ID, open, now)
			return true, err
		}); err != nil || !told {
			return err
		}
		out.Told, err = n.Outbox().TakeBack(w, local, out.Item, now)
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
		return it.Open(now), nil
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
