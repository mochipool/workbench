package multisig

import (
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// What an item of the outbox is about is known here and not to the mail that carries
// it: a slot of a collection, or nothing of a collection. The mail has it as a Subject,
// which is made and read in this file only (and by the repository, for records of
// earlier versions).

// aboutSlot is the subject of what is about a slot of a collection, whose wire id is in
// hex. What is about all of it has the first slot, as it always had.
func aboutSlot(collection string, slot int) mail.Subject {
	return mail.Subject(signing.Subject(collection, slot))
}

// ItemSlot is the collection and the slot that an item is about, "" for none.
func ItemSlot(it OutItem) (collection string, slot int) {
	return signing.ReadSubject(string(it.Subject))
}

// auditSubject is Outbox.Audited.
func auditSubject(e party.Event, about mail.Subject) party.Event {
	e.Collection, e.Slot = signing.ReadSubject(string(about))
	return e
}

// ItemFileName is the name the file transport gives an item, false for one that is
// about no collection.
//
// spec: SPO-Xparty-IF-004
func ItemFileName(it OutItem) (string, bool) {
	collection, slot := ItemSlot(it)
	id, err := hexCollOf(collection)
	if err != nil {
		return "", false
	}
	return party.FileName(party.Type(it.Type), id, party.SlotID(slot)), true
}

// IsRequestOf reports a signing request of the collection with that wire id, in hex.
func IsRequestOf(it OutItem, collection string) bool {
	of, _ := ItemSlot(it)
	return it.Type == string(party.TypeSigningRequest) && of == collection
}

// closeInOutbox ends what waits in the outbox for a collection, its closing notices
// aside: nothing more is to be sent for it.
func (n Node) closeInOutbox(w ports.NamedWriter, collection string, now time.Time) error {
	return n.settle(w, func(b *mail.Outbox) {
		b.CloseSubjects(func(s mail.Subject) bool {
			of, _ := signing.ReadSubject(string(s))
			return of == collection
		}, now)
	})
}

// withdrawSlot ends what waits in the outbox for one slot of a collection. It says
// whether something of it had left this device.
func (n Node) withdrawSlot(w ports.NamedWriter, collection string, slot int, now time.Time) (left bool, err error) {
	err = n.settle(w, func(b *mail.Outbox) { left = b.WithdrawSubject(aboutSlot(collection, slot), now) })
	return left, err
}

// takeBack queues the notice that the request with that message id, for a slot of a
// collection, is taken back, for the party it was sealed to. told is false when that
// party is not active any more.
//
// spec: SPO-Xparty-INV-203, SPO-Xmail-IF-063
func (n Node) takeBack(w ports.NamedWriter, local partyport.EnvelopeSealer, request, to, collection string, slot int, now time.Time) (told bool, err error) {
	id, err := hexCollOf(collection)
	if err != nil {
		return false, err
	}
	msg, err := msgOfHex(request)
	if err != nil {
		return false, err
	}
	fp, err := fpOfHex(to)
	if err != nil {
		return false, err
	}
	_, ps, err := n.loadParties(w)
	if err != nil {
		return false, err
	}
	p := party.FindActive(ps, fp)
	if p == nil {
		return false, nil
	}
	expires := now.Add(party.MaxRequestLifetime).Truncate(time.Second)
	env, mid, err := local.Seal(p.Identity, party.CollectionClosed{Collection: id, Outcome: party.OutcomeWithdrawn, Request: msg}, now, expires)
	if err != nil {
		return false, err
	}
	return true, n.enqueue(w, now, local.Identity().Fingerprint(), OutItem{ID: hexMsg(mid), To: to, Type: string(party.TypeCollectionClosed),
		Subject: aboutSlot(collection, slot), Expires: expires.Unix(), Envelope: env})
}
