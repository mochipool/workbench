package multisig

import (
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// What an item of the outbox is about is known here and not to the mail that carries
// it: a slot of a collection, or nothing of a collection.

// ItemFileName is the name the file transport gives an item, false for one that is
// about no collection.
//
// spec: SPO-Xparty-IF-004
func ItemFileName(it OutItem) (string, bool) {
	id, err := hexCollOf(it.Collection)
	if err != nil {
		return "", false
	}
	return party.FileName(party.Type(it.Type), id, party.SlotID(it.Slot)), true
}

// IsRequestOf reports a signing request of the collection with that wire id, in hex.
func IsRequestOf(it OutItem, collection string) bool {
	return it.Type == string(party.TypeSigningRequest) && it.Collection == collection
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
		Collection: collection, Slot: slot, Expires: expires.Unix(), Envelope: env})
}
