package multisig

import (
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// goldenInside are the steps of the outbox inside the transaction of what caused
// them, called the way the collections and the requests call them.
func goldenInside(add func(string, func(*grun) (any, error)), in func(func(*grun, ports.NamedWriter) (any, error)) func(*grun) (any, error)) {
	fresh := func(n byte) OutItem {
		return OutItem{ID: gitem(n), To: hexFP(gfp(gBob)), Type: string(party.TypeSigningResponse), Collection: gcoll[1], Slot: 1, Expires: goldenNow + 99, Envelope: []byte("new"), Rotation: true}
	}
	announcement := OutItem{ID: gitem(51), To: hexFP(gfp(gBob)), Type: string(party.TypeRotation), Expires: goldenNow + 99, Envelope: []byte("new")}
	add("enqueue", in(func(r *grun, w ports.NamedWriter) (any, error) {
		return nil, r.node.enqueue(w, r.now, gfp(gMe), fresh(9), fresh(50))
	}))
	add("enqueue of a replaced identity", in(func(r *grun, w ports.NamedWriter) (any, error) {
		return nil, r.node.enqueue(w, r.now, gfp(gDave), fresh(50))
	}))
	add("enqueue announcement", in(func(r *grun, w ports.NamedWriter) (any, error) {
		return nil, r.node.enqueueRotation(w, r.now, gfp(gDave), nil, announcement)
	}))
	add("enqueue announcement of another type", in(func(r *grun, w ports.NamedWriter) (any, error) {
		return nil, r.node.enqueueRotation(w, r.now, gfp(gDave), nil, fresh(50))
	}))
	bob := gfp(gBob)
	add("rearm bob", in(func(r *grun, w ports.NamedWriter) (any, error) {
		return nil, r.node.settle(w, func(b *mail.Outbox) { b.RearmRequests(&bob) })
	}))
	add("close collection", in(func(r *grun, w ports.NamedWriter) (any, error) {
		return nil, r.node.settle(w, func(b *mail.Outbox) { b.CloseCollection(gcoll[0], r.now) })
	}))
	for slot := range 8 {
		add("withdraw slot "+string(rune('0'+slot)), in(func(r *grun, w ports.NamedWriter) (any, error) { return r.node.withdrawSlot(w, gcoll[0], slot, r.now) }))
	}
	for _, p := range []struct {
		name string
		n    byte
	}{{"bob", gBob}, {"carol", gCarol}, {"gone", gGone}, {"nobody", gNew}} {
		add("drop what is for "+p.name, in(func(r *grun, w ports.NamedWriter) (any, error) { return r.node.dropTo(w, gfp(p.n)) }))
	}
	for n := byte(1); n <= 27; n++ {
		id := gitem(n)
		add("answered "+id[:2], in(func(r *grun, w ports.NamedWriter) (any, error) {
			return nil, r.node.settle(w, func(b *mail.Outbox) { b.Answered(id, "", r.now) })
		}))
		add("declined "+id[:2], in(func(r *grun, w ports.NamedWriter) (any, error) {
			return nil, r.node.settle(w, func(b *mail.Outbox) { b.Answered(id, "no", r.now) })
		}))
		add("not checked "+id[:2], in(func(r *grun, w ports.NamedWriter) (any, error) {
			return nil, r.node.settle(w, func(b *mail.Outbox) { b.Unchecked(id, r.now) })
		}))
	}
}
