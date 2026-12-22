package mail

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/mailport"
	"github.com/mochipool/workbench/spo/internal/ports/partylog"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// Outbox is the store-backed queue of sealed envelopes: the use cases of the
// aggregate mail.Outbox. A transport loop
// calls Flush; nothing here is held in a connection (SPO-Xparty-SEC-003).
//
// Queue, Announce, Change and TakeBack run inside the transaction of a caller of
// another context, because an envelope enters the outbox with what caused it.
type Outbox struct {
	Store ports.NamedStore
	// Boxes is the repository of the outbox.
	Boxes mailport.Outboxes
	Clock ports.Clock
	// Offline refuses a network transport (SPO-Xparty-MODE-001).
	Offline bool
	// Parties and Kit let the outbox check, before anything leaves, that each
	// item is for an active enrolled party and was sealed by this machine's
	// current identity (SPO-Xparty-INV-038). An Outbox
	// without them refuses to list or flush.
	Parties partyport.PartyReader
	Kit     partyport.IdentityKit
}

var (
	// ErrOutboxNotWired: an Outbox was built without the repository, the registry or
	// the identity kit it needs to check what it carries.
	ErrOutboxNotWired = errors.New("the outbox has no party registry or identity kit to check what it carries: nothing is listed or sent")
	// ErrOffline: a network transport was offered in offline mode
	// (SPO-Xparty-MODE-001).
	ErrOffline = errors.New("offline mode has no network transport: envelopes are exchanged by file only")
	// ErrTransportKind: a transport of unknown kind was offered where the kind
	// must be stated.
	ErrTransportKind = errors.New("the transport's kind is not stated: it is neither the file nor a network transport")
)

var identityRef = ports.NamedRef{Name: "local", Kind: ports.PartyIdentity}

// Identity is the fingerprint of the identity this workspace holds now.
func (o Outbox) Identity(r ports.NamedReader) (party.Fingerprint, error) {
	cur, err := r.Get(identityRef)
	if err != nil {
		return party.Fingerprint{}, err
	}
	d, err := o.Kit.ParseDocument(cur)
	if err != nil {
		return party.Fingerprint{}, err
	}
	return d.Identity.Fingerprint(), nil
}

// ---- inside a transaction ----------------------------------------------------------

// Read is the outbox as it is.
func (o Outbox) Read(r ports.NamedReader) (*mail.Outbox, error) {
	if o.Boxes == nil {
		return nil, ErrOutboxNotWired
	}
	return o.Boxes.Load(r)
}

// Change lets f change the outbox, inside the caller's transaction, and saves it with
// what the audit log is to say of it when f reports a change.
func (o Outbox) Change(w ports.NamedWriter, f func(*mail.Outbox) (changed bool, err error)) error {
	b, err := o.Read(w)
	if err != nil {
		return err
	}
	changed, err := f(b)
	if err != nil || !changed {
		return err
	}
	for _, e := range b.Events() {
		if err := partylog.Append(w, e); err != nil {
			return err
		}
	}
	return o.Boxes.Save(w, b)
}

// Queue is the way an item enters the outbox, rotation announcements aside
// (Announce). sealer is the identity whose keys sealed the items, as the
// caller holds them (local.Identity().Fingerprint(), loaded before the
// transaction): in this transaction it
// must still be this machine's current identity, otherwise the items are
// refused with mail.ErrIdentityChanged and nothing is queued.
func (o Outbox) Queue(w ports.NamedWriter, now time.Time, sealer party.Fingerprint, add ...mail.OutItem) error {
	own, err := o.Identity(w)
	if err != nil {
		return err
	}
	return o.Change(w, func(b *mail.Outbox) (bool, error) { return true, b.Queue(now, own, sealer, add...) })
}

// Announce queues the announcements of a rotation, which the identity it
// replaces seals by design (old): the current identity, already the new one in
// this transaction, is not compared. Only a rotation of this device's identity calls
// it. acked are those that arrived before the identity changed; nil for none.
func (o Outbox) Announce(w ports.NamedWriter, now time.Time, old party.Fingerprint, acked func(id string) bool, add ...mail.OutItem) error {
	return o.Change(w, func(b *mail.Outbox) (bool, error) { return true, b.Announce(now, old, acked, add...) })
}

// TakeBack queues the notice that one signing request is taken back, for the party it
// was sealed to. told is false when that party is not active any more.
//
// spec: SPO-Xparty-INV-203, SPO-Xmail-IF-063
func (o Outbox) TakeBack(w ports.NamedWriter, local partyport.EnvelopeSealer, it mail.OutItem, now time.Time) (told bool, err error) {
	var coll party.CollectionID
	var request party.MessageID
	if b, err := hex.DecodeString(it.Collection); err != nil || copy(coll[:], b) != len(b) || len(b) != len(coll) {
		return false, fmt.Errorf("collection id %q", it.Collection)
	}
	if b, err := hex.DecodeString(it.ID); err != nil || copy(request[:], b) != len(b) || len(b) != len(request) {
		return false, fmt.Errorf("stored message id %q", it.ID)
	}
	to, err := it.Recipient()
	if err != nil {
		return false, err
	}
	if o.Parties == nil {
		return false, fmt.Errorf("%w: no registry", ErrOutboxNotWired)
	}
	ps, err := o.Parties.List(w)
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(ps, func(p party.Party) bool { return p.Fingerprint == to && p.Active() })
	if i < 0 {
		return false, nil
	}
	expires := now.Add(party.MaxRequestLifetime).Truncate(time.Second)
	env, id, err := local.Seal(ps[i].Identity, party.CollectionClosed{Collection: coll, Outcome: party.OutcomeWithdrawn, Request: request}, now, expires)
	if err != nil {
		return false, err
	}
	return true, o.Queue(w, now, local.Identity().Fingerprint(), mail.OutItem{ID: hexOf(id[:]), To: it.To, Type: string(party.TypeCollectionClosed),
		Collection: it.Collection, Slot: it.Slot, Expires: expires.Unix(), Envelope: env})
}

// ---- reading ------------------------------------------------------------------------

// bad says why an item must not leave: the recipient is not an active enrolled party
// now (it was revoked, or its identity was replaced), or the item was sealed by an
// identity other than this machine's current one. An announcement of a rotation is
// sealed by the identity it replaces by design and is only checked for its recipient.
func (o Outbox) bad(r ports.NamedReader) mail.Bad {
	return func(it mail.OutItem) (string, error) {
		to, err := it.Recipient()
		if err != nil {
			return "", err
		}
		p, err := o.Parties.ByFingerprint(r, to)
		switch {
		case errors.Is(err, ports.ErrNotFound) || (err == nil && !p.Active()):
			return "the recipient is not an active enrolled party", nil
		case err != nil:
			return "", err
		}
		own, err := o.Identity(r)
		if err != nil {
			return "", err
		}
		if !it.SealedBy(own) {
			return "it was not sealed by this machine's current identity", nil
		}
		return "", nil
	}
}

// Sweep marks what ran out, and drops, with an event for each, the undelivered items
// that must not leave. Nothing is sent from here: it
// is the backstop behind the checks that stop such an item being queued
// (SPO-Xparty-INV-038).
func (o Outbox) Sweep(ctx context.Context) error {
	if o.Parties == nil || o.Kit == nil {
		return ErrOutboxNotWired
	}
	found := false
	if err := o.Store.View(ctx, func(r ports.NamedReader) error {
		b, err := o.Read(r)
		if err != nil {
			return err
		}
		found, err = b.Unsettled(o.Clock.Now(), o.bad(r))
		return err
	}); err != nil || !found {
		return err
	}
	return o.Store.Update(ctx, func(w ports.NamedWriter) error {
		return o.Change(w, func(b *mail.Outbox) (bool, error) { return true, b.Sweep(o.Clock.Now(), o.bad(w)) })
	})
}

func (o Outbox) list(ctx context.Context, which func(*mail.Outbox) []mail.OutItem) (out []mail.OutItem, err error) {
	err = o.Store.View(ctx, func(r ports.NamedReader) error {
		b, err := o.Read(r)
		if err == nil {
			out = which(b)
		}
		return err
	})
	return out, err
}

func (o Outbox) swept(ctx context.Context, which func(*mail.Outbox) []mail.OutItem) ([]mail.OutItem, error) {
	if err := o.Sweep(ctx); err != nil {
		return nil, err
	}
	return o.list(ctx, which)
}

// Pending lists the envelopes not yet delivered and not expired.
func (o Outbox) Pending(ctx context.Context) ([]mail.OutItem, error) {
	return o.swept(ctx, func(b *mail.Outbox) []mail.OutItem { return b.Pending(o.Clock.Now()) })
}

// All lists every item of the outbox: what waits and what is done and still kept.
func (o Outbox) All(ctx context.Context) ([]mail.OutItem, error) {
	return o.swept(ctx, (*mail.Outbox).Items)
}

// Look is All for a live view: it reads only. What All would drop or mark
// (an item whose recipient was revoked, one whose time ran out) it leaves as it
// is, for the next command or the running session to settle.
func (o Outbox) Look(ctx context.Context) ([]mail.OutItem, error) {
	return o.list(ctx, (*mail.Outbox).Items)
}

// Due lists the items the peer link may carry (mail.Outbox.Due).
func (o Outbox) Due(ctx context.Context) ([]mail.OutItem, error) {
	return o.swept(ctx, func(b *mail.Outbox) []mail.OutItem { return b.Due(o.Clock.Now()) })
}

// ---- sending ------------------------------------------------------------------------

// Flush hands every pending envelope that has not been handed over yet to the
// transport. A recipient with no route now (envelopeport.ErrNoRoute) keeps its
// envelope for the next Flush. Over a network transport an envelope of a pool
// cold key request is never sent, whatever sealed it (SPO-Xparty-PRE-004).
// It returns how many were handed over now.
//
// What happens to a handed-over envelope depends on its type and the
// transport. A file written is delivered: the item is done. Over a network,
// a message that is not a SigningRequest (a response, a refusal, a
// CollectionClosed, an Invite) is sent ONCE: it is delivered when the write
// succeeds and is never sent again spontaneously; a response whose write was
// lost is recovered by the coordinator re-sending its request, which the
// signer answers from its stored response. A SigningRequest stays Sent and
// goes out again, with the same message id, when its signer connects again
// (Rearm, or the coordinator's handling of that signer's Hello), until the
// answer it asks for arrives, the collection closes, or it expires
// (SPO-Xparty-INV-017).
//
// A transport that answers envelopeport.ErrRefusedByTransport for an item (the relay
// said refused, too large or bad hash) does not stop the others and is not
// returned: the item is marked refused for that kind of transport and an event
// is recorded, once. It is not offered to a transport of that kind again for
// mail.RefusedRetryAfter, or until RetryRefused; a transport of the other kind is
// offered it at once, so an operator who switches to a file loses nothing; it
// expires as any item does (SPO-Xparty-INV-040). Any other error (the transport
// closed, a caller's context, an envelope the transport cannot carry) is returned
// after the other items were tried.
func (o Outbox) Flush(ctx context.Context, tr envelopeport.Transport) (int, error) {
	if !tr.Kind().Known() {
		return 0, ErrTransportKind
	}
	if o.Offline && tr.Kind() == envelopeport.ViaNetwork {
		return 0, ErrOffline
	}
	via := mail.ByNetwork
	if tr.Kind() == envelopeport.ViaFile {
		via = mail.ByFile
	}
	now := o.Clock.Now()
	items, err := o.swept(ctx, func(b *mail.Outbox) []mail.OutItem { return b.Offered(via, now) })
	if err != nil {
		return 0, err
	}
	done := map[string]bool{}
	refused := map[string]string{} // message id -> the reason
	var first error
items:
	for _, it := range items {
		to, err := it.Recipient()
		if err != nil {
			return len(done), err
		}
		if it.Marked() {
			if err := o.Leave(context.WithoutCancel(ctx), it.ID); errors.Is(err, mail.ErrNotDue) {
				continue // taken out since the list was read
			} else if err != nil {
				first = errors.Join(first, err)
				break items // what was sent before is still recorded
			}
		}
		err = tr.Sender().Send(ctx, to, it.Envelope)
		if it.Marked() && (errors.Is(err, envelopeport.ErrIdentityRefused) || errors.Is(err, envelopeport.ErrNoRoute) || errors.Is(err, envelopeport.ErrRefusedByTransport)) {
			first = errors.Join(first, o.stayed(ctx, it.ID))
		}
		switch {
		case err == nil:
			done[it.ID] = true
		case errors.Is(err, envelopeport.ErrIdentityRefused):
			// this device's identity is refused (the mailbox client says so inside
			// a no route): every other item would get the same answer, so the run
			// stops here and the caller names the remedy (SPO-Xpeerlink-OUT-099)
			first = err
			break items
		case errors.Is(err, envelopeport.ErrNoRoute):
		case errors.Is(err, envelopeport.ErrRefusedByTransport):
			refused[it.ID] = PlainReason(err)
		default:
			if first == nil {
				first = err
			}
		}
	}
	if len(done) > 0 || len(refused) > 0 {
		// What the transport took is recorded even when the caller's context ended
		// after the send: a response or a refusal is sent once (SPO-Xparty-INV-017),
		// and an unrecorded send would go out again at the next run.
		if err := o.Store.Update(context.WithoutCancel(ctx), func(w ports.NamedWriter) error {
			return o.Change(w, func(b *mail.Outbox) (bool, error) {
				for _, it := range items {
					if done[it.ID] {
						b.Handed(it.ID, via, now)
					} else if why, ok := refused[it.ID]; ok {
						b.Refuse(it.ID, via, why, now)
					}
				}
				return true, nil
			})
		}); err != nil {
			return len(done), err
		}
	}
	return len(done), first
}

// PlainReason is an error's own text, cut and printable:
// it goes into the audit log and a record.
func PlainReason(err error) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, err.Error())
	if len(s) > 200 {
		s = strings.ToValidUTF8(s[:200], "")
	}
	return s
}

// Deliver sends one item with an acknowledged send (peerport.Link.Send) and
// records what came of it. What the item depends on is read again right before the
// send. nil from send is the acknowledgement of the recipient's device; the item is
// then done, and only then is it called delivered. noAck reports an error after
// which the envelope may have arrived; it is recorded as a try. Every error
// leaves the item waiting.
//
// spec: SPO-Xmail-INV-003, SPO-Xmail-INV-004, SPO-Xmail-OUT-001, SPO-Xmail-SEC-001
func (o Outbox) Deliver(ctx context.Context, id string, send func(ctx context.Context, to party.Fingerprint, envelope []byte) error, noAck func(error) bool) error {
	if o.Offline {
		return ErrOffline
	}
	due, err := o.Due(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(due, func(it mail.OutItem) bool { return it.ID == id })
	if i < 0 {
		return mail.ErrNotDue
	}
	to, err := due[i].Recipient()
	if err != nil {
		return err
	}
	marked := due[i].Marked()
	if marked {
		if err := o.Leave(ctx, id); err != nil {
			return err
		}
	}
	serr := send(ctx, to, due[i].Envelope)
	if serr != nil && !noAck(serr) {
		if marked {
			return errors.Join(serr, o.stayed(ctx, id))
		}
		return serr
	}
	now := o.Clock.Now()
	// The outcome is recorded even when the session is ending: what was
	// acknowledged must not be shown as waiting.
	err = o.Store.Update(context.WithoutCancel(ctx), func(w ports.NamedWriter) error {
		return o.Change(w, func(b *mail.Outbox) (found bool, _ error) {
			if serr != nil {
				return b.NotAcknowledged(id, now), nil
			}
			_, found = b.Acknowledged(id, now)
			return found, nil
		})
	})
	return errors.Join(serr, err)
}

// Leave records that a copy of an item is about to leave (mail.Outbox.Leave), in a
// transaction of its own that ends before the send begins.
//
// spec: SPO-Xmail-INV-860
func (o Outbox) Leave(ctx context.Context, id string) error {
	return o.Store.Update(ctx, func(w ports.NamedWriter) error {
		return o.Change(w, func(b *mail.Outbox) (bool, error) { return true, b.Leave(id, o.Clock.Now()) })
	})
}

func (o Outbox) stayed(ctx context.Context, id string) error {
	return o.Store.Update(context.WithoutCancel(ctx), func(w ports.NamedWriter) error {
		return o.Change(w, func(b *mail.Outbox) (bool, error) { return b.Stayed(id), nil })
	})
}

// ---- sending again --------------------------------------------------------------------

func (o Outbox) count(ctx context.Context, f func(*mail.Outbox) int) (n int, err error) {
	err = o.Store.Update(ctx, func(w ports.NamedWriter) error {
		return o.Change(w, func(b *mail.Outbox) (bool, error) { n = f(b); return n > 0, nil })
	})
	return n, err
}

// RetryRefused clears the refused mark of every undelivered item, so that the
// next Flush offers them again: the operator's action after the relay's access
// list was changed. It returns how many items it cleared.
func (o Outbox) RetryRefused(ctx context.Context) (int, error) {
	return o.count(ctx, (*mail.Outbox).RetryRefused)
}

// Rearm makes the SigningRequests that were sent over a network and not
// answered go out again at the next Flush: call it when a new connection is
// made. Nothing else is re-sent: a response, a refusal or a CollectionClosed
// was delivered when it was written.
func (o Outbox) Rearm(ctx context.Context) error {
	return o.Store.Update(ctx, func(w ports.NamedWriter) error {
		return o.Change(w, func(b *mail.Outbox) (bool, error) { b.RearmRequests(nil); return true, nil })
	})
}

// RearmRotations makes the rotation announcements that were handed over, and
// have not expired, waiting again, so that the next export or serve carries
// them once more. An announcement is sealed and signed already and is kept in
// the outbox for its whole lifetime for this: it cannot be made again without
// the old private key. An announcement for a party that is no longer active is
// dropped by the next listing. It returns how many were rearmed.
func (o Outbox) RearmRotations(ctx context.Context) (int, error) {
	return o.count(ctx, func(b *mail.Outbox) int { return b.RearmAnnouncements(o.Clock.Now()) })
}

// Again makes the one item whose id starts with prefix wait again (mail.Outbox.Again).
func (o Outbox) Again(ctx context.Context, prefix string) (out mail.OutItem, err error) {
	err = o.Store.Update(ctx, func(w ports.NamedWriter) error {
		return o.Change(w, func(b *mail.Outbox) (bool, error) {
			var err error
			out, err = b.Again(prefix, o.Clock.Now())
			return true, err
		})
	})
	return out, err
}
