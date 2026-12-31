// Package holding is the holder peers (ADR 0017): this device gives sealed mail for a
// party that is away to a party that agreed to hold it, holds such mail for others, and
// takes its own out of a holder's hand. Each step commits with the outbox, the replay
// log or both. The rules are domain/mail's, the records app/mail's.
//
// Nothing a holder does or says is trusted: an envelope it hands over is opened and
// checked like one that came directly, and only the recipient's own signed receipt
// makes an item delivered.
package holding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/partylog"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// Service is this device as a holder and as one whose mail is held.
type Service struct {
	appmail.Intake
	// Unpadded gives holders the envelopes at their own length ([mail]
	// hold_padding = false in config.toml).
	Unpadded bool
}

// ---- the grants ------------------------------------------------------------------

// holdBook reads the book without what is about a party that is not active now, so
// that a revocation or a new identity ends its grants whatever the record says.
func (n Service) holdBook(r ports.NamedReader) (b mail.HoldBook, ps []party.Party, changed bool, err error) {
	if b, err = appmail.HoldBook(r); err != nil {
		return b, nil, false, err
	}
	if _, ps, err = n.Lookup(r); err != nil {
		return b, nil, false, err
	}
	self, err := n.Identity(r)
	if err != nil {
		return b, nil, false, err
	}
	changed = b.Keep(self, func(fp party.Fingerprint) bool { return party.FindActive(ps, fp) != nil })
	return b, ps, changed, nil
}

// settleHolds makes everything follow the book, in the caller's transaction: it
// deletes what may not be held any more, queues the terms of every party whose
// terms changed, in place of older ones that still wait, and saves the book.
//
// spec: SPO-Xmail-IF-040, SPO-Xmail-INV-022
func (n Service) settleHolds(w ports.NamedWriter, local partyport.LocalIdentity, b mail.HoldBook, ps []party.Party, now time.Time) error {
	if _, err := appmail.DropHeld(w, func(h mail.HeldItem) bool { return !h.Until.After(now) || !b.MayHold(h.From, h.To) }); err != nil {
		return err
	}
	var add []mail.OutItem
	for _, p := range ps {
		if !p.Active() {
			continue
		}
		t, say := b.ToSay(p.Fingerprint, now)
		if !say {
			continue
		}
		exp := now.Add(mail.HoldTermsTTL)
		env, id, err := local.Seal(p.Identity, t, now, exp)
		if err != nil {
			return err
		}
		add = append(add, mail.OutItem{ID: appmail.HexID(id), To: appmail.HexFP(p.Fingerprint), Type: string(party.TypeHoldTerms), Expires: exp.Unix(), Envelope: env})
	}
	if err := appmail.SaveHoldBook(w, b); err != nil {
		return err
	}
	if err := n.Change(w, func(x *mail.Outbox) (changed bool, err error) {
		for _, a := range add {
			to, err := a.Recipient()
			if err != nil {
				return false, err
			}
			changed = x.SupersedeTerms(to) || changed
		}
		ended, err := x.EndHolders(b.MayGive)
		return changed || ended, err
	}); err != nil {
		return err
	}
	if len(add) == 0 {
		return nil
	}
	return n.Queue(w, now, local.Identity().Fingerprint(), add...)
}

// Request names a grant by the local names of the parties. Keeper "" is this
// device, which then holds between One and Other; otherwise this device is one of
// the pair, and One is the other.
type Request struct{ Keeper, One, Other string }

func (n Service) holdGrant(self party.Fingerprint, ps []party.Party, q Request) (mail.HoldGrant, error) {
	find := func(name string) (party.Fingerprint, error) {
		p, err := appmail.ActiveNamed(ps, name)
		if errors.Is(err, ports.ErrNotFound) {
			return party.Fingerprint{}, fmt.Errorf("no enrolled party is named %q: %w", name, err)
		}
		return p.Fingerprint, err
	}
	holder, other := self, self
	var err error
	if q.Keeper != "" {
		holder, err = find(q.Keeper)
	} else {
		other, err = find(q.Other)
	}
	if err != nil {
		return mail.HoldGrant{}, err
	}
	one, err := find(q.One)
	if err != nil {
		return mail.HoldGrant{}, err
	}
	return mail.NewHoldGrant(holder, one, other)
}

// GrantHold gives grants, and EndHold takes them back, all in one transaction. Both
// tell the parties concerned with the next mail to them.
//
// spec: SPO-Xmail-IF-040, SPO-Xmail-SEC-006
func (n Service) GrantHold(ctx context.Context, qs ...Request) error {
	return n.changeHold(ctx, qs, false)
}

// EndHold takes grants back. What this device held under them is deleted.
func (n Service) EndHold(ctx context.Context, qs ...Request) error {
	return n.changeHold(ctx, qs, true)
}

func (n Service) changeHold(ctx context.Context, qs []Request, end bool) error {
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return err
	}
	defer local.Destroy()
	now := n.Clock.Now()
	return n.Store.Update(ctx, func(w ports.NamedWriter) error {
		b, ps, _, err := n.holdBook(w)
		if err != nil {
			return err
		}
		changed := false
		for _, q := range qs {
			g, err := n.holdGrant(b.Self, ps, q)
			if err != nil {
				return err
			}
			kind := "hold-granted"
			if end {
				kind = "hold-ended"
				if err := b.End(g); err != nil {
					return err
				}
			} else if added, err := b.Add(g); err != nil {
				return err
			} else if !added {
				continue
			}
			changed = true
			ev := party.Event{At: now, Kind: kind}
			ev.Peer, ev.Detail = g.Keeper.String(), fmt.Sprintf("holds between %s and %s", g.One, g.Other)
			if err := partylog.Append(w, ev); err != nil {
				return err
			}
		}
		if !changed {
			return nil
		}
		return n.settleHolds(w, local, b, ps, now)
	})
}

// Pairs lists the parties for whose mail with this device holder could be
// allowed: Allowed already, and New ones, every other party that is active.
type Pairs struct{ Allowed, New []Request }

// PairsFor reads the pairs of this device that holder may hold, or could.
//
// spec: SPO-Xmail-IF-064
func (n Service) PairsFor(ctx context.Context, holder string) (v Pairs, err error) {
	err = n.Store.View(ctx, func(r ports.NamedReader) error {
		b, ps, _, err := n.holdBook(r)
		if err != nil {
			return err
		}
		k, err := appmail.ActiveNamed(ps, holder)
		if errors.Is(err, ports.ErrNotFound) {
			return fmt.Errorf("no enrolled party is named %q: %w", holder, err)
		}
		if err != nil {
			return err
		}
		for _, p := range ps {
			q := Request{Keeper: holder, One: p.Name}
			switch {
			case !p.Active() || p.Fingerprint == k.Fingerprint:
			case b.Has(k.Fingerprint, b.Self, p.Fingerprint):
				v.Allowed = append(v.Allowed, q)
			default:
				v.New = append(v.New, q)
			}
		}
		return nil
	})
	return v, err
}

// GrantsWith lists the grants that name fp, or all of them when it is zero, by the
// local names of the parties: what has to be given again when an identity is
// replaced, since a grant names a fingerprint.
//
// spec: SPO-Xmail-INV-028
func GrantsWith(r ports.NamedReader, ps []party.Party, fp party.Fingerprint) (out []Request, err error) {
	b, err := appmail.HoldBook(r)
	if err != nil {
		return nil, err
	}
	name := func(x party.Fingerprint) string {
		if p := party.FindActive(ps, x); p != nil {
			return p.Name
		}
		return ""
	}
	for _, g := range b.Grants {
		if fp != (party.Fingerprint{}) && g.Keeper != fp && g.One != fp && g.Other != fp {
			continue
		}
		q := Request{One: name(g.One), Other: name(g.Other)}
		if peer, ok := g.PeerTo(b.Self); ok {
			if q = (Request{Keeper: name(g.Keeper), One: name(peer)}); q.Keeper == "" || q.One == "" {
				continue
			}
		} else if q.One == "" || q.Other == "" {
			continue
		}
		out = append(out, q)
	}
	return out, nil
}

// KeepHolds is the housekeeping of a session: it deletes what is held and ran out,
// and says again what a peer may have missed. It writes only when something is to be
// done.
//
// spec: SPO-Xmail-INV-020, SPO-Xmail-INV-022
func (n Service) KeepHolds(ctx context.Context) error {
	now, todo := n.Clock.Now(), false
	if err := n.Store.View(ctx, func(r ports.NamedReader) error {
		b, ps, changed, err := n.holdBook(r)
		if errors.Is(err, ports.ErrNotFound) {
			return nil // no identity: there is no mail
		}
		if err != nil {
			return err
		}
		held, err := appmail.Held(r)
		if err != nil {
			return err
		}
		todo = changed || slices.ContainsFunc(held, func(h mail.HeldItem) bool { return !h.Until.After(now) || !b.MayHold(h.From, h.To) })
		for _, p := range ps {
			if p.Active() && !todo {
				_, todo = b.ToSay(p.Fingerprint, now) // on this copy only
			}
		}
		return nil
	}); err != nil || !todo {
		return err
	}
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return err
	}
	defer local.Destroy()
	return n.Store.Update(ctx, func(w ports.NamedWriter) error {
		b, ps, _, err := n.holdBook(w)
		if err != nil {
			return err
		}
		return n.settleHolds(w, local, b, ps, now)
	})
}

// DropParty ends every grant of a party that is not trusted any more and deletes
// what is held from it or for it, in the transaction of that change.
//
// spec: SPO-Xmail-INV-022
func DropParty(w ports.NamedWriter, fp party.Fingerprint) error {
	b, err := appmail.HoldBook(w)
	if err != nil {
		return err
	}
	if b.Keep(b.Self, func(p party.Fingerprint) bool { return p != fp }) {
		if err := appmail.SaveHoldBook(w, b); err != nil {
			return err
		}
	}
	_, err = appmail.DropHeld(w, func(h mail.HeldItem) bool { return h.From == fp || h.To == fp })
	return err
}

// Allowed is a holder that this device's operator allowed for a peer. Ready:
// the holder says that it holds between the two.
type Allowed struct {
	Keeper, Peer party.Party
	Ready        bool
}

// Offered is a pair this device holds for. Missing names those of the two that
// have not agreed.
type Offered struct {
	One, Other party.Party
	Missing    []party.Party
}

// View is what `spo party hold list` shows.
type View struct {
	Allowed []Allowed
	Offered []Offered
	Held    []mail.HeldItem
}

// Holds reads the grants and what is held.
func (n Service) Holds(ctx context.Context) (v View, err error) {
	err = n.Store.View(ctx, func(r ports.NamedReader) error {
		b, ps, _, err := n.holdBook(r)
		if err != nil {
			return err
		}
		get := func(fp party.Fingerprint) party.Party {
			if p := party.FindActive(ps, fp); p != nil {
				return *p
			}
			return party.Party{Fingerprint: fp}
		}
		for _, g := range b.Grants {
			if peer, ok := g.PeerTo(b.Self); ok {
				v.Allowed = append(v.Allowed, Allowed{Keeper: get(g.Keeper), Peer: get(peer), Ready: b.MayGive(g.Keeper, peer)})
				continue
			}
			x := Offered{One: get(g.One), Other: get(g.Other)}
			for _, fp := range b.Missing(g.One, g.Other) {
				x.Missing = append(x.Missing, get(fp))
			}
			v.Offered = append(v.Offered, x)
		}
		held, err := appmail.Held(r)
		now := n.Clock.Now()
		v.Held = slices.DeleteFunc(held, func(h mail.HeldItem) bool { return !h.Until.After(now) || !b.MayHold(h.From, h.To) })
		return err
	})
	return v, err
}

// ---- giving and handing over -------------------------------------------------------

// HoldJobs lists what can be done now. online says who is connected; away says who
// has not been for long enough to be written to through a holder.
//
// spec: SPO-Xmail-IF-042
func (n Service) HoldJobs(ctx context.Context, online, away func(party.Fingerprint) bool) ([]mail.HoldJob, error) {
	var out []mail.HoldJob
	now := n.Clock.Now()
	err := n.Store.View(ctx, func(r ports.NamedReader) error {
		b, _, _, err := n.holdBook(r)
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		if err != nil || len(b.Grants) == 0 {
			return err
		}
		held, err := appmail.Held(r)
		if err != nil {
			return err
		}
		for _, h := range held {
			if online(h.To) && h.Until.After(now) && b.MayHold(h.From, h.To) {
				out = append(out, mail.HoldJob{Send: h.To, Party: h.From, Held: h})
			}
		}
		box, err := n.Read(r)
		if err != nil {
			return err
		}
		for _, it := range box.Items() {
			to, err := it.Recipient()
			if err != nil {
				return err
			}
			if !it.MayCarry(n.Unpadded, now) || !away(to) {
				continue
			}
			for _, g := range b.Grants {
				if peer, ok := g.PeerTo(b.Self); !ok || peer != to || !online(g.Keeper) || !b.MayGive(g.Keeper, to) {
					continue
				}
				if !it.AskHolder(g.Keeper, now) {
					continue
				}
				out = append(out, mail.HoldJob{Send: g.Keeper, Party: to, Give: true, Item: it})
			}
		}
		return nil
	})
	return out, err
}

// DoHold does one job with an acknowledged send (peerport.Link.Send). Everything it
// depends on is read again first. mail.ErrNotDue: there is nothing to do any more. Any
// other error leaves things as they were, so it is done again later.
//
// spec: SPO-Xmail-IF-042, SPO-Xmail-SEC-006, SPO-Xmail-SEC-007
func (n Service) DoHold(ctx context.Context, j mail.HoldJob, send func(ctx context.Context, to party.Fingerprint, envelope []byte) error) error {
	if n.Offline {
		return appmail.ErrOffline
	}
	if j.Give { // drops what must not leave this device at all (SPO-Xparty-INV-038)
		if err := n.Sweep(ctx); err != nil {
			return err
		}
		if !n.Unpadded {
			if err := n.padForHolders(ctx, j.Item.ID); err != nil {
				return err
			}
		}
	}
	var body party.Body
	var to party.Identity
	now := n.Clock.Now()
	if err := n.Store.View(ctx, func(r ports.NamedReader) error {
		b, ps, _, err := n.holdBook(r)
		if err != nil {
			return err
		}
		p := party.FindActive(ps, j.Send)
		if p == nil {
			return mail.ErrNotDue
		}
		to = p.Identity
		if j.Give {
			box, err := n.Read(r)
			if err != nil {
				return err
			}
			it, ok := box.Item(j.Item.ID)
			if !ok || !it.MayCarry(n.Unpadded, now) || it.To != appmail.HexFP(j.Party) || !b.MayGive(j.Send, j.Party) {
				return mail.ErrNotDue
			}
			env := it.Envelope
			if !n.Unpadded {
				env = it.Padded
			}
			body = party.HoldCarry{For: j.Party, Until: it.Expires, Envelope: env}
			return nil
		}
		held, err := appmail.Held(r)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(held, func(h mail.HeldItem) bool { return h.ID == j.Held.ID })
		if i < 0 || !held[i].Until.After(now) || held[i].To != j.Send || !b.MayHold(held[i].From, held[i].To) {
			return mail.ErrNotDue
		}
		env, err := appmail.HeldEnvelope(r, held[i].ID)
		body = party.HoldHandover{From: held[i].From, Envelope: env}
		return err
	}); err != nil {
		return err
	}
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return err
	}
	defer local.Destroy()
	env, _, err := local.Seal(to, body, now, now.Add(party.HoldWrapLifetime))
	if err != nil {
		return err
	}
	if j.Give && j.Item.Marked() {
		if err := n.Leave(ctx, j.Item.ID); err != nil {
			return err
		}
	}
	if err := send(ctx, j.Send, env); err != nil {
		return err
	}
	// The peer's device is done with it. Recorded even when the session is ending.
	return n.Store.Update(context.WithoutCancel(ctx), func(w ports.NamedWriter) error {
		if !j.Give {
			_, err := appmail.DropHeld(w, func(h mail.HeldItem) bool { return h.ID == j.Held.ID })
			return err
		}
		return n.Change(w, func(b *mail.Outbox) (bool, error) { return b.Given(j.Item.ID, j.Send, now), nil })
	})
}

// padForHolders makes the padded form of an item, once, and stores it with the item
// before a holder is given it: the holder's answer names it by its hash.
//
// spec: SPO-Xmail-SEC-021
func (n Service) padForHolders(ctx context.Context, id string) error {
	find := func(r ports.NamedReader, b *mail.Outbox) (it mail.OutItem, to *party.Party, err error) {
		it, ok := b.Item(id)
		if !ok || !it.MayCarry(n.Unpadded, n.Clock.Now()) {
			return it, nil, mail.ErrNotDue
		}
		fp, err := it.Recipient()
		if err != nil {
			return it, nil, err
		}
		_, ps, err := n.Lookup(r)
		if err != nil {
			return it, nil, err
		}
		if to = party.FindActive(ps, fp); to == nil {
			return it, nil, mail.ErrNotDue
		}
		return it, to, nil
	}
	done := false
	if err := n.Store.View(ctx, func(r ports.NamedReader) error {
		b, err := n.Read(r)
		if err != nil {
			return err
		}
		it, _, err := find(r, b)
		done = err == nil && len(it.Padded) > 0
		return err
	}); err != nil || done {
		return err
	}
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return err
	}
	defer local.Destroy()
	return n.Store.Update(ctx, func(w ports.NamedWriter) error {
		return n.Change(w, func(b *mail.Outbox) (bool, error) {
			it, to, err := find(w, b)
			if err != nil || len(it.Padded) > 0 {
				return false, err
			}
			if it.From != appmail.HexFP(local.Identity().Fingerprint()) {
				return false, mail.ErrNotDue // sealed by an identity that was replaced
			}
			padded, _, err := local.Seal(to.Identity, party.HoldPadded{Envelope: it.Envelope}, n.Clock.Now(), time.Unix(it.Expires, 0))
			if err != nil {
				return false, err
			}
			b.Pad(id, padded)
			return true, nil
		})
	})
}

// ---- what arrives ------------------------------------------------------------------

// onHoldTerms takes a peer's word on who holds what.
//
// spec: SPO-Xmail-IF-040
func (n Service) onHoldTerms(ctx context.Context, o partyport.OpenedEnvelope, m party.HoldTerms, now time.Time) error {
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return err
	}
	defer local.Destroy()
	return n.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := n.Once(w, o, now); err != nil {
			return err
		}
		b, ps, _, err := n.holdBook(w)
		if err != nil {
			return err
		}
		if !b.Hear(o.Sender().Fingerprint, m) {
			return nil // an older word that arrived late
		}
		return n.settleHolds(w, local, b, ps, now)
	})
}

// onHoldAnswer records a holder's word on an item. It counts only from a holder
// this device may give that item to, and it names the item by the hash of an
// envelope that only somebody who was given it knows.
//
// spec: SPO-Xmail-IF-043, SPO-Xmail-OUT-003
func (n Service) onHoldAnswer(ctx context.Context, o partyport.OpenedEnvelope, m party.HoldAnswer, now time.Time) (effect string, err error) {
	from := o.Sender().Fingerprint
	effect = "hold-answer"
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := n.Once(w, o, now); err != nil {
			return err
		}
		b, _, _, err := n.holdBook(w)
		if err != nil {
			return err
		}
		return n.Change(w, func(x *mail.Outbox) (changed bool, err error) {
			effect, changed, err = x.HolderSaid(from, m.Hash, m.Held, func(to party.Fingerprint) bool { return b.MayGive(from, to) }, now)
			return changed, err
		})
	})
	return effect, err
}

// onHoldReceipt makes an item delivered: the recipient's device signed that it is
// done with it. It corrects an item that expired or was withdrawn meanwhile.
//
// spec: SPO-Xmail-IF-043, SPO-Xmail-OUT-003
func (n Service) onHoldReceipt(ctx context.Context, o partyport.OpenedEnvelope, m party.HoldReceipt, now time.Time) (itemType string, err error) {
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := n.Once(w, o, now); err != nil {
			return err
		}
		return n.Change(w, func(b *mail.Outbox) (changed bool, _ error) {
			itemType, changed = b.Receipt(appmail.HexID(m.Message), o.Sender().Fingerprint, o.Created(), now)
			return changed, nil
		})
	})
	return itemType, err
}

// ErrHoldByFile: the messages that wrap a held envelope go over the peer link only.
var ErrHoldByFile = errors.New("mail for a holder, or from one, is taken over the peer link only")

// Inside handles the envelope that a holder brought, as one that came from its sender
// over a network. broughtBy goes into what is recorded of a refusal.
type Inside func(ctx context.Context, broughtBy party.Fingerprint, rcv envelopeport.Received) (appmail.Handled, error)

// Take is the effect of an admitted message about the holding.
func (n Service) Take(ctx context.Context, o partyport.OpenedEnvelope, body party.Body, now time.Time) (h appmail.Handled, err error) {
	h = appmail.Handled{Type: o.Type(), Sender: o.Sender().Fingerprint, HasSender: true}
	switch m := body.(type) {
	case party.HoldTerms:
		h.Effect = "hold-terms"
		err = n.onHoldTerms(ctx, o, m, now)
	case party.HoldAnswer:
		h.Effect, err = n.onHoldAnswer(ctx, o, m, now)
	case party.HoldReceipt:
		h.Effect, h.Request = "hold-receipt", m.Message
		h.Reason, err = n.onHoldReceipt(ctx, o, m, now)
	default:
		err = fmt.Errorf("a %s is not about the holding", o.Type())
	}
	return h, err
}

// TakeWrapped takes a HoldCarry or a HoldHandover.
//
// spec: SPO-Xmail-IF-041
func (n Service) TakeWrapped(ctx context.Context, local partyport.LocalIdentity, rcv envelopeport.Received, now time.Time, inside Inside) (appmail.Handled, error) {
	var o partyport.OpenedEnvelope
	var body party.Body
	err := n.Store.View(ctx, func(r ports.NamedReader) error {
		lookup, _, err := n.Lookup(r)
		if err != nil {
			return err
		}
		if o, err = local.Open(rcv.Envelope, lookup, now); err != nil {
			return err
		}
		body, err = o.Admit(func(id party.MessageID) (bool, error) { return n.Replay.Seen(r, id, now) },
			func(sender party.Party, t party.Type, _ party.Body) error {
				if rcv.Via() != envelopeport.ViaNetwork {
					return ErrHoldByFile
				}
				return party.Authorise(sender, t, party.Concern{})
			})
		return err
	})
	if err != nil {
		if local.IsRefusal(err) {
			return n.RefusalEvent(ctx, local, err, rcv.Via())
		}
		return appmail.Handled{}, err
	}
	var h appmail.Handled
	switch m := body.(type) {
	case party.HoldCarry:
		h, err = n.onHoldCarry(ctx, local, o, m, now)
	case party.HoldHandover:
		h, err = n.onHoldHandover(ctx, local, rcv, o, m, now, inside)
	default:
		err = fmt.Errorf("a %s wraps nothing", o.Type())
	}
	var rf *appmail.Refusal
	if errors.As(err, &rf) {
		return n.Refuse(ctx, o, rf.Err, now)
	}
	return h, err
}

// onHoldCarry keeps an envelope for another party, if all three operators agreed
// and there is room, and answers which.
//
// spec: SPO-Xmail-IF-041, SPO-Xmail-SEC-006, SPO-Xmail-INV-020, SPO-Xmail-INV-021
func (n Service) onHoldCarry(ctx context.Context, local partyport.LocalIdentity, o partyport.OpenedEnvelope, m party.HoldCarry, now time.Time) (appmail.Handled, error) {
	from := o.Sender()
	h := appmail.Handled{Type: o.Type(), Sender: from.Fingerprint, HasSender: true, Effect: "holding", About: m.For}
	hash := sha256.Sum256(m.Envelope)
	key := sha256.Sum256(slices.Concat(from.Fingerprint[:], m.For[:], hash[:]))
	err := n.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := n.Once(w, o, now); err != nil {
			return err
		}
		b, _, _, err := n.holdBook(w)
		if err != nil {
			return err
		}
		if !b.MayHold(from.Fingerprint, m.For) {
			return appmail.Refused(mail.ErrHoldNotAllowed)
		}
		if _, err := appmail.DropHeld(w, func(x mail.HeldItem) bool { return !x.Until.After(now) }); err != nil {
			return err
		}
		held, err := appmail.Held(w)
		if err != nil {
			return err
		}
		item := mail.HeldItem{ID: "h" + hex.EncodeToString(key[:16]), Hash: hash, From: from.Fingerprint, To: m.For, Size: len(m.Envelope), Until: time.Unix(m.Until, 0).UTC()}
		if !slices.ContainsFunc(held, func(x mail.HeldItem) bool { return x.ID == item.ID }) {
			switch item, err = mail.Hold(held, item, b.Recipients(from.Fingerprint), now); {
			case errors.Is(err, mail.ErrHoldFull):
				h.Effect = "hold-no-room"
			case err != nil:
				return appmail.Refused(err)
			default:
				if err := appmail.PutHeld(w, held, item, m.Envelope); err != nil {
					return err
				}
			}
		}
		return n.queueHoldWord(w, local, from, party.HoldAnswer{Hash: hash, Held: h.Effect == "holding"}, hex.EncodeToString(hash[:]), mail.HoldAnswerTTL, now)
	})
	return h, err
}

// queueHoldWord queues an answer or a receipt, in place of one about the same thing
// that still waits.
//
// spec: SPO-Xmail-INV-024
func (n Service) queueHoldWord(w ports.NamedWriter, local partyport.LocalIdentity, to party.Party, body party.Body, about string, ttl time.Duration, now time.Time) error {
	room := false
	if err := n.Change(w, func(b *mail.Outbox) (bool, error) {
		room = b.RoomForHoldWord(body.Type(), to.Fingerprint, about, now)
		return room, nil
	}); err != nil || !room {
		return err
	}
	env, id, err := local.Seal(to.Identity, body, now, now.Add(ttl))
	if err != nil {
		return err
	}
	return n.Queue(w, now, local.Identity().Fingerprint(),
		mail.OutItem{ID: appmail.HexID(id), To: appmail.HexFP(to.Fingerprint), Type: string(body.Type()), Expires: now.Add(ttl).Unix(), Envelope: env, About: about})
}

// onHoldHandover takes an envelope out of a holder's hand. What is inside goes
// through the same desk as if its sender had handed it over, as something that came
// over a network. When this device is done with it, its sender gets a receipt; a
// repeat gets one again, because the first may have been lost.
//
// spec: SPO-Xmail-IF-041, SPO-Xmail-IF-043, SPO-Xmail-SEC-006, SPO-Xmail-SEC-007, SPO-Xmail-SEC-021
func (n Service) onHoldHandover(ctx context.Context, local partyport.LocalIdentity, rcv envelopeport.Received, o partyport.OpenedEnvelope, m party.HoldHandover, now time.Time, inside Inside) (appmail.Handled, error) {
	holder := o.Sender().Fingerprint
	var in partyport.OpenedEnvelope
	if err := n.Store.View(ctx, func(r ports.NamedReader) error {
		b, _, _, err := n.holdBook(r)
		if err != nil {
			return err
		}
		if !b.MayTake(holder, m.From) {
			return appmail.Refused(mail.ErrHolderNotAllowed)
		}
		lookup, _, err := n.Lookup(r)
		if err != nil {
			return err
		}
		open := func() error {
			if in, err = local.Open(m.Envelope, lookup, now); err != nil {
				if local.IsRefusal(err) {
					return appmail.Refused(fmt.Errorf("what it held is refused: %w", err))
				}
				return err
			}
			if in.Sender().Fingerprint != m.From {
				return appmail.Refused(errors.New("what it held is from another party than it says"))
			}
			return nil
		}
		if err := open(); err != nil {
			return err
		}
		if in.Type() == party.TypeHoldPadded {
			// The filling comes off first, and every check is of what was in it. It
			// needs no entry in the replay log: the envelope inside has its own.
			body, err := in.Admit(func(party.MessageID) (bool, error) { return false, nil },
				func(sender party.Party, t party.Type, _ party.Body) error {
					return party.Authorise(sender, t, party.Concern{})
				})
			if err != nil {
				if local.IsRefusal(err) {
					return appmail.Refused(fmt.Errorf("what it held is refused: %w", err))
				}
				return err
			}
			m.Envelope = body.(party.HoldPadded).Envelope
			if err := open(); err != nil {
				return err
			}
		}
		if !mail.CanCarry(in.Type()) {
			return appmail.Refused(fmt.Errorf("%w: a %s is not taken from a holder", party.ErrNotAuthorised, in.Type()))
		}
		return nil
	}); err != nil {
		return appmail.Handled{}, err
	}
	rcv.Envelope = m.Envelope // what is inside came the way its wrapper did: over a network
	h, err := inside(ctx, holder, rcv)
	if err != nil {
		return h, err
	}
	h.Keeper = holder
	if h.Later {
		return h, nil // not acknowledged: the holder keeps it
	}
	// The effect is committed. If this fails, the holder hands it over again and it
	// is a repeat.
	return h, n.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := n.Once(w, o, now); err != nil {
			var rf *appmail.Refusal
			if !errors.As(err, &rf) {
				return err
			}
			// A full or a repeated entry harms nothing here: the envelope inside has
			// its own.
		}
		if in.Type() == party.TypeHoldReceipt {
			return nil
		}
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		to := party.FindActive(ps, m.From)
		if to == nil {
			return nil // revoked meanwhile
		}
		return n.queueHoldWord(w, local, *to, party.HoldReceipt{Message: in.ID()}, appmail.HexID(in.ID()), mail.HoldReceiptTTL, now)
	})
}
