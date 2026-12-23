package multisig

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/freshproof"
	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// The part of the Mail context that shares a transaction with the collections
// and the requests (ADR 0016 decision 3; spec/extensions/Xmail.md): what is
// accepted enters the inbox with its replay entry, what is sent leaves the outbox
// only when the recipient's device acknowledged it, and one desk takes every
// envelope whatever role of this device it is for.

// accept is Intake.Accept.
func (n Node) accept(w ports.NamedWriter, o partyport.OpenedEnvelope, now time.Time, detail string) error {
	return n.intake().Accept(w, o, now, detail)
}

// detailOf is the inbox's line for a signing request.
func detailOf(h Handled) string {
	if h.Effect == "refused" {
		return "refused: " + h.Reason
	}
	if h.Effect == "stored-unchecked" {
		return "asks for your signature: arrived, not yet checked, because your chain provider gave no answer (" + h.Reason + "). It is kept and checked again"
	}
	return "asks for your signature: nothing is signed until you approve it"
}

// refuse is Intake.Refuse.
func (n Node) refuse(ctx context.Context, o partyport.OpenedEnvelope, why error, now time.Time) (Handled, error) {
	return n.intake().Refuse(ctx, o, why, now)
}

// isCommon reports a message that means the same whatever role this device has,
// and that needs no chain time.
func isCommon(b party.Body) bool {
	switch b.(type) {
	case party.ProofChallenge, party.ProofAnswer, party.RotationAnnouncement, party.Note, party.WalletBinding, party.WalletRevoke, party.DeviceRevoke, party.ProofRenewal,
		party.HoldTerms, party.HoldAnswer, party.HoldReceipt:
		return true
	}
	return false
}

// handleCommon is the effect of those messages, for an admitted envelope.
func (n Node) handleCommon(ctx context.Context, o partyport.OpenedEnvelope, body party.Body, via envelopeport.TransportKind, now time.Time) (Handled, error) {
	var h Handled
	var err error
	switch m := body.(type) {
	case party.RotationAnnouncement:
		err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
			var err error
			h, err = n.rotation().Take(w, o, m, via, now)
			return err
		})
	case party.Note:
		h = Handled{Type: o.Type(), Sender: o.Sender().Fingerprint, HasSender: true, Effect: "note", Text: m.Text}
		err = n.Store.Update(ctx, func(w ports.NamedWriter) error { return n.intake().AcceptText(w, o, now, "", m.Text) })
	case party.HoldTerms, party.HoldAnswer, party.HoldReceipt:
		h, err = n.holding().Take(ctx, o, body, now)
	default:
		h, err = n.proofs().Take(ctx, o, body, via, now)
	}
	var rf *appmail.Refusal
	if errors.As(err, &rf) {
		return n.refuse(ctx, o, rf.Err, now)
	}
	if err != nil {
		return Handled{}, err
	}
	return h, nil
}

// handleOwn takes an envelope of a common message by itself, for a caller that is
// neither a coordinator nor a signer at the moment: SPO-Xparty-PRE-002, then the
// effect.
func (n Node) handleOwn(ctx context.Context, local partyport.LocalIdentity, rcv envelopeport.Received, now time.Time) (Handled, error) {
	var o partyport.OpenedEnvelope
	var body party.Body
	err := n.Store.View(ctx, func(r ports.NamedReader) error {
		lookup, _, err := n.loadParties(r)
		if err != nil {
			return err
		}
		if o, err = local.Open(rcv.Envelope, lookup, now); err != nil {
			return err
		}
		body, err = o.Admit(func(id party.MessageID) (bool, error) { return n.Replay.Seen(r, id, now) },
			func(sender party.Party, t party.Type, b party.Body) error {
				if m, ok := b.(party.RotationAnnouncement); ok {
					return n.rotation().Authorise(now, sender, m)
				}
				if !isCommon(b) {
					return fmt.Errorf("%w: a %s is not taken here", party.ErrNotAuthorised, t)
				}
				return party.Authorise(sender, t, party.Concern{})
			})
		return err
	})
	if err != nil {
		if local.IsRefusal(err) {
			return n.refusalEvent(ctx, local, err, rcv.Via())
		}
		return Handled{}, err
	}
	return n.handleCommon(ctx, o, body, rcv.Via(), now)
}

// Desk takes every envelope of a session, whatever role of this device it is
// for: the session does not know in advance whether a peer writes to it as a
// coordinator or as a signer.
type Desk struct {
	Coordinator Coordinator
	// Signer is this device as a signer; nil when it cannot be one now, and
	// NoSigner says why. A signing request is then not taken, and its sender's
	// device keeps it.
	Signer   *Signer
	NoSigner error
}

// ErrNotNow: this device cannot take that kind of message at the moment.
var ErrNotNow = errors.New("this device cannot take it now, and the sender's device keeps it")

// Handle runs the handler that the envelope's type belongs to. The type is read
// from an envelope whose signature verified; the handler opens it again and makes
// every check of its own.
//
// spec: SPO-Xmail-IF-003, SPO-Xmail-SEC-002
func (d Desk) Handle(ctx context.Context, rcv envelopeport.Received) (h Handled, err error) {
	n := d.Coordinator.Node
	if n.Offline && !rcv.Via().IsFile() {
		return Handled{}, ErrOffline
	}
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return Handled{}, err
	}
	defer local.Destroy()
	now := n.Clock.Now()
	var t party.Type
	var id party.MessageID
	defer func() { h.Message = id }()
	err = n.Store.View(ctx, func(r ports.NamedReader) error {
		lookup, _, err := n.loadParties(r)
		if err != nil {
			return err
		}
		o, err := local.Open(rcv.Envelope, lookup, now)
		if err != nil {
			return err
		}
		t, id = o.Type(), o.ID()
		return nil
	})
	if err != nil {
		if local.IsRefusal(err) {
			return n.refusalEvent(ctx, local, err, rcv.Via())
		}
		return Handled{}, err
	}
	switch t {
	case party.TypeSigningResponse, party.TypeSigningRefusal, party.TypeHello:
		return d.Coordinator.Handle(ctx, rcv)
	case party.TypeSigningRequest, party.TypeCollectionClosed, party.TypeInvite:
		if d.Signer == nil {
			return Handled{}, fmt.Errorf("%w (a %s): %v", ErrNotNow, t, d.NoSigner)
		}
		return d.Signer.Handle(ctx, rcv)
	case party.TypeHoldCarry, party.TypeHoldHandover:
		h, err = n.holding().TakeWrapped(ctx, local, rcv, now, d.inside)
		if h.Keeper != (party.Fingerprint{}) {
			id = h.Message // what the operator reads about is the message inside
		}
		return h, err
	}
	return n.handleOwn(ctx, local, rcv, now)
}

// inside handles what a holder brought: every check is made as if its sender had handed
// it over, and a refusal names the holder.
//
// spec: SPO-Xmail-SEC-007
func (d Desk) inside(ctx context.Context, broughtBy party.Fingerprint, rcv envelopeport.Received) (Handled, error) {
	d.Coordinator.broughtBy = broughtBy
	if d.Signer != nil {
		s := *d.Signer
		s.broughtBy = broughtBy
		d.Signer = &s
	}
	return d.Handle(ctx, rcv)
}

// ---- writing to a peer ----------------------------------------------------------

// QueueMail seals body to each of the named parties and queues it for ttl, in one
// transaction: a note, a wallet binding or a revoke of one. Every other message
// has its own use case. A binding that ends later than the one a party asked to
// have renewed settles that party's question. It returns the items in the order of
// the names.
//
// spec: SPO-Xmail-IF-001, SPO-Xmail-IF-010, SPO-Xmail-IF-011, SPO-Xmail-IF-061, SPO-Xmail-IF-062, SPO-Xmail-INV-001
func (n Node) QueueMail(ctx context.Context, names []string, body party.Body, ttl time.Duration) ([]OutItem, error) {
	switch body.(type) {
	case party.Note, party.WalletBinding, party.WalletRevoke, party.DeviceRevoke:
	default:
		return nil, fmt.Errorf("a %s is not sent this way", body.Type())
	}
	if err := body.Validate(); err != nil {
		return nil, err
	}
	if err := mail.CheckTTL(body.Type(), ttl); err != nil {
		return nil, err
	}
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return nil, err
	}
	defer local.Destroy()
	now := n.Clock.Now()
	exp := now.Add(ttl)
	var items []OutItem
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		items = nil
		_, ps, err := n.loadParties(w)
		if err != nil {
			return err
		}
		for _, name := range names {
			p, err := appmail.ActiveNamed(ps, name)
			if errors.Is(err, ports.ErrNotFound) {
				return fmt.Errorf("no enrolled party is named %q: %w", name, err)
			}
			if err != nil {
				return err
			}
			env, id, err := local.Seal(p.Identity, body, now, exp)
			if err != nil {
				return err
			}
			it := OutItem{ID: hexMsg(id), To: hexFP(p.Fingerprint), Type: string(body.Type()), Expires: exp.Unix(), Envelope: env}
			if n, ok := body.(party.Note); ok {
				it.Text = n.Text
			}
			items = append(items, it)
			ev := eventOf(now, "mail-queued", "", 0, [32]byte{})
			ev.Peer, ev.Detail = p.Fingerprint.String(), string(body.Type())+" "+hexMsg(id)
			if err := appendEvent(w, ev); err != nil {
				return err
			}
			if b, ok := body.(party.WalletBinding); ok {
				if err := freshproof.SettleRenewal(w, ps, p.Fingerprint, b, now); err != nil {
					return err
				}
			}
		}
		return n.enqueue(w, now, local.Identity().Fingerprint(), items...)
	})
	return items, err
}
