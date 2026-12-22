package multisig

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The part of the Mail context that shares a transaction with the collections
// and the requests (ADR 0016 decision 3; spec/extensions/Xmail.md): what is
// accepted enters the inbox with its replay entry, what is sent leaves the outbox
// only when the recipient's device acknowledged it, and one desk takes every
// envelope whatever role of this device it is for.

// accept records that an envelope was taken: its id in the replay log and, in the
// same transaction, one entry in the inbox. A repeat is refused by the replay log,
// so it makes no second entry. A replay log that refuses is a *refusal; any other
// error is a failure of the store.
//
// spec: SPO-Xmail-INV-005
func (n Node) accept(w ports.NamedWriter, o ports.OpenedEnvelope, now time.Time, detail string) error {
	return n.acceptText(w, o, now, detail, "")
}

func (n Node) acceptText(w ports.NamedWriter, o ports.OpenedEnvelope, now time.Time, detail, text string) error {
	from := o.Sender().Fingerprint
	if err := n.Replay.Record(w, from, o.ID(), o.Expires(), now); err != nil {
		if errors.Is(err, ports.ErrReplay) || errors.Is(err, ports.ErrReplayFull) {
			return &refusal{err}
		}
		return err
	}
	return appmail.Add(w, mail.Entry{ID: o.ID(), From: from, Type: o.Type(), SentAt: o.Created(), ReceivedAt: now, Detail: detail, Text: text})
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

// refuse records the refusal of an authenticated sender's message, coalesced
// per sender and reason (SPO-Xparty-INV-023), and returns the Handled for it.
func (n Node) refuse(ctx context.Context, o ports.OpenedEnvelope, why error, now time.Time) (Handled, error) {
	ev := eventOf(now, "message-refused", "", 0, [32]byte{})
	ev.Peer, ev.Reason, ev.Detail = o.Sender().Fingerprint.String(), why.Error(), string(o.Type())
	if err := n.refused(ctx, ev, why); err != nil {
		return Handled{}, err
	}
	return Handled{Type: o.Type(), Sender: o.Sender().Fingerprint, HasSender: true, Refused: true, Reason: why.Error(), Later: notNow(why), Repeat: errors.Is(why, ports.ErrReplay)}, nil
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
func (n Node) handleCommon(ctx context.Context, o ports.OpenedEnvelope, body party.Body, via ports.TransportKind, now time.Time) (Handled, error) {
	h := Handled{Type: o.Type(), Sender: o.Sender().Fingerprint, HasSender: true}
	var err error
	switch m := body.(type) {
	case party.ProofChallenge:
		h.Effect = "proof-asked"
		err = n.onProofChallenge(ctx, o, m, via, now)
	case party.ProofAnswer:
		h.Effect, err = n.onProofAnswer(ctx, o, m, now)
	case party.RotationAnnouncement:
		err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
			var err error
			h, err = n.onRotation(w, o, m, via, now)
			return err
		})
	case party.Note:
		h.Effect, h.Text = "note", m.Text
		err = n.Store.Update(ctx, func(w ports.NamedWriter) error { return n.acceptText(w, o, now, "", m.Text) })
	case party.WalletBinding:
		h.Effect, err = n.onWalletBinding(ctx, o, m, now)
	case party.WalletRevoke:
		h.Effect, h.Reason, err = n.onWalletRevoke(ctx, o, m, now)
	case party.DeviceRevoke:
		h.Effect, h.Reason, err = n.onDeviceRevoke(ctx, o, m, now)
	case party.ProofRenewal:
		h.Effect, err = n.onProofRenewal(ctx, o, m, now)
	case party.HoldTerms:
		h.Effect = "hold-terms"
		err = n.onHoldTerms(ctx, o, m, now)
	case party.HoldAnswer:
		h.Effect, err = n.onHoldAnswer(ctx, o, m, now)
	case party.HoldReceipt:
		h.Effect, h.Request = "hold-receipt", m.Message
		h.Reason, err = n.onHoldReceipt(ctx, o, m, now)
	}
	var rf *refusal
	if errors.As(err, &rf) {
		return n.refuse(ctx, o, rf.err, now)
	}
	if err != nil {
		return Handled{}, err
	}
	return h, nil
}

// handleOwn takes an envelope of a common message by itself, for a caller that is
// neither a coordinator nor a signer at the moment: SPO-Xparty-PRE-002, then the
// effect.
func (n Node) handleOwn(ctx context.Context, local ports.LocalIdentity, rcv ports.Received, now time.Time) (Handled, error) {
	var o ports.OpenedEnvelope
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
					return n.authoriseRotation(now, sender, m)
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
func (d Desk) Handle(ctx context.Context, rcv ports.Received) (h Handled, err error) {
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
		h, err = d.handleWrapped(ctx, local, rcv, now)
		if h.Keeper != (party.Fingerprint{}) {
			id = h.Message // what the operator reads about is the message inside
		}
		return h, err
	}
	return n.handleOwn(ctx, local, rcv, now)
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
			p, err := activeParty(ps, name)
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
				if err := settleRenewal(w, ps, p.Fingerprint, b, now); err != nil {
					return err
				}
			}
		}
		return n.enqueue(w, now, local.Identity().Fingerprint(), items...)
	})
	return items, err
}

// ---- the outbox over the peer link ----------------------------------------------

// All lists every item of the outbox: what waits and what is done and still kept.
func (o Outbox) All(ctx context.Context) ([]OutItem, error) {
	if err := o.sweep(ctx); err != nil {
		return nil, err
	}
	var out []OutItem
	err := o.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		out, err = readOutbox(r)
		return err
	})
	return out, err
}

// Look is All for a live view: it reads only. What All would drop or mark
// (an item whose recipient was revoked, one whose time ran out) it leaves as it
// is, for the next command or the running session to settle.
func (o Outbox) Look(ctx context.Context) ([]OutItem, error) {
	var out []OutItem
	err := o.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		out, err = readOutbox(r)
		return err
	})
	return out, err
}

// Due lists, in the order they were queued, the items the peer link may carry: they
// wait, their time has not run out, and the cold-key rule does not keep them for a
// file. What an older transport only wrote to a connection was never
// acknowledged, so it is due if it still waits for its answer.
//
// spec: SPO-Xmail-INV-003, SPO-Xmail-SEC-001
func (o Outbox) Due(ctx context.Context) ([]OutItem, error) {
	items, err := o.Pending(ctx)
	return slices.DeleteFunc(items, func(it OutItem) bool { return it.ColdKey || len(it.Envelope) == 0 }), err
}

// ErrNotDue: the item is not to be sent any more: it was delivered, it ran out,
// its recipient was revoked, or it must go by file.
var ErrNotDue = errors.New("the item is not waiting for the peer link any more")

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
	i := slices.IndexFunc(due, func(it OutItem) bool { return it.ID == id })
	if i < 0 {
		return ErrNotDue
	}
	to, err := fpOfHex(due[i].To)
	if err != nil {
		return err
	}
	serr := send(ctx, to, due[i].Envelope)
	if serr != nil && !noAck(serr) {
		return serr
	}
	now := o.Clock.Now()
	var local ports.LocalIdentity
	if serr == nil && party.Type(due[i].Type) == party.TypeSigningRequest {
		if local, err = o.Kit.Local(context.WithoutCancel(ctx)); err != nil {
			return err
		}
		defer local.Destroy()
	}
	// The outcome is recorded even when the session is ending: what was
	// acknowledged must not be shown as waiting.
	err = o.Store.Update(context.WithoutCancel(ctx), func(w ports.NamedWriter) error {
		all, err := readOutbox(w)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(it OutItem) bool { return it.ID == id })
		if i < 0 {
			return nil // dropped meanwhile: its recipient was revoked or rotated
		}
		it := &all[i]
		if serr != nil {
			it.LastTry = now.Unix()
			it.Tries++
			return writeJSON(w, outboxRef, all)
		}
		it.Sent, it.Delivered, it.Expired, it.Refused, it.AckedAt = true, true, false, nil, now.Unix()
		done := *it
		ev := eventOf(now, "outbox-item-delivered", it.Collection, it.Slot, [32]byte{})
		ev.Peer, ev.Detail = it.To, it.Type+" "+it.ID
		if err := appendEvent(w, ev); err != nil {
			return err
		}
		if all, err = tidy(w, all, now); err != nil {
			return err
		}
		if err := writeJSON(w, outboxRef, all); err != nil {
			return err
		}
		return o.withdrawnOnTheWay(w, local, done, now)
	})
	return errors.Join(serr, err)
}

// Again makes the one item whose id starts with prefix wait again: something that
// was written to a file, or that an older transport sent without an
// acknowledgement.
func (o Outbox) Again(ctx context.Context, prefix string) (OutItem, error) {
	var out OutItem
	now := o.Clock.Now()
	err := o.Store.Update(ctx, func(w ports.NamedWriter) error {
		all, err := readOutbox(w)
		if err != nil {
			return err
		}
		at, err := findItem(all, prefix)
		if err != nil {
			return err
		}
		it := &all[at]
		switch s := it.State(now); {
		case s == mail.Waiting:
			it.Refused = nil
		case (s != mail.Written && s != mail.Sent) || it.Expires < now.Unix() || len(it.Envelope) == 0:
			return fmt.Errorf("that item is %s: it cannot be sent again", s)
		default:
			it.reset()
		}
		out = *it
		return writeJSON(w, outboxRef, all)
	})
	return out, err
}

// ---- a newer wallet proof, and a revoke of one ------------------------------------

type storedOffer struct {
	Statement  []byte `json:"statement"`
	Key        []byte `json:"key"`
	Wallet     string `json:"wallet"`
	From       int64  `json:"from"`
	Until      int64  `json:"until"`
	ReceivedAt int64  `json:"receivedAt"`
}

func walletOfHex(s string) (k party.WalletKey, ok bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return k, false
	}
	copy(k[:], b)
	return k, true
}

// walletKey is the one wallet key of a stored fresh proof, when it is of a key.
func (s storedProof) walletKey() (party.WalletKey, bool) {
	if s.Script {
		return party.WalletKey{}, false
	}
	return walletOfHex(s.Wallet)
}

// onWalletBinding stores a verified offer for the operator. The recorded wallet
// proof does not change: the operator confirms the fingerprint again, as at
// enrolment (SPO-Xparty-PR-007).
//
// spec: SPO-Xmail-IF-010, SPO-Xmail-SEC-003
func (n Node) onWalletBinding(ctx context.Context, o ports.OpenedEnvelope, m party.WalletBinding, now time.Time) (string, error) {
	if n.Proofs.Binding == nil {
		return "", &refusal{ErrNoProofKit}
	}
	from := o.Sender().Fingerprint
	var before []party.Party
	if err := n.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		_, before, err = n.loadParties(r)
		return err
	}); err != nil {
		return "", err
	}
	next, err := n.Proofs.Binding(ctx, m.Statement, m.Key, from, before, now)
	if err != nil {
		return "", &refusal{fmt.Errorf("the offered wallet proof does not hold: %w", err)}
	}
	effect := "proof-offered"
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.loadParties(w)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(ps, func(p party.Party) bool { return p.Fingerprint == from && p.Active() })
		if i < 0 {
			return &refusal{party.ErrNotAuthorised}
		}
		rv, err := parties.ReadRevokes(w)
		if err != nil {
			return err
		}
		same, err := parties.OfferedProof(rv, ps[i].Proof, next)
		if err != nil {
			return &refusal{err}
		}
		if same {
			effect = "proof-known"
			return n.accept(w, o, now, "the wallet proof you have already")
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		st.Offered[hexFP(from)] = storedOffer{Statement: m.Statement, Key: m.Key, Wallet: hex.EncodeToString(next.WalletKey[:]),
			From: next.From, Until: next.Until, ReceivedAt: now.Unix()}
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		if err := n.accept(w, o, now, "a newer wallet proof: nothing changes until you accept it"); err != nil {
			return err
		}
		ev := eventOf(now, "proof-offered", "", 0, [32]byte{})
		ev.Peer, ev.Detail = from.String(), fmt.Sprintf("wallet key=%x until=%d; nothing changes until you accept it", next.WalletKey[:], next.Until)
		return appendEvent(w, ev)
	})
	return effect, err
}

// onWalletRevoke records a revoke that a wallet key signed. It takes effect on
// arrival: it only takes a label away, and the wallet's signature is the
// authority, not the sender's.
//
// spec: SPO-Xmail-IF-011, SPO-Xmail-SEC-003
func (n Node) onWalletRevoke(ctx context.Context, o ports.OpenedEnvelope, m party.WalletRevoke, now time.Time) (effect, detail string, err error) {
	vr, err := parties.VerifyWalletRevoke(m.Statement, m.Key, now)
	if err != nil {
		return "", "", &refusal{fmt.Errorf("the revoke does not hold: %w", err)}
	}
	k := party.WalletKey(vr.Key())
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.loadParties(w)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		names, err := parties.RecordRevoke(w, ps, vr, func(k party.WalletKey) bool {
			for _, x := range st.Offered {
				if w, ok := walletOfHex(x.Wallet); ok && w == k {
					return true
				}
			}
			for _, x := range st.Accepted {
				if w, ok := x.walletKey(); ok && w == k {
					return true
				}
			}
			return false
		}, now)
		if errors.Is(err, parties.ErrRevokeUnknown) {
			return &refusal{err}
		}
		if err != nil {
			return err
		}
		rv, err := parties.ReadRevokes(w)
		if err != nil {
			return err
		}
		if err := st.dropWithdrawn(rv); err != nil {
			return err
		}
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		effect, detail = "proof-revoke-noted", "no recorded wallet proof ended by it"
		if len(names) > 0 {
			effect, detail = "proof-revoked", "ends the wallet proof of "+strings.Join(names, ", ")
		}
		if err := n.accept(w, o, now, detail); err != nil {
			return err
		}
		ev := eventOf(now, effect, "", 0, [32]byte{})
		ev.Peer, ev.Detail = o.Sender().Fingerprint.String(), fmt.Sprintf("wallet key=%x not-before=%d; %s", k[:], vr.Revoke().NotBefore, detail)
		return appendEvent(w, ev)
	})
	return effect, detail, err
}

// dropWithdrawn drops the offers that a revoke covers.
func (st *proofState) dropWithdrawn(rv parties.WalletRevokes) error {
	for fp, x := range st.Offered {
		dev, err := fpOfHex(fp)
		if err != nil {
			return err
		}
		if k, ok := walletOfHex(x.Wallet); ok && rv.Check(party.WalletProof{WalletKey: k, Device: dev, From: x.From, Until: x.Until}) != nil {
			delete(st.Offered, fp)
		}
	}
	return nil
}

// onDeviceRevoke records that a device withdrew the wallet proofs made for it. The
// device can only speak for itself: the signature is checked under the enrolled
// keys of the envelope's sender. Like a wallet's revoke it takes effect on arrival.
//
// spec: SPO-Xmail-IF-061, SPO-Xmail-SEC-003
func (n Node) onDeviceRevoke(ctx context.Context, o ports.OpenedEnvelope, m party.DeviceRevoke, now time.Time) (effect, detail string, err error) {
	id := o.Sender().Identity
	vr, err := walletproof.VerifyDeviceRevoke(id.Ed25519, id.X25519, m.NotBefore, m.Signature, now.Unix(), walletproof.DefaultPolicy())
	if err != nil {
		return "", "", &refusal{fmt.Errorf("the revoke does not hold: %w", err)}
	}
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.loadParties(w)
		if err != nil {
			return err
		}
		names, err := parties.RecordDeviceRevoke(w, ps, vr, now)
		if err != nil {
			return err
		}
		rv, err := parties.ReadRevokes(w)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		if err := st.dropWithdrawn(rv); err != nil {
			return err
		}
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		effect, detail = "proof-revoke-noted", "no recorded wallet proof ended by it"
		if len(names) > 0 {
			effect, detail = "proof-revoked", "the device itself ends its wallet proof: "+strings.Join(names, ", ")
		}
		if err := n.accept(w, o, now, detail); err != nil {
			return err
		}
		ev := eventOf(now, effect, "", 0, [32]byte{})
		ev.Peer, ev.Detail = o.Sender().Fingerprint.String(), fmt.Sprintf("by the device's own key, not-before=%d; %s", vr.NotBefore(), detail)
		return appendEvent(w, ev)
	})
	return effect, detail, err
}

// ---- asking for a newer wallet proof --------------------------------------------

// renewalTTL is how long a question for a newer wallet proof stands, on both sides.
const renewalTTL = mail.DefaultTTL

// storedRenewal is a question for a newer standing proof: when it was asked or
// arrived, and the end of the proof that the asking side has (0: none).
type storedRenewal struct {
	At    int64 `json:"at"`
	Until int64 `json:"until,omitempty"`
}

// AskRenewal asks each named party for a newer wallet proof of its device, in
// place of an earlier question that still waits in the outbox. Nothing is stored
// about the party but that it was asked.
//
// spec: SPO-Xmail-IF-062
func (n Node) AskRenewal(ctx context.Context, names []string) ([]OutItem, error) {
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return nil, err
	}
	defer local.Destroy()
	now := n.Clock.Now()
	exp := now.Add(renewalTTL)
	var items []OutItem
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		items = nil
		_, ps, err := n.loadParties(w)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		for _, name := range names {
			p, err := activeParty(ps, name)
			if errors.Is(err, ports.ErrNotFound) {
				return fmt.Errorf("no enrolled party is named %q: %w", name, err)
			}
			if err != nil {
				return err
			}
			q := party.ProofRenewal{}
			if p.Proof != nil && p.Proof.Unverified == "" {
				q.Until = p.Proof.Until
			}
			env, id, err := local.Seal(p.Identity, q, now, exp)
			if err != nil {
				return err
			}
			items = append(items, OutItem{ID: hexMsg(id), To: hexFP(p.Fingerprint), Type: string(q.Type()), Expires: exp.Unix(), Envelope: env})
			st.RenewalAsked[hexFP(p.Fingerprint)] = storedRenewal{At: now.Unix(), Until: q.Until}
			ev := eventOf(now, "mail-queued", "", 0, [32]byte{})
			ev.Peer, ev.Detail = p.Fingerprint.String(), string(q.Type())+" "+hexMsg(id)
			if err := appendEvent(w, ev); err != nil {
				return err
			}
		}
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		all, err := readOutbox(w)
		if err != nil {
			return err
		}
		all = slices.DeleteFunc(all, func(it OutItem) bool {
			return it.Type == string(party.TypeProofRenewal) && it.waiting(now) && slices.ContainsFunc(items, func(x OutItem) bool { return x.To == it.To })
		})
		if err := writeJSON(w, outboxRef, all); err != nil {
			return err
		}
		return n.enqueue(w, now, local.Identity().Fingerprint(), items...)
	})
	return items, err
}

// onProofRenewal lists the question for the operator. One question of a party is
// open at a time; the same again only brings its date up to date.
//
// spec: SPO-Xmail-IF-062, SPO-Xmail-SEC-003
func (n Node) onProofRenewal(ctx context.Context, o ports.OpenedEnvelope, m party.ProofRenewal, now time.Time) (effect string, err error) {
	from := hexFP(o.Sender().Fingerprint)
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.loadParties(w)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		_, open := st.RenewalWanted[from]
		st.RenewalWanted[from] = storedRenewal{At: now.Unix(), Until: m.Until}
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		if open {
			effect = "proof-renewal-again"
			return n.once(w, o, now)
		}
		effect = "proof-renewal-asked"
		if err := n.accept(w, o, now, "asks for a newer wallet proof of this device: nothing is sent until you send it"); err != nil {
			return err
		}
		ev := eventOf(now, "proof-renewal-asked", "", 0, [32]byte{})
		ev.Peer = o.Sender().Fingerprint.String()
		return appendEvent(w, ev)
	})
	return effect, err
}

// settleRenewal closes a party's question when the binding that goes to it ends
// later than the one the party has.
func settleRenewal(w ports.NamedWriter, ps []party.Party, fp party.Fingerprint, b party.WalletBinding, now time.Time) error {
	st, err := readProofs(w, ps, now)
	if err != nil {
		return err
	}
	q, ok := st.RenewalWanted[hexFP(fp)]
	if !ok {
		return nil
	}
	sm, err := walletproof.ParseStatement(b.Statement)
	if err != nil {
		return err
	}
	pb, err := walletproof.ParseBinding(sm.Payload())
	if err != nil {
		return err
	}
	if pb.Until <= q.Until {
		return nil
	}
	delete(st.RenewalWanted, hexFP(fp))
	return writeJSON(w, proofsRef, st)
}

// Renewal is an open question for a newer wallet proof. Has is the end of the proof
// that the asking side has, zero for none.
type Renewal struct {
	Name     string
	At       time.Time
	Has      time.Time
	RunsOut  time.Time
	Identity party.Fingerprint
}

func renewals(m map[string]storedRenewal, ps []party.Party) (out []Renewal) {
	for _, p := range ps {
		q, ok := m[hexFP(p.Fingerprint)]
		if !ok {
			continue
		}
		x := Renewal{Name: p.Name, Identity: p.Fingerprint, At: time.Unix(q.At, 0).UTC(), RunsOut: time.Unix(q.At, 0).Add(renewalTTL).UTC()}
		if q.Until > 0 {
			x.Has = time.Unix(q.Until, 0).UTC()
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b Renewal) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Renewals lists the open questions for a newer wallet proof, by local name:
// wanted are those that parties asked this device, asked those of this operator
// that brought no newer proof yet.
//
// spec: SPO-Xmail-IF-062
func (n Node) Renewals(ctx context.Context) (wanted, asked []Renewal, err error) {
	err = n.Store.View(ctx, func(r ports.NamedReader) error {
		_, ps, err := n.loadParties(r)
		if err != nil {
			return err
		}
		st, err := readProofs(r, ps, n.Clock.Now())
		if err != nil {
			return err
		}
		wanted = renewals(st.RenewalWanted, ps)
		for _, p := range ps { // answered: offered, or recorded since
			k := hexFP(p.Fingerprint)
			q := st.RenewalAsked[k]
			if _, ok := st.Offered[k]; ok || p.Proof != nil && p.Proof.Until > q.Until {
				delete(st.RenewalAsked, k)
			}
		}
		asked = renewals(st.RenewalAsked, ps)
		return nil
	})
	return wanted, asked, err
}

// ErrNoRenewal: the party asked for no newer wallet proof.
var ErrNoRenewal = errors.New("no question of that party for a newer wallet proof waits for you")

// DropRenewal removes a party's question without an answer.
//
// spec: SPO-Xmail-IF-062
func (n Node) DropRenewal(ctx context.Context, name string) error {
	return n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.loadParties(w)
		if err != nil {
			return err
		}
		p, err := activeParty(ps, name)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, n.Clock.Now())
		if err != nil {
			return err
		}
		if _, ok := st.RenewalWanted[hexFP(p.Fingerprint)]; !ok {
			return ErrNoRenewal
		}
		delete(st.RenewalWanted, hexFP(p.Fingerprint))
		return writeJSON(w, proofsRef, st)
	})
}

// ProofOffer is a newer wallet proof that a party offers.
type ProofOffer struct {
	Name           string
	WalletKey      party.WalletKey
	From, Until    time.Time
	ReceivedAt     time.Time
	Statement, Key []byte
}

// ProofOffers lists the offers that wait for the operator, by local name.
func (n Node) ProofOffers(ctx context.Context) ([]ProofOffer, error) {
	var out []ProofOffer
	err := n.Store.View(ctx, func(r ports.NamedReader) error {
		_, ps, err := n.loadParties(r)
		if err != nil {
			return err
		}
		st, err := readProofs(r, ps, n.Clock.Now())
		if err != nil {
			return err
		}
		for _, p := range ps {
			x, ok := st.Offered[hexFP(p.Fingerprint)]
			k, valid := walletOfHex(x.Wallet)
			if !ok || !valid {
				continue
			}
			out = append(out, ProofOffer{Name: p.Name, WalletKey: k, From: time.Unix(x.From, 0).UTC(), Until: time.Unix(x.Until, 0).UTC(),
				ReceivedAt: time.Unix(x.ReceivedAt, 0).UTC(), Statement: x.Statement, Key: x.Key})
		}
		return nil
	})
	slices.SortFunc(out, func(a, b ProofOffer) int { return strings.Compare(a.Name, b.Name) })
	return out, err
}

// ErrNoOffer: the party offers no newer wallet proof.
var ErrNoOffer = errors.New("no newer wallet proof of that party waits for you")

// DropOffer removes the offer of a party, taken or not, if it is still the one
// with that statement.
func (n Node) DropOffer(ctx context.Context, name string, statement []byte) error {
	return n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.loadParties(w)
		if err != nil {
			return err
		}
		p, err := activeParty(ps, name)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, n.Clock.Now())
		if err != nil {
			return err
		}
		x, ok := st.Offered[hexFP(p.Fingerprint)]
		if !ok || !slices.Equal(x.Statement, statement) {
			return ErrNoOffer
		}
		delete(st.Offered, hexFP(p.Fingerprint))
		return writeJSON(w, proofsRef, st)
	})
}
