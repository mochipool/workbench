package mail

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/partylog"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// Intake is what takes an envelope that arrived: its id in the replay log and one
// entry in the inbox, in the transaction of its effect, or the record of why it was
// refused. Each context decides on the messages that are its own.
type Intake struct {
	Outbox
	Replay partyport.ReplayLog
	// BroughtBy is the holder that handed over the envelope in hand, zero when its
	// sender did.
	BroughtBy party.Fingerprint
}

// Refusal is a refusal found inside a transaction: it rolls the transaction
// back and is recorded afterwards.
type Refusal struct{ Err error }

func (r *Refusal) Error() string { return r.Err.Error() }
func (r *Refusal) Unwrap() error { return r.Err }

// Refused is the refusal for a reason.
func Refused(why error) error { return &Refusal{why} }

type notNow struct{ text string }

func (e *notNow) Error() string { return e.text }

// NotNow is a new reason that may be gone later, such as no room here: the sender's
// device is to keep the envelope and to send it again.
func NotNow(text string) error { return &notNow{text} }

// later reports a refusal that may be otherwise later: no room here, or a clock
// here that is behind the sender's.
func later(err error) bool {
	var n *notNow
	return errors.Is(err, party.ErrFromFuture) || errors.Is(err, partyport.ErrReplayFull) || errors.As(err, &n)
}

// Lookup reads the registry once for an Open: a lookup over the slice cannot fail
// half way.
func (n Intake) Lookup(r ports.NamedReader) (func(party.Fingerprint) (party.Party, bool), []party.Party, error) {
	ps, err := n.Parties.List(r)
	if err != nil {
		return nil, nil, err
	}
	return func(fp party.Fingerprint) (party.Party, bool) {
		for _, p := range ps {
			if p.Fingerprint == fp {
				return p, true
			}
		}
		return party.Party{}, false
	}, ps, nil
}

// ActiveNamed is the active party with a local name.
func ActiveNamed(ps []party.Party, name string) (party.Party, error) {
	i := slices.IndexFunc(ps, func(p party.Party) bool { return p.Name == name })
	if i < 0 {
		return party.Party{}, ports.ErrNotFound
	}
	if !ps[i].Active() {
		return party.Party{}, fmt.Errorf("the party %q is revoked", name)
	}
	return ps[i], nil
}

// Accept records that an envelope was taken: its id in the replay log and, in the
// same transaction, one entry in the inbox. A repeat is refused by the replay log,
// so it makes no second entry. A replay log that refuses is a *Refusal; any other
// error is a failure of the store.
//
// spec: SPO-Xmail-INV-005
func (n Intake) Accept(w ports.NamedWriter, o partyport.OpenedEnvelope, now time.Time, detail string) error {
	return n.AcceptText(w, o, now, detail, "")
}

// AcceptText is Accept for a message that has a text of its own.
func (n Intake) AcceptText(w ports.NamedWriter, o partyport.OpenedEnvelope, now time.Time, detail, text string) error {
	if err := n.Once(w, o, now); err != nil {
		return err
	}
	return Add(w, mail.Entry{ID: o.ID(), From: o.Sender().Fingerprint, Type: o.Type(), SentAt: o.Created(), ReceivedAt: now, Detail: detail, Text: text})
}

// Once records the message id in the replay log, without an entry in the inbox: for
// what is not mail for the operator, as the messages of the holding.
func (n Intake) Once(w ports.NamedWriter, o partyport.OpenedEnvelope, now time.Time) error {
	err := n.Replay.Record(w, o.Sender().Fingerprint, o.ID(), o.Expires(), now)
	if errors.Is(err, partyport.ErrReplay) || errors.Is(err, partyport.ErrReplayFull) {
		return Refused(err)
	}
	return err
}

// Refuse records the refusal of an authenticated sender's message, coalesced
// per sender and reason (SPO-Xparty-INV-023), and returns the Handled for it.
func (n Intake) Refuse(ctx context.Context, o partyport.OpenedEnvelope, why error, now time.Time) (Handled, error) {
	ev := party.Event{At: now, Kind: "message-refused", Peer: o.Sender().Fingerprint.String(), Reason: why.Error(), Detail: string(o.Type())}
	if err := n.record(ctx, ev, why); err != nil {
		return Handled{}, err
	}
	return Handled{Type: o.Type(), Sender: o.Sender().Fingerprint, HasSender: true, Refused: true, Reason: why.Error(), Later: later(why), Repeat: errors.Is(why, partyport.ErrReplay)}, nil
}

// RefusalEvent records a refused envelope: the reason and, when the
// signature verified, the sender (SPO-Xparty-INV-006). A refusal from an
// authenticated sender is a security event; one that failed before the
// signature step is noise, kept in its own small ring and counter where it
// cannot push a security event out (SPO-Xparty-INV-023).
func (n Intake) RefusalEvent(ctx context.Context, local partyport.EnvelopeOpener, err error, via envelopeport.TransportKind) (Handled, error) {
	reason, sender, known := local.Audit(err)
	h := Handled{Refused: true, Reason: reason, Sender: sender, HasSender: known, Later: later(err), Repeat: errors.Is(err, partyport.ErrReplay)}
	ev := party.Event{At: n.Clock.Now(), Kind: "envelope-refused", Reason: reason, Detail: "via " + via.String()}
	if known {
		ev.Peer = sender.String()
		return h, n.record(ctx, ev, err)
	}
	return h, n.Store.Update(ctx, func(w ports.NamedWriter) error { return partylog.AppendNoise(w, ev) })
}

// record records a refusal of the party that signed the envelope. Of one that a
// holder brought it names the holder too, and a repeat is recorded of the holder and
// not of the signer, who did not send it twice.
//
// spec: SPO-Xparty-INV-023, SPO-Xmail-INV-027
func (n Intake) record(ctx context.Context, ev party.Event, why error) error {
	if n.BroughtBy != (party.Fingerprint{}) {
		if errors.Is(why, partyport.ErrReplay) {
			ev.Kind, ev.Peer, ev.Detail = "held-again", n.BroughtBy.String(), "it handed over an envelope that this device has: after a direct delivery, or once more"
		} else {
			ev.Detail += ", brought by the holder " + n.BroughtBy.String()
		}
	}
	return n.Store.Update(ctx, func(w ports.NamedWriter) error { return partylog.AppendRefusal(w, ev) })
}

// HexFP is a fingerprint as the records write it.
func HexFP(f party.Fingerprint) string { return hexOf(f[:]) }

// FPOfHex reads what HexFP wrote.
func FPOfHex(s string) (f party.Fingerprint, err error) {
	if err := fixedHex(f[:], s); err != nil {
		return party.Fingerprint{}, fmt.Errorf("stored fingerprint %q", s)
	}
	return f, nil
}

// HexID is a message id as the records write it.
func HexID(m party.MessageID) string { return hexOf(m[:]) }
