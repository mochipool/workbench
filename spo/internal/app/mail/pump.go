package mail

import (
	"context"
	"errors"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
)

// Handled is what one incoming envelope did. A refusal is a normal outcome,
// not an error: it is recorded and nothing goes back to the sender
// (SPO-Xparty-INV-006). An error is a failure of the machinery.
type Handled struct {
	Type      party.Type
	Sender    party.Fingerprint // set when HasSender: the party the signature verified for
	HasSender bool
	Refused   bool
	Reason    string // the audit reason of a refusal, or why an effect was none
	Effect    string // what happened when not refused: "filled", "acknowledged", "refusal-recorded", "hello", ...
	// Complete: the collection this response filled is now complete
	// (SPO-Xparty-OUT-005).
	Complete bool
	// Pool and Payer name the pool collection of a complete one, for the command
	// that sends it.
	Pool, Payer string
	// Collection names a complete collection that is not a pool's.
	Collection string
	// Filled names what a signature, or a refusal to sign, that came in belongs to: "pool" or "standalone",
	// and its name; "" for anything else.
	FilledKind, Filled string
	// Request is the stored request a signer now holds, or answered again.
	Request party.MessageID
	// Later: the refusal is about this device (a full replay log, too many open
	// requests of the sender, a clock that is behind), not about the envelope. A transport with
	// an acknowledgement does not give one, so the sender's device keeps the
	// envelope and tries again (SPO-Xmail-INV-004).
	Later bool
	// Repeat: the envelope was accepted before and came again, as it does when the
	// connection ended before its sender had the acknowledgement. It had no effect
	// and needs none.
	Repeat bool
	// Message is the id of the envelope, once its signature verified; the inbox
	// lists it by this. Only Desk.Handle sets it.
	Message party.MessageID
	// Keeper is the party that held the envelope and handed it over, zero when it
	// came directly. Sender is always who signed it.
	Keeper party.Fingerprint
	// About is the party an envelope to hold is for.
	About party.Fingerprint
	// Text is the text of a note, the peer's own words: untrusted.
	Text string
}

// Outward is the one response a sender gets for a refusal: nothing
// (SPO-Xparty-INV-006). It exists so a transport loop has a single place to
// ask, and tests can assert it.
func (h Handled) Outward() []byte { return nil }

// Handler takes one incoming envelope. Coordinator.Handle and Signer.Handle
// are Handlers.
type Handler func(ctx context.Context, rcv envelopeport.Received) (Handled, error)

// Pump moves envelopes between the store-backed outbox and a transport until
// idle: it flushes the outbox, waits up to Idle for an incoming envelope,
// hands it to Handle, and stops after a round in which nothing was sent and
// nothing arrived. The transport loop of a daemon is the same thing without
// the stop. A refusal is not an error: it was recorded and nothing goes back
// (SPO-Xparty-INV-006).
type Pump struct {
	Outbox  Outbox
	Send    envelopeport.Transport
	Receive envelopeport.EnvelopeReceiver
	Handle  Handler
	Idle    time.Duration
	// Handled is called with each result, for tests and logs; may be nil.
	Handled func(Handled)
}

// Run pumps until idle or until ctx ends. A network transport is a new
// connection at the start of a run: what was sent and not settled is sent
// again.
func (p Pump) Run(ctx context.Context) error {
	if p.Send.Kind() == envelopeport.ViaNetwork {
		if err := p.Outbox.Rearm(ctx); err != nil {
			return err
		}
	}
	for {
		sent, err := p.Outbox.Flush(ctx, p.Send)
		if err != nil {
			return err
		}
		got, err := p.receiveOne(ctx)
		if err != nil {
			return err
		}
		if sent == 0 && !got {
			return nil
		}
	}
}

// receiveOne waits up to Idle for one envelope.
func (p Pump) receiveOne(ctx context.Context) (bool, error) {
	rctx, cancel := context.WithTimeout(ctx, p.Idle)
	defer cancel()
	rcv, err := p.Receive.Receive(rctx)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return false, nil
		}
		return false, err
	}
	h, err := p.Handle(ctx, rcv)
	if err != nil {
		return true, err
	}
	// Handled: a transport that keeps what it delivered until now may let go
	// (the file bag marks the file read). A receiver that can bound the
	// acknowledgement by a context gets the run's own (SPO-Xpeerlink-OUT-047).
	switch a := p.Receive.(type) {
	case envelopeport.EnvelopeContextAcker:
		if err := a.AckContext(ctx); err != nil {
			return true, err
		}
	case envelopeport.EnvelopeAcker:
		if err := a.Ack(); err != nil {
			return true, err
		}
	}
	if p.Handled != nil {
		p.Handled(h)
	}
	return true, nil
}
