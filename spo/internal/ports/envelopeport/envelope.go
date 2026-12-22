package envelopeport

import (
	"context"
	"errors"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// TransportKind says how an envelope arrived or leaves. The cold-key rule
// (SPO-Xparty-PRE-004, PRE-006) depends on it. The zero value is unknown, and
// unknown is treated as a network in every cold-key check: a kind that was not
// stated is never taken for the file transport.
type TransportKind uint8

const (
	// ViaUnknown: the kind was not stated. It is a network for the cold-key
	// rule, and is refused where a kind must be stated.
	ViaUnknown TransportKind = iota
	// ViaFile: the envelope was read from or written to a file.
	ViaFile
	// ViaNetwork: the envelope came over a network transport (tailcat).
	ViaNetwork
)

func (k TransportKind) String() string {
	switch k {
	case ViaFile:
		return "file"
	case ViaNetwork:
		return "network"
	}
	return "unknown"
}

// IsFile reports that the kind is the file transport. Everything else, the
// unknown kind included, is a network for the cold-key rule.
func (k TransportKind) IsFile() bool { return k == ViaFile }

// Known reports that the kind was stated.
func (k TransportKind) Known() bool { return k == ViaFile || k == ViaNetwork }

// Transport is a sender together with what kind of transport it is. Only the
// transport adapters make one (filebag.Bag.Transport, tailcat.Server.Transport,
// tailcat.Client.Transport), through the two constructors below: there is no
// constructor that takes a kind, so a call site cannot pick one at run time,
// and a test (ports/envelopeport/transport_callers_test.go) fails when code outside the
// adapters and tests calls them. The zero Transport has no sender and an
// unknown kind.
type Transport struct {
	send EnvelopeSender
	kind TransportKind
}

// FileTransport is a sender that writes files (SPO-Xparty-INV-024).
func FileTransport(s EnvelopeSender) Transport { return Transport{send: s, kind: ViaFile} }

// NetworkTransport is a sender over a network (SPO-Xparty-INV-024).
func NetworkTransport(s EnvelopeSender) Transport { return Transport{send: s, kind: ViaNetwork} }

// Only narrows a transport: an envelope the predicate does not allow gets
// ErrNoRoute and is not sent, so an outbox leaves it queued. The kind and the
// underlying sender are unchanged; a narrowed transport can send less, never
// elsewhere and never as another kind (SPO-Xparty-INV-024).
func (t Transport) Only(allow func(ctx context.Context, to party.Fingerprint, env []byte) (bool, error)) Transport {
	if t.send == nil {
		return t
	}
	return Transport{send: onlySender{to: t.send, allow: allow}, kind: t.kind}
}

type onlySender struct {
	to    EnvelopeSender
	allow func(ctx context.Context, to party.Fingerprint, env []byte) (bool, error)
}

func (o onlySender) Send(ctx context.Context, to party.Fingerprint, env []byte) error {
	ok, err := o.allow(ctx, to, env)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoRoute
	}
	return o.to.Send(ctx, to, env)
}

// Received is one envelope as a transport delivered it, with how it arrived.
// The kind is not a field a caller can set: only FileReceived and
// NetworkReceived, which the adapters call, make one, and Signer.Handle and
// Coordinator.Handle take a Received, so wiring cannot relabel what came over
// a network as a file (SPO-Xparty-INV-024). The bytes are unchecked.
type Received struct {
	Envelope []byte
	via      TransportKind
}

// FileReceived is an envelope read from a file.
func FileReceived(envelope []byte) Received { return Received{Envelope: envelope, via: ViaFile} }

// NetworkReceived is an envelope that came over a network.
func NetworkReceived(envelope []byte) Received { return Received{Envelope: envelope, via: ViaNetwork} }

// Via is how the envelope arrived; ViaUnknown for the zero Received, which is
// a network for the cold-key rule.
func (r Received) Via() TransportKind { return r.via }

// Sender is the envelope sender; nil for the zero Transport.
func (t Transport) Sender() EnvelopeSender { return t.send }

// Kind is the transport's kind.
func (t Transport) Kind() TransportKind { return t.kind }

// Transport errors.
var (
	// ErrEnvelopeSize: the envelope is empty or larger than
	// party.MaxEnvelopeBytes (SPO-Xparty-INV-008).
	ErrEnvelopeSize = errors.New("envelope is empty or larger than the limit")
	// ErrNoRoute: the sender knows no way to reach that party now.
	ErrNoRoute = errors.New("no route to that party")
	// ErrClosed: the transport was closed.
	ErrClosed = errors.New("transport closed")
	// ErrRefusedByTransport: the transport's far end took the envelope's bytes
	// and said it will not hold this envelope, whatever the time: the relay
	// answered refused, too large or bad hash (ADR 0013 decision 5). Unlike
	// ErrNoRoute, trying again with the same bytes will not help soon, so a
	// caller must not treat it as "queue and retry later". Outbox.Flush records
	// it as an event, marks the item refused for that kind of transport (it is
	// offered again after an hour, or when the operator asks, and to a transport
	// of the other kind at once), goes on with the other items and does not
	// return it (SPO-Xparty-INV-040).
	ErrRefusedByTransport = errors.New("the transport refused the envelope")
	// ErrIdentityRefused: the transport refuses THIS device's identity, whatever
	// the envelope. Every other item would get the same answer, so
	// Outbox.Flush tries no further item in that run and returns it, and the
	// caller tells the operator the remedy (SPO-Xpeerlink-OUT-099). No
	// transport of the module answers it today.
	ErrIdentityRefused = errors.New("the transport refuses this device's identity")
)

// EnvelopeSender sends one sealed envelope to a party. It sees ciphertext
// only and holds no application state (SPO-Xparty-SEC-003). A nil error means
// the transport took the envelope, not that the party accepted it, and not that
// the party has it. A reply that is lost on the way is recovered only while the coordinator keeps running its pump and the
// request has not expired: the pump puts the unanswered request again and the
// signer answers it again from its stored response (SPO-Xparty-INV-017). No
// transport reports delivery.
type EnvelopeSender interface {
	Send(ctx context.Context, to party.Fingerprint, envelope []byte) error
}

// EnvelopeReceiver delivers sealed envelopes. Receive blocks until one is
// available or ctx ends, and returns ctx's error then. Delivery order is not
// specified. Delivery is at least once for a receiver that keeps what it
// delivered until it is acknowledged (EnvelopeAcker): an envelope that was
// delivered and not acked may be delivered again, after a restart by the file
// bag (which does not repeat it within one Bag's lifetime). A receiver that is
// not an acker (the tailcat server and client) delivers each frame it read once;
// the same bytes arrive again only when the peer sends them again. The caller
// does not rely on exactly-once: the replay log and the signer's stored response
// make a repeat harmless (SPO-Xparty-INV-007, INV-017). The bytes are
// unchecked: the caller opens them with adapters/envelope, whatever the
// transport said (SPO-Xparty-SEC-002).
type EnvelopeReceiver interface {
	Receive(ctx context.Context) (Received, error)
}

// EnvelopeAcker is an EnvelopeReceiver that keeps what it delivered until the
// caller has handled it: the file bag marks a file read only after Ack, so a
// crash between delivery and handling delivers it again (the replay log makes
// that harmless). Delivery is therefore at least once, never exactly once. Ack marks
// the envelope returned by the last Receive. A failed Ack leaves the envelope
// waiting.
type EnvelopeAcker interface {
	EnvelopeReceiver
	Ack() error
}

// EnvelopeContextAcker is an EnvelopeAcker whose acknowledgement can be bounded
// by the caller's context: Ack() has none, and a peer that does not answer would
// cost the transport's own timeout. Pump uses AckContext when the receiver has it
// (SPO-Xpeerlink-OUT-047).
type EnvelopeContextAcker interface {
	EnvelopeAcker
	AckContext(ctx context.Context) error
}
