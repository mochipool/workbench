// Package peerport is what the Mail context sees of the Peer link context
// (ADR 0016 decision 4): which enrolled parties are connected now, an envelope
// handed to a connected party with the acknowledgement of its device, and the
// envelopes that arrive with the party they came from. No tunnel type and no
// key crosses it.
//
// How a caller uses it:
//
//	p := link.Presence()
//	for {
//		for each peer of p that is online with a Session not seen before:
//			for each envelope the outbox holds for it:
//				if link.Send(ctx, peer.Party, env) == nil { mark it delivered }
//		p, err = link.WaitPresence(ctx, p.Version)
//	}
//
// and, in another goroutine,
//
//	for {
//		d, err := link.Receive(ctx)
//		_, err = handler.Handle(ctx, d.Received) // commits its effect, or its refusal
//		if err == nil { d.Ack() } else { d.Decline() }
//	}
//
// test/fakelink is an implementation in memory; peerporttest is the contract
// both pass.
package peerport

import (
	"context"
	"encoding/hex"
	"errors"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerlink"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
)

var (
	// ErrNotAcknowledged is Send's error when the peer's device did not
	// acknowledge the envelope: the connection ended, the time ran out, or the
	// peer could not process it now. The envelope may have arrived. Keep it and
	// send it again later: the recipient's replay log makes a repeat harmless.
	ErrNotAcknowledged = errors.New("the peer's device did not acknowledge the envelope")
	// ErrNoCard: neither side can dial the other. This device has no address of
	// the party, and the party's link card, which names the key it dials this
	// device under, was never imported.
	ErrNoCard = errors.New("no link card of that party was imported: exchange cards (spo party card export --for NAME, spo party card import FILE)")
	// ErrTunnelStuck: a tunnel engine did not stop. Its node key may still be
	// live, so the process must report a failure and exit; it must not start
	// another engine under that key (concern T9).
	ErrTunnelStuck = errors.New("the tunnel did not stop")
)

// Peer is one enrolled party as the link sees it.
type Peer struct {
	Party party.Fingerprint
	Name  string // the local name
	State peerlink.State
	// Session numbers the live connection: it differs for each connection of
	// this process and is 0 while the peer is offline. A caller that remembers it
	// learns of a reconnect that happened between two looks.
	Session uint64
	// CanDial: this device holds an address of the peer. CanAccept: the peer's
	// card is imported, so the listener admits it. With neither there will be no
	// connection until cards are exchanged.
	CanDial, CanAccept bool
}

// Presence is the state of every active enrolled party that publishes a node
// key, in the order of their names. Version grows with every change.
type Presence struct {
	Version uint64
	Peers   []Peer
}

// Link is the peer link of a running program. It connects to every peer by
// itself, and again after a connection ends, until Close. All methods are safe
// for concurrent use.
type Link interface {
	// Presence is the state now.
	Presence() Presence
	// WaitPresence blocks until the state is newer than seen and returns it. The
	// changes in between are folded: compare Peer.Session. It returns ctx's error,
	// or envelopeport.ErrClosed.
	WaitPresence(ctx context.Context, seen uint64) (Presence, error)
	// Connect asks for the peer now instead of at the next try, and returns when
	// it is online. It gives up only with ctx, so give it a deadline. Errors:
	// envelopeport.ErrNoRoute for a party that is not an active peer, ErrNoCard.
	Connect(ctx context.Context, to party.Fingerprint) error
	// Send hands a sealed envelope to a connected peer. Unlike the older
	// transports of envelopeport.EnvelopeSender, nil means more than "written": the
	// peer's device answered, on the authenticated connection, with the hash of
	// this envelope, after it had handled it (accepted or refused it for good).
	// It does not say which, and it is no proof for a third party. Errors:
	// envelopeport.ErrNoRoute when the peer is not online (nothing was sent),
	// ErrNotAcknowledged, envelopeport.ErrEnvelopeSize, envelopeport.ErrClosed, ctx's error.
	//
	// The link does not know what is in the envelope. That a request for a pool
	// cold key is never given to it is the caller's rule (SPO-Xparty-PRE-006), as
	// with every network transport.
	envelopeport.EnvelopeSender
	// Receive blocks for the next envelope. End each delivery with Ack or
	// Decline: a peer may have only a few unfinished ones, so one that is
	// forgotten in the end stops that peer's mail.
	Receive(ctx context.Context) (Delivery, error)
	// Refresh reads the party registry again. The link does so by itself every
	// few seconds; call it after a change in this process, a revocation above
	// all: when it returns, the connections of a revoked party are closed.
	Refresh(ctx context.Context) error
	// Close ends the connections and stops the engines, and waits for them. An
	// error that wraps ErrTunnelStuck must reach the operator and the exit status.
	Close() error
}

// ActivityLink is a Link that can also say what the operator is doing for a peer
// (SPO-Xpeerlink-SEC-214). Nothing is said, and nothing is taken, unless both devices
// have it turned on.
type ActivityLink interface {
	// Tell says it to one connected peer, at once and without waiting. It does nothing
	// when the peer is offline or does not take activities, and a newer one takes the
	// place of one that has not left.
	Tell(to party.Fingerprint, a peerlink.Activity)
	// Told is what each connected peer said last. The caller judges how old it is.
	Told() map[party.Fingerprint]peerlink.Said
}

// Delivery is one envelope that arrived. From is the party the connection was
// authenticated as. The envelope's own signature decides who wrote it, and the
// handler checks that (SPO-Xparty-SEC-002): do not act on From alone.
type Delivery struct {
	From     party.Fingerprint
	Received envelopeport.Received
	ack      func() error
	decline  func() error
}

// NewDelivery is for implementations of Link.
func NewDelivery(from party.Fingerprint, r envelopeport.Received, ack, decline func() error) Delivery {
	return Delivery{From: from, Received: r, ack: ack, decline: decline}
}

// Ack tells the sender's device that this one is done with the envelope and must
// not get it again. Call it once its effect is committed, and as well when it was
// refused or was a repeat: the sender is told no reason (SPO-Xparty-INV-006). An
// error means that the connection ended first; the peer then sends the envelope
// again, which is harmless, so there is nothing to do about it.
func (d Delivery) Ack() error { return d.ack() }

// Decline says that this device could not process the envelope now (its store
// failed, it is stopping). The sender keeps it.
func (d Delivery) Decline() error { return d.decline() }

// ---- what the link needs from the application ------------------------------

// RosterPeer is a party the link may connect to.
type RosterPeer struct {
	Party party.Fingerprint
	Name  string
	// Listen is the node key the peer listens under. Dial is the key it dials this
	// device under, zero when its card was not imported.
	Listen, Dial party.NodeKey
	// HasAddress: an address of the peer is stored.
	HasAddress bool
}

// Roster is who this device is and whom it may connect to: the active parties
// that publish a node key.
type Roster struct {
	Self   party.Fingerprint
	Listen party.NodeKey
	Peers  []RosterPeer
}

// Directory is the link's view of the registry and of the party identity. The
// application implements it; the link never sees a key.
type Directory interface {
	Roster(ctx context.Context) (Roster, error)
	// Hello seals h to a party with a fresh message id.
	Hello(ctx context.Context, to party.Fingerprint, h party.LinkHello) (envelope []byte, id party.MessageID, err error)
	// VerifyHello checks a Hello that arrived: that it is fresh and was never
	// accepted before, and that from, still active, signed exactly want. It
	// records the refusal of any other. It returns the message id.
	VerifyHello(ctx context.Context, envelope []byte, from party.Fingerprint, want party.LinkHello) (party.MessageID, error)
}

// OwnAddress is the record of this device's own tailcat address for the link.
// The dot keeps it apart from every party: a party's name has none.
var OwnAddress = ports.NamedRef{Name: "local.link", Kind: ports.TailcatAddr}

// OwnNodeKey and OwnPSK are the records of this device's tunnel keys: the node
// key it listens under, and the pre-shared key its address names.
var (
	OwnNodeKey = ports.NamedRef{Name: "local", Kind: ports.TailcatNodeKey}
	OwnPSK     = ports.NamedRef{Name: "local", Kind: ports.TailcatPSK}
)

// KeyMaker makes the tunnel's keys.
type KeyMaker interface {
	// NewLinkKey returns 32 random bytes in guarded memory, fit for a node key
	// and for a pre-shared key. The caller destroys them.
	NewLinkKey() (*ports.Secret, error)
}

// AnnouncedAddress is where the address in the announcement of a new identity waits
// until the operator accepts it. from is the identity that is replaced.
func AnnouncedAddress(from party.Fingerprint) ports.NamedRef {
	return ports.NamedRef{Name: "rotation." + hex.EncodeToString(from[:]), Kind: ports.TailcatAddr}
}

// PeerAddress is the record of the address in a party's link card. The address
// of an invitation (`spo party connect`) is the record {name, TailcatAddr}, and
// is left alone: the two may name different relay regions.
func PeerAddress(name string) ports.NamedRef {
	return ports.NamedRef{Name: name + ".link", Kind: ports.TailcatAddr}
}
