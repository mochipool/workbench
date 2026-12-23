package peerlink

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// Mover moves the link of a peer to its new node key. Without Dial, Check or Open an
// announced address is not used: the peer's link card is needed again.
type Mover struct {
	// Dial is the key the peer with that listen key dials this device under.
	Dial func(peer party.NodeKey) (party.NodeKey, error)
	// Check refuses an address that does not lead to the node key, or that names a
	// relay this device should not contact.
	Check func(address []byte, node party.NodeKey) error
	// Guard puts bytes in guarded memory, wiping the source; Open reads a secret.
	Guard func([]byte) (*ports.Secret, error)
	Open  func(context.Context, ports.NamedRef) (*ports.Secret, error)
}

var _ partyport.PeerMover = Mover{}

// Keep implements partyport.PeerMover. The address is a secret record like every address.
func (m Mover) Keep(w ports.NamedWriter, from party.Fingerprint, address string) error {
	a, err := m.Guard([]byte(address))
	if err != nil {
		return err
	}
	defer a.Destroy()
	return w.PutSecret(peerport.AnnouncedAddress(from), a)
}

// Drop implements partyport.PeerMover.
func (Mover) Drop(w ports.NamedWriter, from party.Fingerprint) error {
	return forget(w, peerport.AnnouncedAddress(from))
}

// Prepare implements partyport.PeerMover.
func (m Mover) Prepare(ctx context.Context, from party.Fingerprint, node party.NodeKey) (partyport.PeerMove, error) {
	mv := &move{node: node}
	if m.Dial == nil || m.Check == nil || m.Open == nil {
		return mv, nil
	}
	a, err := m.Open(ctx, peerport.AnnouncedAddress(from))
	if errors.Is(err, ports.ErrNotFound) {
		return mv, nil
	}
	if err != nil {
		return nil, err
	}
	if mv.dial, mv.refused = m.Dial(node); mv.refused == nil {
		mv.refused = a.Use(func(b []byte) error { return m.Check(b, node) })
	}
	if mv.refused != nil {
		a.Destroy()
		return mv, nil
	}
	mv.address = a
	return mv, nil
}

type move struct {
	node, dial party.NodeKey
	address    *ports.Secret // nil: a link card is needed
	refused    error
}

func (m *move) Node() party.NodeKey { return m.node }
func (m *move) Refused() error      { return m.refused }

func (m *move) Close() {
	if m.address != nil {
		m.address.Destroy()
	}
}

// Apply implements partyport.PeerMove. Every address of the replaced node key is dropped.
//
// spec: SPO-Xpeerlink-INV-208
func (m *move) Apply(w ports.NamedWriter, g *party.Registry, own *party.NodeKey, next party.Party, created time.Time) (party.Party, error) {
	if own != nil && *own == m.node {
		return next, fmt.Errorf("%w: this device", party.ErrNodeKeyInUse)
	}
	at := peerport.PeerAddress(next.Name)
	for _, ref := range []ports.NamedRef{at, {Name: next.Name, Kind: ports.TailcatAddr}} {
		if err := forget(w, ref); err != nil {
			return next, err
		}
	}
	if m.address == nil {
		return next, nil
	}
	next, err := g.RecordLink(next.Name, party.LinkIdentity{Dial: m.dial, Carded: created}, own)
	if err != nil {
		return next, err
	}
	return next, w.PutSecret(at, m.address)
}
