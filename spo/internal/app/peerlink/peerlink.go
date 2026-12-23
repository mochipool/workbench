// Package peerlink holds the use cases of the Peer link context (ADR 0016
// decision 4): the link card, by which two parties that enrolled each other
// exchange how to reach and admit each other, and the peerport.Directory the
// running link asks who its peers are and whether a Hello is good.
package peerlink

import (
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/partylog"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// Refusals.
var (
	// ErrNoNode: the identity was made without --tailcat.
	ErrNoNode = errors.New("this identity has no tailcat node key (it was made without --tailcat), so it cannot be a peer of the link. Add one with: spo party rotate --tailcat")
	// ErrPeerNoNode: the party's identity publishes no node key.
	ErrPeerNoNode = errors.New("that party's identity has no tailcat node key: it can exchange files only. They add one with spo party rotate --tailcat, and you accept their new identity")
	// ErrNotCard: the file is not a link card.
	ErrNotCard = errors.New("that is not a link card file")
	// ErrNotPeer: the party is not enrolled or is revoked.
	ErrNotPeer = errors.New("not an active enrolled party")
	// ErrBadHello: a Hello that is well sealed but does not open this connection.
	ErrBadHello = errors.New("the hello does not fit the connection")
)

// Linker is the registry with the change a card makes
// (partystore.Registry.SetLink).
type Linker interface {
	partyport.PartyRegistry
	SetLink(w ports.NamedWriter, name string, l party.LinkIdentity, own *party.NodeKey) (party.Party, error)
}

// NewKeys replaces what this device listens with: its node key, the pre-shared key
// of its tunnel and its address, and the keys its peers dial it under, which are
// derived from its node key.
//
// spec: SPO-Xpeerlink-INV-208
type NewKeys struct {
	Node      party.NodeKey
	NodeKey   *ports.Secret
	PSK       *ports.Secret
	Address   *ports.Secret // nil when none could be chosen: a later card makes one
	PeerDials map[party.Fingerprint]party.NodeKey
}

// Store writes the keys. It runs in the transaction that stores the identity which
// names the node key, so that no state of the workspace has the one without the
// other, and the replaced keys are gone with the commit.
func (k NewKeys) Store(w ports.NamedWriter, reg partyport.PartyWriter) error {
	if err := w.PutSecret(peerport.OwnNodeKey, k.NodeKey); err != nil {
		return err
	}
	if err := w.PutSecret(peerport.OwnPSK, k.PSK); err != nil {
		return err
	}
	if k.Address != nil {
		if err := w.PutSecret(peerport.OwnAddress, k.Address); err != nil {
			return err
		}
	} else if err := forget(w, peerport.OwnAddress); err != nil {
		return err
	}
	g, err := reg.Load(w)
	if err != nil {
		return err
	}
	if err := g.Relink(k.PeerDials, k.Node); err != nil {
		return err
	}
	return reg.Save(w, g)
}

func forget(w ports.NamedWriter, ref ports.NamedRef) error {
	ok, err := w.Exists(ref)
	if err != nil || !ok {
		return err
	}
	return w.Delete(ref)
}

// Service is the use cases over one workspace. It implements peerport.Directory.
type Service struct {
	Store   ports.NamedStore
	Parties Linker
	Replay  partyport.ReplayLog
	Kit     partyport.IdentityKit
	Clock   ports.Clock
	// Guard puts bytes in guarded memory, wiping the source.
	Guard func([]byte) (*ports.Secret, error)
	// CheckAddress refuses an address that does not lead to the node key.
	CheckAddress func(address []byte, node party.NodeKey) error
	// PeerDial is the key the peer with that listen key dials this device under,
	// for a card that names none (one that is not sealed).
	PeerDial func(peer party.NodeKey) (party.NodeKey, error)
}

var _ peerport.Directory = Service{}

var localDoc = ports.NamedRef{Name: "local", Kind: ports.PartyIdentity}

// own is this device's identity document: its public half only.
func (s Service) own(r ports.NamedReader) ([]byte, party.Identity, error) {
	raw, err := r.Get(localDoc)
	if errors.Is(err, ports.ErrNotFound) {
		return nil, party.Identity{}, party.ErrNoIdentity
	}
	if err != nil {
		return nil, party.Identity{}, err
	}
	d, err := s.Kit.ParseDocument(raw)
	if err != nil {
		return nil, party.Identity{}, err
	}
	if d.Identity.Node == nil {
		return raw, d.Identity, ErrNoNode
	}
	return raw, d.Identity, nil
}

// Roster implements peerport.Directory: the active parties that publish a node
// key, whatever their roles.
//
// spec: SPO-Xpeerlink-SEC-204, SPO-Xpeerlink-IF-204
func (s Service) Roster(ctx context.Context) (peerport.Roster, error) {
	var out peerport.Roster
	err := s.Store.View(ctx, func(r ports.NamedReader) error {
		_, id, err := s.own(r)
		if err != nil {
			return err
		}
		out = peerport.Roster{Self: id.Fingerprint(), Listen: *id.Node}
		ps, err := s.Parties.List(r)
		if err != nil {
			return err
		}
		for _, p := range ps {
			if !p.Linkable() {
				continue
			}
			x := peerport.RosterPeer{Party: p.Fingerprint, Name: p.Name, Listen: *p.Identity.Node}
			if p.Link != nil {
				x.Dial = p.Link.Dial
			}
			for _, ref := range []ports.NamedRef{peerport.PeerAddress(p.Name), {Name: p.Name, Kind: ports.TailcatAddr}} {
				ok, err := r.Exists(ref)
				if err != nil {
					return err
				}
				x.HasAddress = x.HasAddress || ok
			}
			out.Peers = append(out.Peers, x)
		}
		return nil
	})
	return out, err
}

func (s Service) lookup(r ports.NamedReader) (func(party.Fingerprint) (party.Party, bool), error) {
	ps, err := s.Parties.List(r)
	if err != nil {
		return nil, err
	}
	return func(fp party.Fingerprint) (party.Party, bool) {
		for _, p := range ps {
			if p.Fingerprint == fp {
				return p, true
			}
		}
		return party.Party{}, false
	}, nil
}

// Hello implements peerport.Directory.
//
// spec: SPO-Xpeerlink-SEC-202
func (s Service) Hello(ctx context.Context, to party.Fingerprint, h party.LinkHello) ([]byte, party.MessageID, error) {
	var p party.Party
	err := s.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		p, err = s.Parties.ByFingerprint(r, to)
		return err
	})
	if errors.Is(err, ports.ErrNotFound) || (err == nil && !p.Active()) {
		return nil, party.MessageID{}, ErrNotPeer
	}
	if err != nil {
		return nil, party.MessageID{}, err
	}
	local, err := s.Kit.Local(ctx)
	if err != nil {
		return nil, party.MessageID{}, err
	}
	defer local.Destroy()
	now := s.Clock.Now()
	return local.Seal(p.Identity, h, now, now.Add(party.MaxHelloLifetime))
}

// VerifyHello implements peerport.Directory. A dialler's Hello is recorded in the
// replay log in the transaction that accepts it. An answer needs no record: it
// names the message id of a Hello this device just made.
//
// spec: SPO-Xpeerlink-SEC-202
func (s Service) VerifyHello(ctx context.Context, env []byte, from party.Fingerprint, want party.LinkHello) (party.MessageID, error) {
	local, err := s.Kit.Local(ctx)
	if err != nil {
		return party.MessageID{}, err
	}
	defer local.Destroy()
	now := s.Clock.Now()
	var id party.MessageID
	var sender party.Fingerprint
	known := false
	check := func(r ports.NamedReader) (partyport.OpenedEnvelope, error) {
		lookup, err := s.lookup(r)
		if err != nil {
			return nil, err
		}
		o, err := local.Open(env, lookup, now)
		if err != nil {
			return nil, err
		}
		id, sender, known = o.ID(), o.Sender().Fingerprint, true
		_, err = o.Admit(func(id party.MessageID) (bool, error) { return s.Replay.Seen(r, id, now) },
			func(p party.Party, t party.Type, b party.Body) error {
				h, ok := b.(party.LinkHello)
				switch {
				case !ok:
					return fmt.Errorf("%w: it is a %s", ErrBadHello, t)
				case p.Fingerprint != from:
					return fmt.Errorf("%w: its sender is not the party of the tunnel's node key", ErrBadHello)
				case h != want:
					return fmt.Errorf("%w: it names another tunnel or another question", ErrBadHello)
				}
				if err := party.CheckHelloExpiry(o.Created(), o.Expires()); err != nil {
					return err
				}
				return party.Authorise(p, t, party.Concern{})
			})
		return o, err
	}
	if want.Listener {
		err = s.Store.View(ctx, func(r ports.NamedReader) error { _, err := check(r); return err })
	} else {
		err = s.Store.Update(ctx, func(w ports.NamedWriter) error {
			o, err := check(w)
			if err != nil {
				return err
			}
			return s.Replay.Record(w, from, o.ID(), o.Expires(), now)
		})
	}
	if err == nil {
		return id, nil
	}
	if local.IsRefusal(err) || errors.Is(err, partyport.ErrReplay) || errors.Is(err, partyport.ErrReplayFull) {
		if rerr := s.refused(ctx, local, "link-hello-refused", err, sender, known); rerr != nil {
			return id, rerr
		}
	}
	return id, err
}

// refused records a refusal: among the security events when its sender is
// authenticated, else as noise (SPO-Xparty-INV-006, INV-023).
func (s Service) refused(ctx context.Context, local partyport.EnvelopeOpener, kind string, err error, sender party.Fingerprint, known bool) error {
	reason, fp, ok := local.Audit(err)
	if !ok && known {
		fp, ok, reason = sender, true, err.Error()
	}
	ev := party.Event{At: s.Clock.Now(), Kind: kind, Reason: reason}
	return s.Store.Update(ctx, func(w ports.NamedWriter) error {
		if !ok {
			return partylog.AppendNoise(w, ev)
		}
		ev.Peer = fp.String()
		return partylog.AppendRefusal(w, ev)
	})
}

// ---- cards -----------------------------------------------------------------------

// Peer returns an active party that can be a peer of the link, by local name.
func (s Service) Peer(ctx context.Context, name string) (party.Party, error) {
	var p party.Party
	err := s.Store.View(ctx, func(r ports.NamedReader) error {
		if _, _, err := s.own(r); err != nil {
			return err
		}
		var err error
		p, err = s.Parties.ByName(r, name)
		return err
	})
	switch {
	case errors.Is(err, ports.ErrNotFound) || (err == nil && !p.Active()):
		return p, fmt.Errorf("%s: %w", name, ErrNotPeer)
	case err == nil && !p.Linkable():
		return p, fmt.Errorf("%s: %w", name, ErrPeerNoNode)
	}
	return p, err
}

var errOtherMaker = errors.New("the card in the file was made by another party than the identity in it")

// ImportCard takes the card of an enrolled party: the address becomes a secret
// record and the dial key goes into the registry, in one transaction. A sealed
// card names the dial key and is recorded in the replay log; for one that is not
// sealed the key is derived from the two node keys, and only the signature of its
// content, under the identity that was enrolled, says whose address it is.
//
// spec: SPO-Xpeerlink-PRE-202, SPO-Xpeerlink-OUT-201, SPO-Xpeerlink-INV-207
func (s Service) ImportCard(ctx context.Context, file []byte) (party.Party, error) {
	c, err := ReadCard(s.Kit, file, s.Clock.Now())
	if err != nil {
		return party.Party{}, err
	}
	if !c.Sealed() {
		return s.importOpen(ctx, c)
	}
	doc, env := c.Document, c.Envelope
	local, err := s.Kit.Local(ctx)
	if err != nil {
		return party.Party{}, err
	}
	defer local.Destroy()
	now := s.Clock.Now()
	var out party.Party
	err = s.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, own, err := s.own(w)
		if err != nil {
			return err
		}
		lookup, err := s.lookup(w)
		if err != nil {
			return err
		}
		// the document only says whom to enrol; the card's own signature decides, and it
		// has to be the document's party: the operator was shown that one
		if p, ok := lookup(doc.Identity.Fingerprint()); !ok || !p.Active() {
			return ErrNotPeer
		}
		o, err := local.Open(env, lookup, now)
		if err != nil {
			return err
		}
		if seen, err := s.Replay.Seen(w, o.ID(), now); err != nil {
			return err
		} else if seen {
			return party.ErrOldCard
		}
		body, err := o.Admit(func(party.MessageID) (bool, error) { return false, nil }, // looked up above
			func(p party.Party, t party.Type, b party.Body) error {
				c, ok := b.(party.LinkCard)
				switch {
				case !ok:
					return fmt.Errorf("%w: it is a %s", ErrNotCard, t)
				case p.Fingerprint != doc.Identity.Fingerprint():
					return errOtherMaker
				case !p.Linkable():
					return ErrPeerNoNode
				case c.Node != *p.Identity.Node:
					return errors.New("the card names another node key than the identity you enrolled")
				}
				return party.Authorise(p, t, party.Concern{})
			})
		if err != nil {
			return err
		}
		card := body.(party.LinkCard)
		addr, err := s.Guard([]byte(card.Address))
		if err != nil {
			return err
		}
		defer addr.Destroy()
		if err := addr.Use(func(b []byte) error { return s.CheckAddress(b, card.Node) }); err != nil {
			return err
		}
		if out, err = s.Parties.SetLink(w, o.Sender().Name, party.LinkIdentity{Dial: card.Dial, Carded: o.Created()}, own.Node); err != nil {
			return err
		}
		if err := w.PutSecret(peerport.PeerAddress(out.Name), addr); err != nil {
			return err
		}
		if err := s.Replay.Record(w, out.Fingerprint, o.ID(), o.Expires(), now); err != nil {
			return err
		}
		return partylog.Append(w, party.Event{At: now, Kind: "link-card-imported", Peer: out.Fingerprint.String(), Detail: out.Name})
	})
	if err != nil && local.IsRefusal(err) {
		if rerr := s.refused(ctx, local, "link-card-refused", err, party.Fingerprint{}, false); rerr != nil {
			return out, errors.Join(err, rerr)
		}
	}
	return out, err
}

// OnRevoke forgets the address of a revoked party, in the revocation's
// transaction (parties.Revoke.Hooks).
//
// spec: SPO-Xpeerlink-SEC-204
func OnRevoke(w ports.NamedWriter, p party.Party) error {
	if err := forget(w, peerport.AnnouncedAddress(p.Fingerprint)); err != nil {
		return err
	}
	return forget(w, peerport.PeerAddress(p.Name))
}
