// Package idrotation is the rotation of an identity (SPO-Xparty-IF-008, INV-030 to
// INV-033, PR-006). Two halves: the rotating machine replaces its own identity and
// announces it (RotateIdentity); a peer stores the announcement as pending, and only the
// operator's confirmation replaces the enrollment (AcceptRotation).
package idrotation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/holding"
	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/partylog"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// Service rotates the identity of this device, and takes the rotations of its peers.
type Service struct {
	appmail.Intake
	// Registry applies an accepted rotation: party.Registry.Rotate, saved with Save.
	Registry partyport.PartyRegistry
	Signings Signings
	// Link moves the peer link to a node key that a rotation puts in place of
	// another. Without it no such rotation is accepted.
	Link partyport.PeerMover
}

var (
	localKeysRef = ports.NamedRef{Name: "local", Kind: ports.PartyKeys}
	localDocRef  = ports.NamedRef{Name: "local", Kind: ports.PartyIdentity}
)

// Rotation errors.
var (
	// ErrNoRotation: no announcement is pending for that party.
	ErrNoRotation = errors.New("no rotation announcement is pending for that party")
	// ErrRotationQueueFull: MaxPendingRotations are waiting already.
	ErrRotationQueueFull = appmail.NotNow("too many rotation announcements are waiting for a decision")
	// ErrRotationIdentityChanged: the workspace's identity is not the one the
	// rotation started from.
	ErrRotationIdentityChanged = errors.New("this workspace's identity changed while the rotation was being made: nothing was changed")
	// ErrRotationUndelivered: announcements of an earlier rotation wait in the
	// outbox. A second rotation would replace the identity they were sealed by
	// and no peer that has not received them could ever accept it.
	ErrRotationUndelivered = errors.New("the announcements of an earlier rotation have not been delivered yet")
	// ErrOldKeyUnavailable: the old identity cannot sign. There is no rotation
	// without it (SPO-Xparty-IF-008): enroll anew.
	ErrOldKeyUnavailable = errors.New("the old identity's private keys cannot be loaded, so there is no rotation: a statement signed by the old key cannot be made. Make a new identity (spo party init in a workspace without one) and have every peer enroll it from scratch")
)

// Announced is an announcement waiting for the operator, as stored.
type Announced struct {
	ID         string `json:"id"`   // hex message id of the announcement
	From       string `json:"from"` // hex fingerprint of the identity it replaces
	Statement  []byte `json:"statement"`
	ReceivedAt int64  `json:"receivedAt"`
	Via        string `json:"via"`
	// Disputed: one that it took the place of named another new identity.
	Disputed bool `json:"disputed,omitempty"`
}

// Signings is the signing coordination as a rotation reaches it, inside the
// transaction of the rotation: it keeps the announcements in the signer's record, and
// what it has open with an identity ends with that identity (SPO-Xparty-INV-033).
type Signings interface {
	Announced(r ports.NamedReader) ([]Announced, error)
	SaveAnnounced(w ports.NamedWriter, all []Announced) error
	// CloseRequests closes the requests that wait for a decision, those of one sender
	// or, for nil, all, and says how many.
	CloseRequests(w ports.NamedWriter, from *party.Fingerprint) (int, error)
	// VoidSlots takes the outstanding requests out of the open collections, those to
	// one party or, for nil, all, and says how many.
	VoidSlots(w ports.NamedWriter, to *party.Fingerprint, now time.Time) (int, error)
	// DropTo drops what waits in the outbox for a party and what is held of it.
	DropTo(w ports.NamedWriter, to party.Fingerprint) (int, error)
}

// Authorise is step 8 of SPO-Xparty-PRE-002 for a Rotation, in both
// roles: the sender is active, the statement is the sender's own (it names the
// sender's fingerprint as the identity it replaces: a statement about any
// other identity, one never enrolled included, is refused), and it verifies
// under the sender's enrolled signing key (SPO-Xparty-INV-031).
func (n Service) Authorise(now time.Time, sender party.Party, m party.RotationAnnouncement) error {
	if err := party.Authorise(sender, party.TypeRotation, party.Concern{}); err != nil {
		return err
	}
	r, err := n.Kit.ParseRotation(m.Statement)
	if err != nil {
		return fmt.Errorf("%w: %v", party.ErrInvalidBody, err)
	}
	if r.Old != sender.Fingerprint {
		return fmt.Errorf("%w: the statement replaces another identity than its sender's", party.ErrNotAuthorised)
	}
	if !party.NodeKeeps(sender.Identity.Node, r.New.Identity.Node) {
		return party.ErrRotationNodeKey
	}
	if err := r.Verify(sender.Identity.Ed25519, now); err != nil {
		return err
	}
	return r.VerifyAddress(m)
}

// Take is the one effect of a Rotation message: the statement is stored
// as pending, in the transaction that records the message id. The registry is
// not touched, whatever transport carried the message (SPO-Xparty-INV-031).
func (n Service) Take(w ports.NamedWriter, o partyport.OpenedEnvelope, m party.RotationAnnouncement, via envelopeport.TransportKind, now time.Time) (appmail.Handled, error) {
	h := appmail.Handled{Type: party.TypeRotation, Sender: o.Sender().Fingerprint, HasSender: true}
	all, err := n.Signings.Announced(w)
	if err != nil {
		return h, err
	}
	from := appmail.HexFP(o.Sender().Fingerprint)
	_, ps, err := n.Lookup(w)
	if err != nil {
		return h, err
	}
	// What can no longer be confirmed is dropped first: a sender that is revoked
	// or replaced, a statement that expired. Then the sender's own earlier one.
	live := map[string]bool{}
	for _, p := range n.pendingOf(all, ps, now) {
		live[appmail.HexFP(p.Old)] = true
	}
	for _, p := range all {
		if p.From == from || !live[p.From] {
			if err := n.dropAnnounced(w, p.From); err != nil {
				return h, err
			}
		}
	}
	r, err := n.Kit.ParseRotation(m.Statement)
	if err != nil {
		return h, appmail.Refused(err)
	}
	disputed := false
	for _, p := range all {
		if p.From == from && live[from] {
			was, err := n.Kit.ParseRotation(p.Statement)
			disputed = disputed || p.Disputed || err != nil || was.New.Identity.Fingerprint() != r.New.Identity.Fingerprint()
		}
	}
	all = slices.DeleteFunc(all, func(p Announced) bool { return p.From == from || !live[p.From] })
	if len(all) >= party.MaxPendingRotations {
		return h, appmail.Refused(ErrRotationQueueFull)
	}
	all = append(all, Announced{ID: appmail.HexID(o.ID()), From: from, Statement: m.Statement, ReceivedAt: now.Unix(), Via: via.String(), Disputed: disputed})
	if err := n.Accept(w, o, now, "a new identity: nothing changes until you confirm it"); err != nil {
		return h, err
	}
	if m.Address != "" && n.Link != nil {
		if err := n.Link.Keep(w, o.Sender().Fingerprint, m.Address); err != nil {
			return h, err
		}
	}
	if err := n.Signings.SaveAnnounced(w, all); err != nil {
		return h, err
	}
	ev := party.Event{At: now, Kind: "rotation-received"}
	ev.Peer, ev.Detail = o.Sender().Fingerprint.String(), "new identity "+r.New.Identity.Fingerprint().String()+" via "+via.String()+"; nothing changes until you confirm it"
	h.Effect = "rotation-pending"
	return h, partylog.Append(w, ev)
}

// PendingRotation is an announcement as the operator sees it. Nothing in it is
// trusted: the label is the new identity's owner's text.
type PendingRotation struct {
	Name       string // the local name of the identity it replaces
	Old        party.Fingerprint
	New        party.Identity
	Created    time.Time
	Expires    time.Time
	ReceivedAt time.Time
	Via        string
	// Roles and Scope are what the old identity has here, which a carried-over
	// scope would give the new one.
	Roles []party.Role
	Scope party.Scope
	// NewNode: the new identity replaces the node key that the old one has.
	NewNode bool
	// Disputed: it took the place of an announcement of another new identity, so two
	// hands may have the old key (SPO-Xparty-SEC-861).
	Disputed bool
}

func (n Service) pendingOf(all []Announced, ps []party.Party, now time.Time) []PendingRotation {
	var out []PendingRotation
	for _, p := range all {
		fp, err := appmail.FPOfHex(p.From)
		if err != nil {
			continue
		}
		i := slices.IndexFunc(ps, func(q party.Party) bool { return q.Fingerprint == fp && q.Active() })
		if i < 0 {
			continue // the identity it replaces is gone or revoked: nothing to confirm
		}
		r, err := n.Kit.ParseRotation(p.Statement)
		if err != nil || r.Verify(ps[i].Identity.Ed25519, now) != nil {
			continue
		}
		out = append(out, PendingRotation{Name: ps[i].Name, Old: fp, New: r.New.Identity, Created: r.Created, Expires: r.Expires,
			ReceivedAt: time.Unix(p.ReceivedAt, 0).UTC(), Via: p.Via, Disputed: p.Disputed, Roles: ps[i].Roles, Scope: ps[i].Scope,
			NewNode: ps[i].Identity.Node != nil && !party.SameNode(ps[i].Identity.Node, r.New.Identity.Node)})
	}
	slices.SortFunc(out, func(a, b PendingRotation) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// PendingRotations lists the announcements that wait for the operator: those
// whose old identity is still enrolled and active and whose statement still
// verifies.
func (n Service) PendingRotations(ctx context.Context) ([]PendingRotation, error) {
	var out []PendingRotation
	err := n.Store.View(ctx, func(r ports.NamedReader) error {
		all, err := n.Signings.Announced(r)
		if err != nil {
			return err
		}
		_, ps, err := n.Lookup(r)
		if err != nil {
			return err
		}
		out = n.pendingOf(all, ps, n.Clock.Now())
		return nil
	})
	return out, err
}

// RotationOf is the pending announcement of the party with that local name.
func (n Service) RotationOf(ctx context.Context, name string) (PendingRotation, error) {
	all, err := n.PendingRotations(ctx)
	if err != nil {
		return PendingRotation{}, err
	}
	for _, p := range all {
		if p.Name == name {
			return p, nil
		}
	}
	return PendingRotation{}, ErrNoRotation
}

// dropAnnounced forgets the address that came with an announcement of from.
func (n Service) dropAnnounced(w ports.NamedWriter, from string) error {
	fp, err := appmail.FPOfHex(from)
	if err != nil || n.Link == nil {
		return nil // nothing was kept
	}
	return n.Link.Drop(w, fp)
}

// movedTo prepares, before the transaction, how a party that replaces its node key is
// reached; nil when it keeps the key.
func (n Service) movedTo(ctx context.Context, name string) (partyport.PeerMove, error) {
	pr, err := n.RotationOf(ctx, name)
	if err != nil || !pr.NewNode || pr.New.Node == nil {
		return nil, nil // the transaction says what is wrong
	}
	if n.Link == nil {
		return nil, errors.New("this party replaces its tailcat node key, and nothing here can move its link to the new one: nothing was changed")
	}
	return n.Link.Prepare(ctx, pr.Old, *pr.New.Node)
}

// RotationAccepted is what AcceptRotation changed.
type RotationAccepted struct {
	// NewNode: the party has another node key than before. Reachable says that its
	// new address came with the announcement; without it a link card is needed, and
	// AddressErr is why an address that came was not used.
	NewNode, Reachable bool
	AddressErr         error
	Retired            party.Party // the old identity, revoked and renamed
	Party              party.Party // the new identity, active under the old local name
	// Voided is the number of slot requests and queued envelopes that were
	// addressed to the old identity and are dropped (SPO-Xparty-INV-033).
	VoidedSlots, DroppedEnvelopes, ClosedRequests int
	// EndedHolds are the hold grants that named the old identity. None is carried
	// over (SPO-Xmail-INV-028).
	EndedHolds []holding.Request
}

// AcceptRotation is SPO-Xparty-INV-032 as one store transaction: it re-checks
// the statement against the registry as it is now, replaces the enrollment
// (the old identity revoked and renamed, the new one active under the old local
// name and roles, with the scope only when a.CarryScope), voids what was
// addressed to the old identity (SPO-Xparty-INV-033) and removes the pending
// announcement. a.Confirmation is the first four groups of the new
// fingerprint as typed by the operator; nothing else accepts a rotation.
//
// spec: SPO-Xparty-INV-032, SPO-Xparty-INV-033, SPO-Xparty-PR-006
func (n Service) AcceptRotation(ctx context.Context, name string, a party.RotationAcceptance, hooks ...func(w ports.NamedWriter, retired, next party.Party) error) (RotationAccepted, error) {
	var res RotationAccepted
	now := n.Clock.Now()
	mv, err := n.movedTo(ctx, name)
	if err != nil {
		return res, err
	}
	if mv != nil {
		defer mv.Close()
	}
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		res = RotationAccepted{}
		all, err := n.Signings.Announced(w)
		if err != nil {
			return err
		}
		g, err := n.Registry.Load(w)
		if err != nil {
			return err
		}
		ps := g.Parties() // as it is before the change
		i := slices.IndexFunc(ps, func(q party.Party) bool { return q.Name == name })
		if i < 0 {
			return ports.ErrNotFound
		}
		old := ps[i]
		pi := slices.IndexFunc(all, func(p Announced) bool { return p.From == appmail.HexFP(old.Fingerprint) })
		if pi < 0 {
			return ErrNoRotation
		}
		r, err := n.Kit.ParseRotation(all[pi].Statement)
		if err != nil {
			return err
		}
		retired, next, err := g.Rotate(r, a, now)
		if err != nil {
			return err
		}
		if next.Proof != nil {
			// the wallet-key claim against the registry as it is in this
			// transaction (SPO-Xparty-INV-042, PRE-008): no pool id named in a
			// scope, fewer than 8 other active parties with the key; the old
			// identity counts as what it becomes, revoked
			after := slices.Clone(ps)
			after[i] = retired
			if _, err := peerproof.CheckClaim(next.Proof.WalletKey, next.Fingerprint, after); err != nil {
				return err
			}
			rv, err := parties.ReadRevokes(w)
			if err != nil {
				return err
			}
			if err := rv.Check(*next.Proof); err != nil {
				return err
			}
		}
		if old.Identity.Node != nil && !party.SameNode(old.Identity.Node, next.Identity.Node) {
			if mv == nil || mv.Node() != *next.Identity.Node {
				return ports.ErrConflict // another announcement came in meanwhile
			}
			raw, err := w.Get(localDocRef)
			if err != nil {
				return err
			}
			d, err := n.Kit.ParseDocument(raw)
			if err != nil {
				return err
			}
			if next, err = mv.Apply(w, g, d.Identity.Node, next, r.Created); err != nil {
				return err
			}
			res.NewNode, res.Reachable, res.AddressErr = true, next.Link != nil, mv.Refused()
		}
		if err := n.dropAnnounced(w, appmail.HexFP(old.Fingerprint)); err != nil {
			return err
		}
		if err := n.Registry.Save(w, g); err != nil {
			return err
		}
		res.Retired, res.Party = retired, next
		// What is assigned to the old identity follows the rotation, in the same
		// transaction (a coordinator moves the open slots of its collections).
		for _, h := range hooks {
			if err := h(w, retired, next); err != nil {
				return err
			}
		}
		all = slices.Delete(all, pi, pi+1)
		if err := n.Signings.SaveAnnounced(w, all); err != nil {
			return err
		}
		if res.ClosedRequests, err = n.Signings.CloseRequests(w, &old.Fingerprint); err != nil {
			return err
		}
		if res.VoidedSlots, err = n.Signings.VoidSlots(w, &old.Fingerprint, now); err != nil {
			return err
		}
		if res.EndedHolds, err = holding.GrantsWith(w, ps, old.Fingerprint); err != nil { // ps: from before the change
			return err
		}
		if res.DroppedEnvelopes, err = n.Signings.DropTo(w, old.Fingerprint); err != nil {
			return err
		}
		ev := party.Event{At: now, Kind: "party-rotated"}
		ev.Peer = old.Fingerprint.String()
		if res.NewNode {
			ev.Detail = "; new node key, its address " + map[bool]string{true: "came with it", false: "is not known"}[res.Reachable]
		}
		ev.Detail = fmt.Sprintf("%s: new identity %s; scope carried over: %v; slot requests voided %d, envelopes dropped %d, requests closed %d%s",
			name, next.Fingerprint, a.CarryScope, res.VoidedSlots, res.DroppedEnvelopes, res.ClosedRequests, ev.Detail)
		return partylog.Append(w, ev)
	})
	return res, err
}

// RejectRotation drops the pending announcement of a party. The enrollment is
// not touched.
func (n Service) RejectRotation(ctx context.Context, name string) error {
	return n.Store.Update(ctx, func(w ports.NamedWriter) error {
		all, err := n.Signings.Announced(w)
		if err != nil {
			return err
		}
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(ps, func(q party.Party) bool { return q.Name == name })
		if i < 0 {
			return ports.ErrNotFound
		}
		before := len(all)
		all = slices.DeleteFunc(all, func(p Announced) bool { return p.From == appmail.HexFP(ps[i].Fingerprint) })
		if len(all) == before {
			return ErrNoRotation
		}
		if err := n.dropAnnounced(w, appmail.HexFP(ps[i].Fingerprint)); err != nil {
			return err
		}
		if err := n.Signings.SaveAnnounced(w, all); err != nil {
			return err
		}
		ev := party.Event{At: n.Clock.Now(), Kind: "rotation-rejected"}
		ev.Peer, ev.Detail = ps[i].Fingerprint.String(), name
		return partylog.Append(w, ev)
	})
}

// RotationDone is what RotateIdentity did.
type RotationDone struct {
	Old, New  party.Fingerprint
	Document  []byte
	Announced []string // local names of the peers whose announcement waits in the outbox
	Delivered []string // local names of the peers whose device has it already
	// Dropped is what the outbox held and is gone; ClosedRequests the requests
	// waiting for a decision that are closed; VoidedSlots the requests of the
	// collections this machine coordinates that must be made again.
	Dropped, ClosedRequests, VoidedSlots int
	// EndedHolds are the hold grants of this device. They named its old identity and
	// are not carried over (SPO-Xmail-INV-028).
	EndedHolds []holding.Request
	// Checkpointed: the store folded its write-ahead log after the rotation, so
	// the replaced old keys do not linger in it. CheckpointErr is why it did not
	// (the rotation itself was committed). Both are false and nil for a store
	// that has no such log.
	Checkpointed  bool
	CheckpointErr error
}

// RotateIdentity replaces this workspace's own identity (SPO-Xparty-IF-008): a
// new one, a statement signed by the old key and
// the new key, and one announcement for each active enrolled party, sealed by
// the old identity. In one store transaction the new keys replace the old ones
// (the old private keys are gone with the commit), the outbox is emptied of
// what the old identity sealed or was to receive and holds the announcements
// instead, the requests waiting for a decision are closed, and the open
// collections lose their outstanding requests (SPO-Xparty-INV-033).
//
// spec: SPO-Xparty-IF-008, SPO-Xparty-INV-030, SPO-Xparty-INV-033
//
// The hooks run in the same transaction, after the check that the workspace's
// identity is still the old one: a hook's error rotates nothing. The wallet
// binding of this device follows the rotation this way (ownproof.OnRotated: it
// names the old device, so it is dropped).
func (n Service) RotateIdentity(ctx context.Context, label string, hooks ...func(w ports.NamedWriter, old, next party.Fingerprint) error) (RotationDone, error) {
	return n.RotateDelivering(ctx, label, nil, hooks...)
}

// RotateDelivering is RotateIdentity with a chance to hand the announcements over
// while this machine still has the old identity: the peer link knows this device
// by that identity, so afterwards it cannot carry them. deliver returns the ids of
// those that the recipient's device acknowledged; nil delivers none. It runs outside
// the transaction. Should the rotation fail after it, a peer holds an announcement
// of an identity that does not exist; it waits for a confirmation nobody can give,
// and the next announcement replaces it.
//
// spec: SPO-Xmail-IF-005
func (n Service) RotateDelivering(ctx context.Context, label string, deliver func(context.Context, []partyport.SealedAnnouncement) map[party.MessageID]bool,
	hooks ...func(w ports.NamedWriter, old, next party.Fingerprint) error) (RotationDone, error) {
	return n.RotateWith(ctx, partyport.RotateRequest{Label: label}, deliver, hooks...)
}

// RotateWith is RotateDelivering with the request: the label, and another node key
// with its address. A hook stores their private halves
// (peerlink.Service.ReplaceKeys). Its peers and time are set here.
//
// spec: SPO-Xparty-INV-107
func (n Service) RotateWith(ctx context.Context, req partyport.RotateRequest, deliver func(context.Context, []partyport.SealedAnnouncement) map[party.MessageID]bool,
	hooks ...func(w ports.NamedWriter, old, next party.Fingerprint) error) (RotationDone, error) {
	now := n.Clock.Now()
	var peers []party.Party
	if err := n.Store.View(ctx, func(r ports.NamedReader) error {
		if err := n.undeliveredRotations(r, now); err != nil {
			return err
		}
		_, ps, err := n.Lookup(r)
		for _, p := range ps {
			if p.Active() {
				peers = append(peers, p)
			}
		}
		return err
	}); err != nil {
		return RotationDone{}, err
	}
	req.Peers, req.Now = peers, now
	g, err := n.Kit.Rotate(ctx, req)
	if err != nil {
		return RotationDone{}, fmt.Errorf("%w (%v)", ErrOldKeyUnavailable, err)
	}
	defer g.Keys.Destroy()
	done := RotationDone{Old: g.Old, New: g.Identity.Fingerprint(), Document: g.Document}
	acked := map[party.MessageID]bool{}
	if deliver != nil {
		acked = deliver(ctx, g.Announcements)
	}
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		cur, err := w.Get(localDocRef)
		if err != nil {
			return err
		}
		d, err := n.Kit.ParseDocument(cur)
		if err != nil {
			return err
		}
		if d.Identity.Fingerprint() != g.Old {
			return ErrRotationIdentityChanged
		}
		if err := n.undeliveredRotations(w, now); err != nil {
			return err
		}
		for _, h := range hooks {
			if err := h(w, g.Old, g.Identity.Fingerprint()); err != nil {
				return err
			}
		}
		if done.EndedHolds, err = holding.GrantsWith(w, peers, party.Fingerprint{}); err != nil {
			return err
		}
		if err := w.PutSecret(localKeysRef, g.Keys); err != nil {
			return err
		}
		if err := w.Put(localDocRef, g.Document); err != nil {
			return err
		}
		if done.ClosedRequests, err = n.Signings.CloseRequests(w, nil); err != nil {
			return err
		}
		if done.VoidedSlots, err = n.Signings.VoidSlots(w, nil, now); err != nil {
			return err
		}
		// What is done stays listed; nothing of it is sent.
		if err := n.Change(w, func(b *mail.Outbox) (bool, error) { done.Dropped = b.ReplaceIdentity(); return true, nil }); err != nil {
			return err
		}
		var items []mail.OutItem
		ids := map[string]bool{}
		for _, a := range g.Announcements {
			items = append(items, mail.OutItem{ID: appmail.HexID(a.ID), To: appmail.HexFP(a.To), Type: string(party.TypeRotation), Expires: a.Expires.Unix(), Envelope: a.Envelope})
			ids[appmail.HexID(a.ID)] = acked[a.ID]
			for _, p := range peers {
				if p.Fingerprint == a.To {
					if acked[a.ID] {
						done.Delivered = append(done.Delivered, p.Name)
						continue
					}
					done.Announced = append(done.Announced, p.Name)
				}
			}
		}
		if err := n.Announce(w, now, g.Old, func(id string) bool { return ids[id] }, items...); err != nil {
			return err
		}
		ev := party.Event{At: now, Kind: "identity-rotated"}
		ev.Detail = fmt.Sprintf("%s to %s; %d announcement(s) sealed; %d queued envelope(s) dropped; %d request(s) closed; %d outstanding slot request(s) voided",
			g.Old, g.Identity.Fingerprint(), len(items), done.Dropped, done.ClosedRequests, done.VoidedSlots)
		if req.NewNode != nil {
			ev.Detail += "; new node key"
		}
		return partylog.Append(w, ev)
	})
	if err == nil {
		// The replaced record of the old private keys may still be in the store's
		// write-ahead log; fold the log (a store without one has no such method).
		if c, ok := n.Store.(ports.WALCheckpointer); ok {
			if done.CheckpointErr = c.CheckpointWAL(ctx); done.CheckpointErr == nil {
				done.Checkpointed = true
			}
		}
	}
	return done, err
}

// undeliveredRotations refuses, with ErrRotationUndelivered, while an
// announcement of an earlier rotation is still waiting in the outbox and has
// not expired.
func (n Service) undeliveredRotations(r ports.NamedReader, now time.Time) error {
	b, err := n.Read(r)
	if err != nil {
		return err
	}
	waiting := b.Undelivered(now)
	if waiting == 0 {
		return nil
	}
	return fmt.Errorf("%w: %d announcement(s) wait in the outbox. Deliver them first, by file: spo outbox export DIR. (The peer link cannot carry them after the rotation: a peer that has not accepted it still knows the replaced identity. spo party rotate --link sends them over the link before the identity changes.) Rotating again now would replace the identity they were sealed by, and every peer that has not received them could never accept either rotation. The announcements are valid for %d days from the rotation; after that they cannot be made again (the old private key is gone) and the peers that missed them must enroll this identity from scratch",
		ErrRotationUndelivered, waiting, int(RotationAnnouncementLifetime/(24*time.Hour)))
}

// RotationAnnouncementLifetime is how long an announcement can be delivered:
// the envelope's expiry, which only the replaced identity could extend.
const RotationAnnouncementLifetime = 7 * 24 * time.Hour
