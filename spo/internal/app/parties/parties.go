// Package parties holds the use cases that manage who the other parties are:
// create the local identity, export it, enroll another party, revoke one,
// list them (spec/extensions/Xparty.md, "Party identity" and "Enrollment").
//
// Every change to the registry is one Store.Update, together with the audit
// event that records it.
//
// Not done: `party rotate` (SPO-Xparty-IF-008). A rotation
// needs a statement signed by the old key and a second confirmation on the
// peer; it is a separate change and waived in spo/spec-coverage.toml.
package parties

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

var (
	localKeys = ports.NamedRef{Name: "local", Kind: ports.PartyKeys}
	localDoc  = ports.NamedRef{Name: "local", Kind: ports.PartyIdentity}
)

// Refusals.
var (
	// ErrIdentityExists: the workspace already has an identity; replacing it
	// would orphan every peer that enrolled it.
	ErrIdentityExists = errors.New("this workspace already has a party identity")
	// ErrNoIdentity: there is no local identity to export.
	ErrNoIdentity = party.ErrNoIdentity
	// ErrOwnIdentity: a party cannot enroll itself.
	ErrOwnIdentity = errors.New("that identity document is this workspace's own")
	// ErrBadPool: a pool is not a pool id.
	ErrBadPool = party.ErrBadPool
	// ErrScopeMoved: the party or its scope changed after the operator saw it.
	ErrScopeMoved = errors.New("the party's scope changed while you decided, so nothing was changed: run the command again")
)

// InitIdentity creates the local identity: an Ed25519 and an X25519 key pair
// in guarded memory, stored as a Secret record, and the signed public
// document (SPO-Xparty-INV-001, INV-003). It refuses when one exists.
type InitIdentity struct {
	Store ports.NamedStore
	Kit   partyport.IdentityKit
	Clock ports.Clock
}

// InitRequest names the identity. The label is shown to peers and not
// trusted by them.
type InitRequest struct {
	Label string
	// Node is the tailcat node public key to publish, nil for none.
	Node *party.NodeKey
}

// InitResult carries the public document and the fingerprint to read out to
// the other party.
type InitResult struct {
	Fingerprint party.Fingerprint
	Document    []byte
}

// Run creates the identity.
//
// spec: SPO-Xparty-INV-001, SPO-Xparty-INV-002, SPO-Xparty-INV-003
func (uc InitIdentity) Run(ctx context.Context, req InitRequest) (InitResult, error) {
	g, err := uc.Kit.Generate(req.Label, req.Node, uc.Clock.Now())
	if err != nil {
		return InitResult{}, err
	}
	defer g.Keys.Destroy()
	err = uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		for _, ref := range []ports.NamedRef{localKeys, localDoc} {
			if ok, err := w.Exists(ref); err != nil {
				return err
			} else if ok {
				return ErrIdentityExists
			}
		}
		if err := w.PutSecret(localKeys, g.Keys); err != nil {
			return err
		}
		return w.Put(localDoc, g.Document)
	})
	if err != nil {
		return InitResult{}, err
	}
	return InitResult{Fingerprint: g.Identity.Fingerprint(), Document: g.Document}, nil
}

// ExportIdentity returns the local public identity document
// (SPO-Xparty-IF-001): it holds no secret and no tailcat address.
type ExportIdentity struct {
	Store ports.NamedStore
	Kit   partyport.IdentityKit
}

// Run reads the stored document and checks it is well formed and signed
// before handing it out.
//
// spec: SPO-Xparty-IF-001
func (uc ExportIdentity) Run(ctx context.Context) (InitResult, error) {
	var raw []byte
	err := uc.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		raw, err = r.Get(localDoc)
		return err
	})
	if errors.Is(err, ports.ErrNotFound) {
		return InitResult{}, ErrNoIdentity
	}
	if err != nil {
		return InitResult{}, err
	}
	doc, err := uc.Kit.ParseDocument(raw)
	if err != nil {
		return InitResult{}, err
	}
	if err := doc.Verify(); err != nil {
		return InitResult{}, err
	}
	return InitResult{Fingerprint: doc.Identity.Fingerprint(), Document: raw}, nil
}

// Enroll records another party (SPO-Xparty-IF-002). The operator reads the
// fingerprint from the document, hears the other party read theirs out over
// another channel, and types the first four groups (PR-001): Inspect gives
// what to show (the last four groups, not the first four), Run takes what was
// typed and compares it with the document.
type Enroll struct {
	Store    ports.NamedStore
	Kit      partyport.IdentityKit
	Registry partyport.PartyRegistry
	Clock    ports.Clock
	// Proof checks a binding given with the document (SPO-Xparty-PRE-008); its
	// zero value refuses every binding and leaves enrollment without one as it
	// was.
	Proof ProofCheck
}

// Inspection is what the operator is shown before typing the groups. It
// holds the label, the roles being requested and only the last four groups of
// the fingerprint: the first four are typed from what the other party reads
// out, so they must not be on the screen to be copied (SPO-Xparty-PR-001).
type Inspection struct {
	Label     string // chosen by its owner, not trusted
	Roles     []party.Role
	LastGroup string // the last four groups of the fingerprint
	HasNode   bool
}

// Inspect parses a document and verifies its signature (SPO-Xparty-PRE-001),
// so that nothing is shown for a document that does not verify.
//
// spec: SPO-Xparty-PRE-001, SPO-Xparty-PR-001
func (uc Enroll) Inspect(raw []byte, roles []party.Role) (Inspection, error) {
	doc, err := uc.Kit.ParseDocument(raw)
	if err != nil {
		return Inspection{}, err
	}
	if err := doc.Verify(); err != nil {
		return Inspection{}, err
	}
	return Inspection{Label: doc.Identity.Label, Roles: roles, LastGroup: doc.Identity.Fingerprint().Tail(), HasNode: doc.Identity.Node != nil}, nil
}

// EnrollRequest is the operator's enrollment.
type EnrollRequest struct {
	Document []byte
	Name     string // local name
	Roles    []party.Role
	// KeyRoles, Pools and Unscoped are the party's scope
	// (SPO-Xparty-INV-010), required for a coordinator or a signer. There is
	// no default: KeyRoles are which of the key roles a request between us
	// may name (for a coordinator, which of this machine's keys it may ask
	// for); Pools are pool ids, "pool1..." or 56 hexadecimal characters, that
	// a body may concern; Unscoped allows a body that concerns no pool.
	KeyRoles []custody.Role
	Pools    []string
	Unscoped bool
	// Wallets are the script hashes of the shared wallets of this machine that the
	// party may ask a payment out of (SPO-Xparty-SEC-866).
	Wallets [][28]byte
	// Confirmation is the first four groups of the fingerprint as the
	// operator typed them. There is no default (SPO-Xparty-PR-001).
	Confirmation string
	// Binding is the party's binding, given with the document; nil enrolls it
	// with no wallet proof.
	Binding *BindingEvidence
	// Until ends the enrollment by itself; zero is no end.
	Until time.Time
}

// Run enrolls the party and records the audit event in one transaction.
//
// spec: SPO-Xparty-PRE-001, SPO-Xparty-PR-001, SPO-Xparty-OUT-001, SPO-Xparty-INV-004, SPO-Xparty-IF-002
func (uc Enroll) Run(ctx context.Context, req EnrollRequest) (party.Party, error) {
	doc, err := uc.Kit.ParseDocument(req.Document)
	if err != nil {
		return party.Party{}, err
	}
	scope, err := party.NewScope(req.KeyRoles, req.Pools, req.Unscoped, req.Wallets...)
	if err != nil {
		return party.Party{}, err
	}
	now := uc.Clock.Now()
	var pre peerproof.Evidence
	if req.Binding != nil {
		// the binding and the role history first, outside the transaction (the
		// history is read from the key index); the registry is checked inside
		if pre, err = uc.Proof.verifyNoStore(ctx, req.Binding, doc.Identity.Fingerprint(), now); err != nil {
			return party.Party{}, err
		}
	}
	var out party.Party
	err = uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		// A party does not enroll itself.
		if own, err := w.Get(localDoc); err == nil {
			if d, err := uc.Kit.ParseDocument(own); err == nil && d.Identity.Fingerprint() == doc.Identity.Fingerprint() {
				return ErrOwnIdentity
			}
		} else if !errors.Is(err, ports.ErrNotFound) {
			return err
		}
		reg, err := uc.Registry.Load(w)
		if err != nil {
			return err
		}
		e := party.Enrollment{Document: doc, Name: req.Name, Roles: req.Roles, Scope: scope, Confirmation: req.Confirmation, Until: req.Until}
		if req.Binding != nil {
			e.Proof = &pre.Proof
		}
		p, err := reg.Enroll(e, now)
		if err != nil {
			return err
		}
		if p.Proof != nil {
			if _, err := peerproof.CheckClaim(p.Proof.WalletKey, p.Fingerprint, reg.Parties()); err != nil {
				return err
			}
			rv, err := ReadRevokes(w)
			if err != nil {
				return err
			}
			if err := rv.Check(*p.Proof); err != nil {
				return err
			}
		}
		if err := uc.Registry.Save(w, reg); err != nil {
			return err
		}
		out = p
		detail := fmt.Sprintf("%s roles=%v key roles=%v pools=%v unscoped=%v", p.Name, p.Roles, p.Scope.KeyRoles, p.Scope.Pools, p.Scope.Unscoped)
		if len(p.Scope.Wallets) > 0 {
			detail += fmt.Sprintf(" shared wallets=%x", p.Scope.Wallets)
		}
		if !p.Until.IsZero() {
			detail += fmt.Sprintf(" until=%d", p.Until.Unix())
		}
		if p.Proof != nil {
			detail += fmt.Sprintf(" wallet key=%x until=%d", p.Proof.WalletKey[:], p.Proof.Until)
		}
		return AppendEvent(w, Event{At: now, Kind: "party-enrolled", Peer: p.Fingerprint.String(), Detail: detail})
	})
	return out, err
}

// Access says until when an enrolled party is let in (SPO-Xparty-INV-404).
type Access struct {
	Store    ports.NamedStore
	Registry partyport.PartyRegistry
	Clock    ports.Clock
}

// Run gives the named party access until that time, zero for no end.
//
// spec: SPO-Xparty-INV-404
func (uc Access) Run(ctx context.Context, name string, until time.Time) (out party.Party, err error) {
	err = uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		reg, err := uc.Registry.Load(w)
		if err != nil {
			return err
		}
		now := uc.Clock.Now()
		p, err := reg.SetUntil(name, until, now)
		if err != nil {
			return notFound(err)
		}
		if err := uc.Registry.Save(w, reg); err != nil {
			return err
		}
		out = p
		detail := p.Name + " with no end"
		if !p.Until.IsZero() {
			detail = fmt.Sprintf("%s until=%d", p.Name, p.Until.Unix())
		}
		return AppendEvent(w, Event{At: now, Kind: "party-access", Peer: p.Fingerprint.String(), Detail: detail})
	})
	return out, err
}

// Revoke sets a party to revoked (SPO-Xparty-IF-003, INV-005): its envelopes
// are refused from the moment the record commits, including ones created
// before. Open collections keep the witnesses already verified; the hooks
// unassign the unfilled slots that were assigned to the party, in the same
// transaction.
type Revoke struct {
	Store    ports.NamedStore
	Registry partyport.PartyRegistry
	Clock    ports.Clock
	// Hooks run inside the transaction with the revoked party, so that
	// whatever refers to it by name (witness collections, queued
	// envelopes) changes with it. multisig.Coordinator.OnRevoke is one.
	Hooks []func(w ports.NamedWriter, revoked party.Party) error
}

// Run revokes the party named locally.
//
// spec: SPO-Xparty-IF-003, SPO-Xparty-INV-005, SPO-Xparty-OUT-004
func (uc Revoke) Run(ctx context.Context, name string) (party.Party, error) {
	var out party.Party
	err := uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		reg, err := uc.Registry.Load(w)
		if err != nil {
			return err
		}
		p, err := reg.Revoke(name)
		if err != nil {
			return notFound(err)
		}
		if err := uc.Registry.Save(w, reg); err != nil {
			return err
		}
		for _, h := range uc.Hooks {
			if err := h(w, p); err != nil {
				return err
			}
		}
		out = p
		return AppendEvent(w, Event{At: uc.Clock.Now(), Kind: "party-revoked", Peer: p.Fingerprint.String(), Detail: p.Name})
	})
	return out, err
}

// notFound is the store's word for a party that is not there.
func notFound(err error) error {
	if errors.Is(err, party.ErrUnknownParty) {
		return ports.ErrNotFound
	}
	return err
}

// ChangeScope replaces what an enrolled coordinator may ask of this machine
// (SPO-Xparty-INV-010). Propose says what would change, for the operator to
// decide on; Run makes that change and no other.
type ChangeScope struct {
	Store    ports.NamedStore
	Registry partyport.PartyRegistry
	Clock    ports.Clock
}

// ScopeChange is a change as the operator sees it before it is made.
type ScopeChange struct {
	Party party.Party // as it is, with its present scope
	Next  party.Scope
	// Widens: Next allows something the present scope does not, which the
	// operator must confirm.
	Widens bool
}

// Propose checks the new scope and returns the change. Nothing is stored.
func (uc ChangeScope) Propose(ctx context.Context, name string, next party.Scope) (ScopeChange, error) {
	var out ScopeChange
	err := uc.Store.View(ctx, func(r ports.NamedReader) error {
		cur, err := uc.Registry.ByName(r, name)
		if err != nil {
			return err
		}
		reg, err := uc.Registry.Load(r)
		if err != nil {
			return err
		}
		after, err := reg.ChangeScope(name, next)
		if err != nil {
			return notFound(err)
		}
		out = ScopeChange{Party: cur, Next: after.Scope, Widens: cur.Scope.WidenedBy(after.Scope)}
		return nil
	})
	return out, err
}

// Run makes the change with its audit event, in one transaction. It refuses when
// the party is no longer as the operator saw it: what was a narrowing may be a
// widening by now.
//
// spec: SPO-Xparty-INV-010, SPO-Xparty-INV-402
func (uc ChangeScope) Run(ctx context.Context, c ScopeChange) (party.Party, error) {
	var out party.Party
	err := uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		cur, err := uc.Registry.ByName(w, c.Party.Name)
		if err != nil {
			return err
		}
		if cur.Fingerprint != c.Party.Fingerprint || !cur.Scope.Equal(c.Party.Scope) {
			return ErrScopeMoved
		}
		reg, err := uc.Registry.Load(w)
		if err != nil {
			return err
		}
		if out, err = reg.ChangeScope(cur.Name, c.Next); err != nil {
			return notFound(err)
		}
		if err := uc.Registry.Save(w, reg); err != nil {
			return err
		}
		return AppendEvent(w, Event{At: uc.Clock.Now(), Kind: "party-scope-changed", Peer: out.Fingerprint.String(),
			Detail: out.Name + ": " + ScopeText(out.Scope)})
	})
	return out, err
}

// ScopeText is a scope in words, for the operator and the audit events.
func ScopeText(s party.Scope) string {
	if s.Empty() {
		return "nothing (no key role, or neither a pool nor a shared wallet nor unscoped)"
	}
	t := fmt.Sprintf("key roles %v, pools %v", s.KeyRoles, s.Pools)
	if len(s.Wallets) > 0 {
		t += fmt.Sprintf(", shared wallets with the script %x", s.Wallets)
	}
	if s.Unscoped {
		t += ", UNSCOPED"
	}
	return t
}

// List shows the enrolled parties, by local name.
type List struct {
	Store    ports.NamedStore
	Registry partyport.PartyRegistry
}

// Run reads the registry.
func (uc List) Run(ctx context.Context) ([]party.Party, error) {
	var out []party.Party
	err := uc.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		out, err = uc.Registry.List(r)
		return err
	})
	slices.SortFunc(out, func(a, b party.Party) int { return strings.Compare(a.Name, b.Name) })
	return out, err
}
