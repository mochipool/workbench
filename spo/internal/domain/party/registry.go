package party

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// ErrUnknownParty: no enrolled party has that name or fingerprint.
var ErrUnknownParty = errors.New("party: not enrolled")

// Registry is every party the operator enrolled, revoked ones included: the root
// through which the set changes. Each change is checked against the whole set
// before it is made, and one that is refused changes nothing. What holds between
// the parties after a change:
//
//   - no two have one fingerprint, and no two one local name;
//   - a node key, listen or dial, names one active party (SPO-Xparty-INV-018,
//     SPO-Xpeerlink-PRE-202);
//   - a rotation leaves exactly one of the two identities active (INV-032).
//
// A registry that is read is not checked again: a record an older version wrote
// under a weaker rule loads, and the rule applies to the next change of it.
//
// The rules that need more than the registry stay with the use case that has it:
// the cold-key rule and the claims on a wallet key (package peerproof), and the
// revokes.
type Registry struct{ parties []Party }

// NewRegistry is the registry as stored.
func NewRegistry(ps []Party) *Registry { return &Registry{parties: slices.Clone(ps)} }

// Parties lists every party, in no order.
func (g *Registry) Parties() []Party { return slices.Clone(g.parties) }

func (g *Registry) named(name string) (int, error) {
	if i := slices.IndexFunc(g.parties, func(p Party) bool { return p.Name == name }); i >= 0 {
		return i, nil
	}
	return -1, ErrUnknownParty
}

// Enroll adds the party of an enrollment (the function Enroll has the checks).
//
// spec: SPO-Xparty-IF-002, SPO-Xparty-INV-018
func (g *Registry) Enroll(e Enrollment, now time.Time) (Party, error) {
	p, err := Enroll(e, g.parties, now)
	if err != nil {
		return Party{}, err
	}
	g.parties = append(g.parties, p)
	return p, nil
}

// Add takes a party record that was built elsewhere. It checks the record against
// the set and not how the operator confirmed it; enrollment is Enroll.
func (g *Registry) Add(p Party) error {
	if err := fits(p, g.parties); err != nil {
		return err
	}
	g.parties = append(g.parties, p)
	return nil
}

// Revoke sets the named party to revoked.
//
// spec: SPO-Xparty-IF-003
func (g *Registry) Revoke(name string) (Party, error) {
	i, err := g.named(name)
	if err != nil {
		return Party{}, err
	}
	p, err := Revoke(g.parties[i])
	if err != nil {
		return p, err
	}
	g.parties[i] = p
	return p, nil
}

// Rotate applies a rotation statement as the operator decided.
//
// spec: SPO-Xparty-INV-032
func (g *Registry) Rotate(r Rotation, a RotationAcceptance, now time.Time) (retired, next Party, err error) {
	if retired, next, err = ApplyRotation(r, a, g.parties, now); err != nil {
		return Party{}, Party{}, err
	}
	return retired, next, g.Replace(r.Old, retired, next)
}

// Replace puts retired, the identity old revoked and renamed, in the place of old
// and adds next: the two records that ApplyRotation returned.
//
// spec: SPO-Xparty-INV-032
func (g *Registry) Replace(old Fingerprint, retired, next Party) error {
	at := slices.IndexFunc(g.parties, func(p Party) bool { return p.Fingerprint == old })
	if at < 0 {
		return ErrUnknownParty
	}
	if retired.Fingerprint != old || retired.Active() || !next.Active() {
		return errors.New("party: a rotation leaves the old identity revoked and the new one active")
	}
	ps := slices.Delete(slices.Clone(g.parties), at, at+1)
	for _, p := range []Party{retired, next} {
		if err := fits(p, ps); err != nil {
			return err
		}
		ps = append(ps, p)
	}
	g.parties = ps
	return nil
}

// ChangeScope replaces what the named party may ask of us as a coordinator. The
// scope must be one that enrollment takes. A request already received is checked
// against the scope as it is when the operator approves it (SPO-Xparty-INV-016).
//
// spec: SPO-Xparty-INV-010, SPO-Xparty-INV-402
func (g *Registry) ChangeScope(name string, s Scope) (Party, error) {
	i, err := g.named(name)
	if err != nil {
		return Party{}, err
	}
	if s, err = scopeFor(g.parties[i].Roles, s); err != nil {
		return g.parties[i], err
	}
	g.parties[i].Scope = s
	return g.parties[i], nil
}

// SetUntil gives the named party access until that time, or, for zero, with no end. A
// party whose time was over is active again: its fingerprint was compared when it was
// enrolled. A revoked one stays revoked.
//
// spec: SPO-Xparty-INV-404
func (g *Registry) SetUntil(name string, until, now time.Time) (Party, error) {
	i, err := g.named(name)
	if err != nil {
		return Party{}, err
	}
	p := g.parties[i]
	if p.State == StateRevoked {
		return p, ErrAlreadyRevoked
	}
	if err := CheckUntil(until, now); err != nil {
		return p, err
	}
	p.State, p.Until = StateActive, time.Time{}
	if !until.IsZero() {
		p.Until = until.UTC().Truncate(time.Second)
	}
	others := slices.Delete(slices.Clone(g.parties), i, i+1)
	if err := fits(p, others); err != nil {
		return g.parties[i], err // another party took its node key meanwhile
	}
	g.parties[i] = p
	return p, nil
}

// RecordProof replaces the wallet proof of the named party; nil clears it. The
// caller verified the evidence and the claim on the wallet key (package
// peerproof); that the proof is of this party's device is checked here.
//
// spec: SPO-Xparty-OUT-007
func (g *Registry) RecordProof(name string, r *WalletProof) (Party, error) {
	i, err := g.named(name)
	if err != nil {
		return Party{}, err
	}
	if err := CheckWalletProof(r, g.parties[i].Fingerprint); err != nil {
		return g.parties[i], err
	}
	g.parties[i].Proof = r.Clone()
	return g.parties[i], nil
}

// RecordLink records what the named party's link card said. own is this device's
// listen key. It refuses a dial key that names anyone else and a card that is not
// newer than the recorded one.
//
// spec: SPO-Xpeerlink-OUT-201, SPO-Xpeerlink-PRE-202
func (g *Registry) RecordLink(name string, l LinkIdentity, own *NodeKey) (Party, error) {
	i, err := g.named(name)
	if err != nil {
		return Party{}, err
	}
	p := g.parties[i]
	if err := CheckDialKey(l.Dial, p.Fingerprint, own, g.parties); err != nil {
		return p, err
	}
	l.Carded = l.Carded.UTC().Truncate(time.Second)
	if p.Link != nil && !l.Carded.After(p.Link.Carded) {
		return p, ErrOldCard
	}
	g.parties[i].Link = &l
	return g.parties[i], nil
}

// Relink gives every active party that has a dial key the one of dials, and takes it
// from every other: this device has another listen key, own, and the old dial keys
// were derived from the one before.
//
// spec: SPO-Xpeerlink-INV-208, SPO-Xpeerlink-PRE-202
func (g *Registry) Relink(dials map[Fingerprint]NodeKey, own NodeKey) error {
	ps := slices.Clone(g.parties)
	for i := range ps {
		k, ok := dials[ps[i].Fingerprint]
		if ok && ps[i].Link != nil && ps[i].Active() {
			ps[i].Link = &LinkIdentity{Dial: k, Carded: ps[i].Link.Carded}
		} else {
			ps[i].Link = nil
		}
	}
	for _, p := range ps {
		if p.Link != nil {
			if err := CheckDialKey(p.Link.Dial, p.Fingerprint, &own, ps); err != nil {
				return err
			}
		}
	}
	g.parties = ps
	return nil
}

// fits checks a record against the others.
func fits(p Party, others []Party) error {
	for _, q := range others {
		if q.Fingerprint == p.Fingerprint {
			return ErrAlreadyEnrolled
		}
		if q.Name == p.Name {
			return ErrNameTaken
		}
	}
	if !p.Active() {
		return nil // a revoked record holds no key
	}
	if p.Identity.Node != nil {
		if err := keyFree(*p.Identity.Node, p.Fingerprint, others); err != nil {
			return err
		}
	}
	if p.Link != nil {
		return keyFree(p.Link.Dial, p.Fingerprint, others)
	}
	return nil
}

// keyFree refuses a node key that an active party other than of holds, as its
// listen key or as its dial key.
func keyFree(k NodeKey, of Fingerprint, ps []Party) error {
	for _, q := range ps {
		if q.Fingerprint != of && q.Active() && q.holdsNodeKey(k) {
			return fmt.Errorf("%w: %s", ErrNodeKeyInUse, q.Name)
		}
	}
	return nil
}
