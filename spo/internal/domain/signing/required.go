package signing

import (
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
)

// Refusals of a set of slots.
var (
	// ErrNotRequired: a slot asks for a key that the transaction does not.
	ErrNotRequired = errors.New("the transaction does not ask for this signature")
	// ErrMissingSigner: the transaction asks for a key that no slot has.
	ErrMissingSigner = errors.New("the transaction asks for a signature that no slot is for")
)

// Required is who has to sign a transaction, read from the transaction itself.
//
// What a body does not say stays the word of whoever built it: the keys that the
// spent inputs belong to. A body names an input by the transaction that made it and
// not by its address, so a slot of a paying key passes unproven, which is one more
// reason why such a slot is signed by file, by somebody who reads the review.
type Required struct {
	read    bool
	keys    []custody.RequiredKey
	members map[custody.Role]map[chain.KeyHash]bool // of the scripts the body names
	scripts []nativescript.Script                   // all that are beside the body
	hashes  [][28]byte                              // of each script, in the same order
}

// OneScript is the hash of the one native script beside the body, when there is
// exactly one: the shared wallet's of a collection that its members sign.
func (r Required) OneScript() ([28]byte, bool) {
	if len(r.hashes) != 1 {
		return [28]byte{}, false
	}
	return r.hashes[0], true
}

// Unchecked is the answer where no reader of transactions is wired.
var Unchecked = Required{}

// RequiredBy reads who signs from the credentials that the body names and the native
// scripts beside it. A script is the word of whoever made the transaction, so it
// counts only under the hash that the body names (SPO-Xparty-SEC-303).
//
// spec: SPO-Xparty-SEC-841
func RequiredBy(keys []custody.RequiredKey, scripts [][]byte) (Required, error) {
	r := Required{read: true, keys: keys, members: map[custody.Role]map[chain.KeyHash]bool{}}
	for _, raw := range scripts {
		s, err := nativescript.Parse(raw)
		if err != nil {
			return Required{}, err
		}
		r.scripts = append(r.scripts, s)
		h := nativescript.Hash(0, raw)
		r.hashes = append(r.hashes, h)
		for _, k := range keys {
			if !k.Script || k.Hash != h {
				continue
			}
			if r.members[k.Role] == nil {
				r.members[k.Role] = map[chain.KeyHash]bool{}
			}
			addKeys(r.members[k.Role], s)
		}
	}
	return r, nil
}

func addKeys(to map[chain.KeyHash]bool, s nativescript.Script) {
	if s.Kind == nativescript.Sig {
		to[chain.KeyHash(s.Key)] = true
	}
	for _, sub := range s.Subs {
		addKeys(to, sub)
	}
}

// Check compares the slots with what the transaction asks for. Every key that it
// names has a slot, a key that it names as a cold one has a slot of that role (a
// cold key cannot pass for another, which would travel), and no slot asks a stake,
// cold or voting key for a signature that has nothing to do with it.
//
// spec: SPO-Xparty-SEC-841, SPO-Xparty-SEC-842
func (r Required) Check(slots []Slot) error {
	if !r.read {
		return nil
	}
	for _, k := range r.keys {
		if k.Script || k.Optional {
			continue
		}
		found := false
		for _, s := range slots {
			found = found || s.KeyHash == chain.KeyHash(k.Hash)
		}
		if !found {
			return fmt.Errorf("%w: the %s key %x", ErrMissingSigner, roleWord(k.Role), k.Hash[:])
		}
	}
	for _, s := range slots {
		named := s.Role == custody.RolePayment || r.members[s.Role][s.KeyHash]
		for _, k := range r.keys {
			if k.Script || chain.KeyHash(k.Hash) != s.KeyHash {
				continue
			}
			if k.Role.IsCold() && k.Role != s.Role {
				return fmt.Errorf("%w: slot %q calls the %s key a %s key", ErrMalformed, s.Name, roleWord(k.Role), roleWord(s.Role))
			}
			named = named || k.Role == "" || k.Role == s.Role
		}
		if !named {
			return fmt.Errorf("%w: slot %q (%s key)", ErrNotRequired, s.Name, roleWord(s.Role))
		}
	}
	return nil
}

// CheckSession is Check, and for the payment out of a shared wallet that some of the
// members sign (Session.Needed) it holds the slots against the script itself: the
// transaction carries one script, which asks for exactly that many signatures, every
// slot is the payment key of one of its members, and the body asks for nobody else.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-INV-605
func (r Required) CheckSession(s Session) error {
	if err := r.Check(s.Slots); err != nil || !r.read {
		return err
	}
	if s.Needed == 0 {
		for _, sl := range s.Slots {
			if sl.Member {
				return fmt.Errorf("%w: slot %q is a member's, and no number of signatures is stated", ErrMalformed, sl.Name)
			}
		}
		return nil
	}
	if len(r.scripts) != 1 || r.scripts[0].Kind != nativescript.AtLeast || s.Needed < 1 || r.scripts[0].Required != uint64(s.Needed) || s.Needed > len(s.Slots) {
		return fmt.Errorf("%w: it is no transaction of one shared wallet that %d members sign", ErrMalformed, s.Needed)
	}
	// What the body names is at most the stake credential of that same script: a stake
	// action of the wallet (SPO-Xparty-SEC-606). Which shapes are such an action is the
	// rule that the coordinator applies before it asks, and the signer again.
	for _, k := range r.keys {
		if !k.Script || k.Role != custody.RoleStake || k.Hash != r.hashes[0] || k.Optional {
			return fmt.Errorf("%w: a transaction of a shared wallet asks for no other key", ErrMalformed)
		}
	}
	for _, sl := range s.Slots {
		in := false
		for _, sub := range r.scripts[0].Subs {
			in = in || sub.Kind == nativescript.Sig && chain.KeyHash(sub.Key) == sl.KeyHash
		}
		if !sl.Member || sl.Role != custody.RolePayment || !in {
			return fmt.Errorf("%w: slot %q is no member of the shared wallet", ErrNotRequired, sl.Name)
		}
	}
	return nil
}

func roleWord(r custody.Role) string {
	if r == "" {
		return "signing"
	}
	return string(r)
}
