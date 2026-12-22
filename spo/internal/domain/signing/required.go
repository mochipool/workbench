package signing

import (
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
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
	members map[custody.Role]map[txbuild.KeyHash]bool // of the scripts the body names
}

// Unchecked is the answer where no reader of transactions is wired.
var Unchecked = Required{}

// RequiredBy reads who signs from the credentials that the body names and the native
// scripts beside it. A script is the word of whoever made the transaction, so it
// counts only under the hash that the body names (SPO-Xparty-SEC-303).
//
// spec: SPO-Xparty-SEC-841
func RequiredBy(keys []custody.RequiredKey, scripts [][]byte) (Required, error) {
	r := Required{read: true, keys: keys, members: map[custody.Role]map[txbuild.KeyHash]bool{}}
	for _, raw := range scripts {
		s, err := nativescript.Parse(raw)
		if err != nil {
			return Required{}, err
		}
		h := nativescript.Hash(0, raw)
		for _, k := range keys {
			if !k.Script || k.Hash != h {
				continue
			}
			if r.members[k.Role] == nil {
				r.members[k.Role] = map[txbuild.KeyHash]bool{}
			}
			addKeys(r.members[k.Role], s)
		}
	}
	return r, nil
}

func addKeys(to map[txbuild.KeyHash]bool, s nativescript.Script) {
	if s.Kind == nativescript.Sig {
		to[txbuild.KeyHash(s.Key)] = true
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
			found = found || s.KeyHash == txbuild.KeyHash(k.Hash)
		}
		if !found {
			return fmt.Errorf("%w: the %s key %x", ErrMissingSigner, roleWord(k.Role), k.Hash[:])
		}
	}
	for _, s := range slots {
		named := s.Role == custody.RolePayment || r.members[s.Role][s.KeyHash]
		for _, k := range r.keys {
			if k.Script || txbuild.KeyHash(k.Hash) != s.KeyHash {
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

func roleWord(r custody.Role) string {
	if r == "" {
		return "signing"
	}
	return string(r)
}
