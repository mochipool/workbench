package wallet

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

var (
	// ErrNotThisPublicKey: the file is a public key of another kind, or none.
	ErrNotThisPublicKey = errors.New("not the public key that was asked for")
	// ErrKeyNameTaken: the workspace has records of the kind under the name.
	ErrKeyNameTaken = errors.New("this workspace already has records under that name; nothing was changed")
	// ErrNotItsAddress: the address is not one that the key spends from.
	ErrNotItsAddress = errors.New("the address is not one of this key on this network")
)

// PublicKeys carries the public half of a paying, DRep, committee or policy key from
// the computer that signs to the one that builds a transaction and collects the
// signature. No signing key is read or written, and nothing is replaced. The pool's
// cold key and the stake keys have their own (poolops, stake).
//
// spec: SPO-Xparty-IF-600
type PublicKeys struct {
	Store     ports.NamedStore
	Addresses chainport.AddressInspector // for RolePayment with an address
	Builder   chainport.AddressBuilder   // for RolePayment without one
	NetworkID uint8
}

// PublicKey is what two people compare: ID is computed from the key alone, and from
// the script for a policy.
type PublicKey struct {
	Name     string
	ID       string
	Envelope []byte
}

// PublicKeyImport is a key to take in.
type PublicKeyImport struct {
	Role custody.Role
	Name string
	File []byte
	// Address of a paying key; empty is the address without a stake part.
	Address string
	// ValidUntil is the slot at which a policy with a time limit ends; nil is none.
	ValidUntil *uint64
}

type pubKind struct {
	typ, desc string
	// records are what must not be there; the first of them is the public key.
	records []ports.Kind
}

var pubKinds = map[custody.Role]pubKind{
	custody.RolePayment:       {payVKeyType, "Payment Verification Key", []ports.Kind{ports.AddrVKey, ports.AddrSKey, ports.AddrHwsFile, ports.AddrFile, ports.SharedWallet}},
	custody.RoleDRep:          {"DRepVerificationKey_ed25519", "Delegated Representative Verification Key", []ports.Kind{ports.DRepVKey, ports.DRepSKey, ports.DRepHwsFile, ports.DRepID}},
	custody.RoleCommitteeCold: {"ConstitutionalCommitteeColdVerificationKey_ed25519", "Constitutional Committee Cold Verification Key", []ports.Kind{ports.CCColdVKey, ports.CCColdSKey, ports.CCColdHwsFile, ports.CCColdHash}},
	custody.RoleCommitteeHot:  {"ConstitutionalCommitteeHotVerificationKey_ed25519", "Constitutional Committee Hot Verification Key", []ports.Kind{ports.CCHotVKey, ports.CCHotSKey, ports.CCHotHwsFile, ports.CCHotHash}},
	custody.RolePolicy:        {payVKeyType, "Payment Verification Key", []ports.Kind{ports.PolicyVKey, ports.PolicySKey, ports.PolicyHwsFile, ports.PolicyScript, ports.PolicyID}},
}

// keyName drops the ending that names the kind of the key.
func keyName(role custody.Role, word string) (string, error) {
	name := strings.TrimSuffix(strings.TrimPrefix(word, "./"), role.SlotSuffix())
	if name == "" || strings.ContainsAny(name, "/\\") {
		return "", fmt.Errorf("the name %q names no key", word)
	}
	return name, nil
}

// parsePublic reads an envelope and writes it anew, so that nothing of its maker's
// text reaches a store or a file.
func parsePublic(role custody.Role, b []byte) (hash chain.KeyHash, envelope []byte, err error) {
	k, ok := pubKinds[role]
	if !ok {
		return hash, nil, fmt.Errorf("%w: %s", ErrNotThisPublicKey, role)
	}
	e, err := keyfile.ParseEnvelope(b)
	if err != nil {
		return hash, nil, fmt.Errorf("%w: %v", ErrNotThisPublicKey, err)
	}
	if strings.Contains(e.Type, "SigningKey") {
		return hash, nil, ErrSecretKeyFile
	}
	raw, err := e.Key32()
	if err != nil || e.Type != k.typ {
		return hash, nil, fmt.Errorf("%w: its type is %.60q", ErrNotThisPublicKey, e.Type)
	}
	desc := k.desc
	if strings.Contains(e.Description, "Hardware") {
		desc = "Hardware " + desc
	}
	return txbuild.HashKey(raw), keyfile.MarshalEnvelope(keyfile.Envelope{Type: k.typ, Description: desc, CborHex: strings.ToLower(e.CborHex)}), nil
}

// Export returns the public key stored under name.
func (uc PublicKeys) Export(ctx context.Context, role custody.Role, word string) (PublicKey, error) {
	name, err := keyName(role, word)
	if err != nil {
		return PublicKey{}, err
	}
	k, ok := pubKinds[role]
	if !ok {
		return PublicKey{}, fmt.Errorf("%w: %s", ErrNotThisPublicKey, role)
	}
	out := PublicKey{Name: name}
	return out, uc.Store.View(ctx, func(r ports.NamedReader) error {
		ref := ports.NamedRef{Name: name, Kind: k.records[0]}
		raw, err := r.Get(ref)
		if err != nil {
			return fmt.Errorf("%s: %w", ref, err)
		}
		var hash chain.KeyHash
		if hash, out.Envelope, err = parsePublic(role, raw); err != nil {
			return err
		}
		if role == custody.RolePolicy || role == custody.RolePayment {
			b, err := r.Get(ports.NamedRef{Name: name, Kind: map[custody.Role]ports.Kind{custody.RolePolicy: ports.PolicyID, custody.RolePayment: ports.AddrFile}[role]})
			out.ID = strings.TrimSpace(firstLineOf(b))
			return err
		}
		out.ID, _, err = idOf(role, hash)
		return err
	})
}

// idOf is the id of a governance key, and the content of the record beside it.
func idOf(role custody.Role, hash chain.KeyHash) (id string, record []byte, err error) {
	c := governance.Credential{Hash: hash}
	if role == custody.RoleDRep {
		ids, err := governance.DRepIDsOf(c)
		return ids.CIP129, []byte(ids.Legacy), err
	}
	ids, err := governance.CommitteeIDsOf(c, role == custody.RoleCommitteeHot)
	return ids.CIP129, []byte(hex.EncodeToString(hash[:]) + "\n"), err
}

// Import stores a public key and what is computed from it.
func (uc PublicKeys) Import(ctx context.Context, req PublicKeyImport) (PublicKey, error) {
	name, err := keyName(req.Role, req.Name)
	if err != nil {
		return PublicKey{}, err
	}
	hash, env, err := parsePublic(req.Role, req.File)
	if err != nil {
		return PublicKey{}, err
	}
	out := PublicKey{Name: name, Envelope: env}
	kinds := pubKinds[req.Role].records
	put := map[ports.Kind][]byte{kinds[0]: env}
	switch req.Role {
	case custody.RolePayment:
		addr, err := uc.addressFor(hash, req.Address)
		if err != nil {
			return PublicKey{}, err
		}
		out.ID, put[ports.AddrFile] = string(addr), []byte(string(addr)+"\n")
	case custody.RolePolicy:
		var until uint64
		if req.ValidUntil != nil {
			until = *req.ValidUntil
		}
		script := assets.PolicyScript(hex.EncodeToString(hash[:]), until, req.ValidUntil != nil)
		id := assets.PolicyOf(hash, until, req.ValidUntil != nil)
		out.ID = hex.EncodeToString(id[:])
		put[ports.PolicyScript], put[ports.PolicyID] = script, []byte(out.ID+"\n")
	default:
		var record []byte
		if out.ID, record, err = idOf(req.Role, hash); err != nil {
			return PublicKey{}, err
		}
		put[kinds[len(kinds)-1]] = record
	}
	return out, uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		for _, k := range kinds {
			ref := ports.NamedRef{Name: name, Kind: k}
			if ok, err := w.Exists(ref); err != nil {
				return err
			} else if ok {
				return fmt.Errorf("%w: %s", ErrKeyNameTaken, ref)
			}
		}
		for _, k := range kinds {
			if b, ok := put[k]; ok {
				if err := w.Put(ports.NamedRef{Name: name, Kind: k}, b); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (uc PublicKeys) addressFor(hash chain.KeyHash, address string) (chain.Address, error) {
	if address == "" {
		return uc.Builder.BuildAddress(uc.NetworkID, hash, nil)
	}
	info, err := uc.Addresses.InspectAddress(chain.Address(address))
	if err != nil || !info.Kind.IsPayment() || info.PaymentKeyHash == nil || *info.PaymentKeyHash != hash || info.NetworkID != uc.NetworkID {
		return "", ErrNotItsAddress
	}
	return chain.Address(address), nil
}
