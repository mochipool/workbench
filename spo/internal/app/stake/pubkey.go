package stake

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// stakeVKeyType is the envelope type of a stake verification key.
const stakeVKeyType = "StakeVerificationKeyShelley_ed25519"

// MaxPublicKeyFile bounds the file of a public stake key; a real one is under
// 200 bytes.
const MaxPublicKeyFile = 4096

var (
	// ErrSigningKeyFile means the file holds a secret key.
	ErrSigningKeyFile = errors.New("this file holds a SIGNING key, which is secret: nothing was read from it into the workspace. Only the public key is needed. If somebody sent you this file, tell them that the key is no longer secret")
	// ErrNotPublicStakeKey means the file is not a stake verification key.
	ErrNotPublicStakeKey = errors.New("not the public key of a stake account")
	// ErrStakeNameTaken means the workspace has stake records under the name.
	ErrStakeNameTaken = errors.New("this workspace already has stake records under that name; nothing was changed")
)

// PublicKey is a public stake key and the address that is computed from it,
// which two people compare over the phone.
type PublicKey struct {
	Name     string
	Address  chain.StakeAddress
	Envelope []byte
}

// PublicKeys hands the public key of a stake account from one workspace to
// another: an owner of a pool gives it to whoever builds the registration.
// Nothing here reads or writes a signing key.
//
// spec: SPO-Xparty-IF-010, SPO-Xparty-SEC-006
type PublicKeys struct {
	Store     ports.NamedStore
	Addresses ports.AddressBuilder
	NetworkID uint8
}

// parsePublic reads an envelope and writes it again, so that nothing but the key
// and whether it is a device's reaches a store or a file.
func parsePublic(b []byte) ([]byte, error) {
	e, err := pool.ParseEnvelope(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotPublicStakeKey, err)
	}
	if strings.Contains(e.Type, "SigningKey") {
		return nil, ErrSigningKeyFile
	}
	if e.Type != stakeVKeyType {
		return nil, fmt.Errorf("%w: its type is %.60q", ErrNotPublicStakeKey, e.Type)
	}
	if _, err := e.Key32(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotPublicStakeKey, err)
	}
	desc := "Stake Verification Key"
	if strings.Contains(e.Description, "Hardware") {
		desc = "Stake Hardware Verification Key"
	}
	return pool.MarshalEnvelope(pool.Envelope{Type: e.Type, Description: desc, CborHex: strings.ToLower(e.CborHex)}), nil
}

func (uc PublicKeys) public(name string, raw []byte) (PublicKey, error) {
	env, err := parsePublic(raw)
	if err != nil {
		return PublicKey{}, err
	}
	h, err := vkeyHash(env)
	if err != nil {
		return PublicKey{}, err
	}
	addr, err := uc.Addresses.BuildStakeAddress(uc.NetworkID, h)
	return PublicKey{Name: name, Address: addr, Envelope: env}, err
}

// Export returns the public key stored under name.
func (uc PublicKeys) Export(ctx context.Context, word string) (PublicKey, error) {
	name, err := walletName(word)
	if err != nil {
		return PublicKey{}, err
	}
	var raw []byte
	if err := uc.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		raw, err = get(r, ports.NamedRef{Name: name, Kind: ports.StakingVKey})
		return err
	}); err != nil {
		return PublicKey{}, err
	}
	return uc.public(name, raw)
}

// Import stores the public key in file as the stake account name, whose signing
// key is somewhere else. It never replaces anything.
func (uc PublicKeys) Import(ctx context.Context, word string, file []byte) (PublicKey, error) {
	name, err := walletName(word)
	if err != nil {
		return PublicKey{}, err
	}
	k, err := uc.public(name, file)
	if err != nil {
		return PublicKey{}, err
	}
	vkey, addr := ports.NamedRef{Name: name, Kind: ports.StakingVKey}, ports.NamedRef{Name: name, Kind: ports.StakingAddr}
	return k, uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		for _, ref := range []ports.NamedRef{vkey, addr, {Name: name, Kind: ports.StakingSKey}, {Name: name, Kind: ports.StakingHwsFile}} {
			ok, err := w.Exists(ref)
			if err != nil {
				return err
			}
			if ok {
				return fmt.Errorf("%w: %s", ErrStakeNameTaken, name)
			}
		}
		if err := w.Put(vkey, k.Envelope); err != nil {
			return err
		}
		return w.Put(addr, []byte(string(k.Address)+"\n"))
	})
}
