package stake

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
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

// addressGroups is how many groups of an address the operator types; ErrWrongGroups
// says that they are not this address's.
const addressGroups = 4

var ErrWrongGroups = errors.New("the groups you typed are not those of this key's stake address: nothing was stored. If the owner read them out correctly, this file is not their key")

// Groups are the letters of the stake address that one operator reads out and the
// other types: four groups of four, after the prefix and the letter that every
// address of the kind begins with. They come from the hash of the key alone.
func (k PublicKey) Groups() string {
	s := string(k.Address)
	s = s[strings.LastIndexByte(s, '1')+1:]
	if len(s) < 1+4*addressGroups {
		return ""
	}
	s = s[1:]
	var g []string
	for i := range addressGroups {
		g = append(g, s[4*i:4*i+4])
	}
	return strings.Join(g, " ")
}

func (k PublicKey) typed(s string) bool {
	plain := func(s string) string { return strings.NewReplacer(" ", "", "-", "").Replace(strings.ToLower(s)) }
	want := plain(k.Groups())
	return want != "" && plain(s) == want
}

// PublicKeys hands the public key of a stake account from one workspace to
// another: an owner of a pool gives it to whoever builds the registration.
// Nothing here reads or writes a signing key.
//
// spec: SPO-Xparty-IF-010, SPO-Xparty-SEC-006
type PublicKeys struct {
	Store     ports.NamedStore
	Addresses chainport.AddressBuilder
	NetworkID uint8
}

// parsePublic reads an envelope and writes it again, so that nothing but the key
// and whether it is a device's reaches a store or a file.
func parsePublic(b []byte) ([]byte, error) {
	e, err := keyfile.ParseEnvelope(b)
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
	return keyfile.MarshalEnvelope(keyfile.Envelope{Type: e.Type, Description: desc, CborHex: strings.ToLower(e.CborHex)}), nil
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

// Inspect reads the public key in file and says whether it could be stored under
// the name. Nothing is written.
func (uc PublicKeys) Inspect(ctx context.Context, word string, file []byte) (PublicKey, error) {
	name, err := walletName(word)
	if err != nil {
		return PublicKey{}, err
	}
	k, err := uc.public(name, file)
	if err != nil {
		return PublicKey{}, err
	}
	return k, uc.Store.View(ctx, func(r ports.NamedReader) error { return stakeNameFree(r, name) })
}

func stakeNameFree(r ports.NamedReader, name string) error {
	for _, k := range []ports.Kind{ports.StakingVKey, ports.StakingAddr, ports.StakingSKey, ports.StakingHwsFile} {
		ok, err := r.Exists(ports.NamedRef{Name: name, Kind: k})
		if err != nil {
			return err
		}
		if ok {
			return fmt.Errorf("%w: %s", ErrStakeNameTaken, name)
		}
	}
	return nil
}

// Import stores the public key in file as the stake account name, whose signing
// key is somewhere else, when typed are the groups of its address (Groups), which
// the owner reads out over the phone. It never replaces anything.
//
// spec: SPO-Xparty-SEC-202
func (uc PublicKeys) Import(ctx context.Context, word string, file []byte, typed string) (PublicKey, error) {
	k, err := uc.Inspect(ctx, word, file)
	if err != nil {
		return PublicKey{}, err
	}
	if !k.typed(typed) {
		return PublicKey{}, ErrWrongGroups
	}
	vkey, addr := ports.NamedRef{Name: k.Name, Kind: ports.StakingVKey}, ports.NamedRef{Name: k.Name, Kind: ports.StakingAddr}
	return k, uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := stakeNameFree(w, k.Name); err != nil {
			return err
		}
		if err := w.Put(vkey, k.Envelope); err != nil {
			return err
		}
		return w.Put(addr, []byte(string(k.Address)+"\n"))
	})
}
