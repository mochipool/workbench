package stake

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

type stakeAddresses struct{ chainport.AddressBuilder }

// The data part of a bech32 text never holds a 1.
func (stakeAddresses) BuildStakeAddress(_ uint8, h chain.KeyHash) (chain.StakeAddress, error) {
	return chain.StakeAddress("stake_test1u" + strings.ReplaceAll(hex.EncodeToString(h[:]), "1", "x")), nil
}

// The public key goes over as it is; what its maker wrote beside it does not, a
// signing key is refused, and nothing that is stored is replaced.
//
// spec: SPO-Xparty-IF-010, SPO-Xparty-SEC-006, SPO-Xparty-SEC-202
func TestPublicKeyExportImport(t *testing.T) {
	from, to := newRig(t), newRig(t)
	uc := func(r *rig) PublicKeys { return PublicKeys{Store: r.store, Addresses: stakeAddresses{}} }
	out, err := uc(from).Export(bg, "w.staking")
	if err != nil || out.Address == "" {
		t.Fatalf("%+v %v", out, err)
	}
	e, err := keyfile.ParseEnvelope(out.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	e.Description = "Stake Verification Key \x1b[2J of a liar"
	in, err := uc(to).Import(bg, "bob", keyfile.MarshalEnvelope(e), strings.ToUpper(strings.ReplaceAll(out.Groups(), " ", "-")))
	if err != nil || in.Address != out.Address {
		t.Fatalf("%+v %v", in, err)
	}
	vkey := ports.NamedRef{Name: "bob", Kind: ports.StakingVKey}
	if got := string(to.store.files[vkey]); got != string(out.Envelope) || strings.Contains(got, "liar") {
		t.Errorf("stored %q", got)
	}
	if got := string(to.store.files[ports.NamedRef{Name: "bob", Kind: ports.StakingAddr}]); got != string(out.Address)+"\n" {
		t.Errorf("address file %q", got)
	}
	writes := to.store.writes
	for what, c := range map[string]struct {
		name string
		env  keyfile.Envelope
		want error
	}{
		"a name in use":    {"bob", e, ErrStakeNameTaken},
		"a signing key":    {"new", keyfile.Envelope{Type: "StakeSigningKeyShelley_ed25519", CborHex: e.CborHex}, ErrSigningKeyFile},
		"a payment key":    {"new", keyfile.Envelope{Type: "PaymentVerificationKeyShelley_ed25519", CborHex: e.CborHex}, ErrNotPublicStakeKey},
		"a short key":      {"new", keyfile.Envelope{Type: e.Type, CborHex: "582000"}, ErrNotPublicStakeKey},
		"no envelope":      {"new", keyfile.Envelope{}, ErrNotPublicStakeKey},
		"a name as a path": {"../x", e, ErrBadWord},
	} {
		if _, err := uc(to).Import(bg, c.name, keyfile.MarshalEnvelope(c.env), out.Groups()); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	for _, typed := range []string{"", "0000 0000 0000 0000", out.Groups()[:14], string(out.Address)} {
		if _, err := uc(to).Import(bg, "new", out.Envelope, typed); !errors.Is(err, ErrWrongGroups) {
			t.Errorf("typed %q: %v", typed, err)
		}
	}
	if to.store.writes != writes {
		t.Error("a refusal wrote something")
	}
	if _, err := uc(to).Export(bg, "nobody"); !errors.Is(err, ErrMissingFile) {
		t.Errorf("export of nothing: %v", err)
	}
}
