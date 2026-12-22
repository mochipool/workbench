package stake

import (
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
)

type stakeAddresses struct{ ports.AddressBuilder }

func (stakeAddresses) BuildStakeAddress(_ uint8, h txbuild.KeyHash) (chain.StakeAddress, error) {
	return chain.StakeAddress("stake_test_" + string("0123456789abcdef"[h[0]&15])), nil
}

// The public key goes over as it is; what its maker wrote beside it does not, a
// signing key is refused, and nothing that is stored is replaced.
//
// spec: SPO-Xparty-IF-010, SPO-Xparty-SEC-006
func TestPublicKeyExportImport(t *testing.T) {
	from, to := newRig(t), newRig(t)
	uc := func(r *rig) PublicKeys { return PublicKeys{Store: r.store, Addresses: stakeAddresses{}} }
	out, err := uc(from).Export(bg, "w.staking")
	if err != nil || out.Address == "" {
		t.Fatalf("%+v %v", out, err)
	}
	e, err := pool.ParseEnvelope(out.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	e.Description = "Stake Verification Key \x1b[2J of a liar"
	in, err := uc(to).Import(bg, "bob", pool.MarshalEnvelope(e))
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
		env  pool.Envelope
		want error
	}{
		"a name in use":    {"bob", e, ErrStakeNameTaken},
		"a signing key":    {"new", pool.Envelope{Type: "StakeSigningKeyShelley_ed25519", CborHex: e.CborHex}, ErrSigningKeyFile},
		"a payment key":    {"new", pool.Envelope{Type: "PaymentVerificationKeyShelley_ed25519", CborHex: e.CborHex}, ErrNotPublicStakeKey},
		"a short key":      {"new", pool.Envelope{Type: e.Type, CborHex: "582000"}, ErrNotPublicStakeKey},
		"no envelope":      {"new", pool.Envelope{}, ErrNotPublicStakeKey},
		"a name as a path": {"../x", e, ErrBadWord},
	} {
		if _, err := uc(to).Import(bg, c.name, pool.MarshalEnvelope(c.env)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if to.store.writes != writes {
		t.Error("a refusal wrote something")
	}
	if _, err := uc(to).Export(bg, "nobody"); !errors.Is(err, ErrMissingFile) {
		t.Errorf("export of nothing: %v", err)
	}
}
