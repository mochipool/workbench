package hwcli_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/hwcli"
	"github.com/mochipool/workbench/spo/internal/app/proofsign"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports/proofport"
)

const proofNow = int64(1_800_000_000)

type proofClock struct{}

func (proofClock) Now() time.Time { return time.Unix(proofNow, 0) }

func proofService(r *rig, role custody.Role) proofsign.Service {
	return proofsign.Service{Signer: hwcli.ProofDevice{Lazy: lazyFor(r)}, Clock: proofClock{},
		History: func(_ context.Context, id identity.Ref) (custody.RoleHistory, bool, error) {
			h, err := custody.NewRoleHistory(id, role)
			return h, true, err
		}}
}

func walletKey(t *testing.T, role custody.Role, name string) proofkey.WalletKey {
	t.Helper()
	w, err := proofkey.FromRef(hwKey(role, name))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func challengeFor(w walletproof.Credential) walletproof.ChallengeStatement {
	c := walletproof.Challenge{Network: 2, Nonce: [32]byte{7}, From: proofNow - 10, Until: proofNow + 600}
	c.Verifier[0], c.Device[0] = 1, 2
	return walletproof.ChallengeStatement{Challenge: c, Wallet: w}
}

// A payment or stake key on a Ledger or a Keystone signs both kinds of wallet
// proof, through the same `message sign` as the other messages, and app/proofsign
// verifies what came back. A Trezor cannot: the operator is told to print the
// statement. This is over the stand-in for the tool, not over a real device.
//
// spec: SPO-Xwalletproof-PRE-021, SPO-Xwalletproof-IF-101
func TestAProofIsSignedOnADevice(t *testing.T) {
	ctx := context.Background()
	for _, vendor := range []struct {
		name, app string
		signs     bool
	}{{"Ledger", "8.0.8", true}, {"Keystone", "1.7.7", true}, {"Trezor", "2.7.2", false}} {
		r := newRig(t, vendor.name, vendor.app)
		s := r.open()
		for _, k := range []struct {
			role custody.Role
			name string
			path string
		}{{custody.RolePayment, "pay-" + vendor.name, "1852H/1815H/0H/0/0"}, {custody.RoleStake, "stake-" + vendor.name, "1852H/1815H/0H/2/0"}} {
			r.export(s, k.role, k.name, k.path)
			w, svc := walletKey(t, k.role, k.name), proofService(r, k.role)
			sm, err := svc.SignChallenge(ctx, w, challengeFor(walletproof.Credential{Hash: w.KeyHash()}))
			b, berr := svc.SignBinding(ctx, w, party.Fingerprint{5}, 0, walletproof.NoTombstone)
			if vendor.signs {
				if err != nil || len(sm.Sign1) == 0 || berr != nil || len(b.Statement) == 0 {
					t.Errorf("%s %s: %v, %v", vendor.name, k.role, err, berr)
				}
				continue
			}
			if !errors.Is(err, proofport.ErrProofUnsupported) || !errors.Is(berr, proofport.ErrProofUnsupported) {
				t.Errorf("%s %s: %v, %v", vendor.name, k.role, err, berr)
			}
		}
		if n := r.called("message", "sign"); vendor.signs != (n == 4) || !vendor.signs && n != 0 {
			t.Errorf("%s: message sign was called %d times", vendor.name, n)
		}
	}
}

// A signing file whose derivation path is not that of the wallet's own key is
// refused before the tool is called, whatever role it is stored under: the path
// of a pool cold key above all.
//
// spec: SPO-Xwalletproof-SEC-103
func TestAProofIsNotSignedWithAKeyOfAnotherPath(t *testing.T) {
	r := newRig(t, "Ledger", "8.0.8")
	s := r.open()
	r.export(s, custody.RolePayment, "path", "1852H/1815H/0H/0/0")
	w := walletKey(t, custody.RolePayment, "path")
	for name, file := range map[string]string{
		"a pool cold key":       `{"type":"PaymentHWSigningFileShelley_ed25519","path":"1853H/1815H/0H/0H"}`,
		"a stake key":           `{"type":"PaymentHWSigningFileShelley_ed25519","path":"1852H/1815H/0H/2/0"}`,
		"a DRep key":            `{"type":"PaymentHWSigningFileShelley_ed25519","path":"1852H/1815H/0H/3/0"}`,
		"a committee cold key":  `{"type":"PaymentHWSigningFileShelley_ed25519","path":"1852H/1815H/0H/4/0"}`,
		"a cold key, as a list": `{"type":"PaymentHWSigningFileShelley_ed25519","path":["1853H","1815H","0H","0H"]}`,
		"no path":               `{"type":"PaymentHWSigningFileShelley_ed25519"}`,
		"not JSON":              `x`,
	} {
		r.files["payment/path"] = []byte(file)
		_, err := proofService(r, custody.RolePayment).SignChallenge(context.Background(), w, challengeFor(walletproof.Credential{Hash: w.KeyHash()}))
		if !errors.Is(err, hwcli.ErrNotWalletPath) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := r.called("message", "sign"); n != 0 {
		t.Errorf("the device was asked %d times", n)
	}
	// the path as one text passes this check: what the stand-in then says of a file
	// it cannot read is another error
	r.files["payment/path"] = []byte(`{"type":"PaymentHWSigningFileShelley_ed25519","path":"1852H/1815H/0H/0/0"}`)
	if _, err := proofService(r, custody.RolePayment).SignChallenge(context.Background(), w, challengeFor(walletproof.Credential{Hash: w.KeyHash()})); errors.Is(err, hwcli.ErrNotWalletPath) {
		t.Errorf("the path as one text: %v", err)
	}
}

// Whatever a misbehaving tool returns, no statement comes out.
//
// spec: SPO-Xwalletproof-IF-101
func TestAMisbehavingToolGivesNoProof(t *testing.T) {
	for _, m := range []string{"msgwrongpayload", "msgbadsig", "msgwrongkey", "msgaddr", "msgtruncated"} {
		r := newRig(t, "Ledger", "8.0.8")
		r.export(r.open(), custody.RolePayment, "mis-"+m, "1852H/1815H/0H/0/0")
		r.fake.Misbehave = m
		r.writeFake()
		w := walletKey(t, custody.RolePayment, "mis-"+m)
		sm, err := proofService(r, custody.RolePayment).SignChallenge(context.Background(), w, challengeFor(walletproof.Credential{Hash: w.KeyHash()}))
		if err == nil || sm.Sign1 != nil {
			t.Errorf("%s: a statement was returned (%v)", m, err)
		}
	}
}
