package hwcli_test

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/hwcli"
	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// The paths of the keys the tests put on the device.
const (
	pathPay    = "1852H/1815H/0H/0/0"
	pathStake  = "1852H/1815H/0H/2/0"
	pathDRep   = "1852H/1815H/0H/3/0"
	pathCCCold = "1852H/1815H/0H/4/0"
	pathCold   = "1853H/1815H/0H/0H"
	pathShared = "1854H/1815H/0H/0/0"
)

func pathHash(path string) [28]byte {
	_, pub := fakeKey(path)
	return [28]byte(txbuild.HashKey(pub))
}

// bodyWith is a payment that carries certificates, withdrawals or votes.
func bodyWith(t *testing.T, add func(*txbuild.BodySpec)) txbuild.TxBody {
	t.Helper()
	spec := txbuild.BodySpec{
		Inputs:  []chain.Utxo{{TxID: chain.TxID{1, 2, 3}, Index: 0, Lovelace: 10_000_000}},
		Outputs: []txbuild.Output{{Address: testAddr(t), Lovelace: 5_000_000}},
		Fee:     200_000, TTL: 5000,
	}
	add(&spec)
	b, err := native.Ledger{}.BuildBody(spec)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func certificateBody(t *testing.T, spec stake.Spec) txbuild.TxBody {
	t.Helper()
	c, err := native.Ledger{}.BuildCertificate(spec)
	if err != nil {
		t.Fatal(err)
	}
	return bodyWith(t, func(s *txbuild.BodySpec) { s.Certificates = []stake.Certificate{c} })
}

func retirementBody(t *testing.T) txbuild.TxBody {
	t.Helper()
	c, err := native.Ledger{}.BuildPoolRetirement(pool.RetirementSpec{Pool: chain.PoolID(pathHash(pathCold)), Epoch: 500})
	if err != nil {
		t.Fatal(err)
	}
	return bodyWith(t, func(s *txbuild.BodySpec) { s.Certificates = []stake.Certificate{c.Attachment(0)} })
}

func registrationBody(t *testing.T) txbuild.TxBody {
	t.Helper()
	owner := stake.KeyHash(pathHash(pathStake))
	c, err := native.Ledger{}.BuildPoolRegistration(pool.RegistrationSpec{Operator: chain.PoolID(pathHash(pathCold)), Pledge: 7, Cost: 340_000_000,
		Margin: chain.Rational{Num: 1, Den: 100}, RewardAccount: owner, Owners: []stake.KeyHash{owner, {9}}})
	if err != nil {
		t.Fatal(err)
	}
	return bodyWith(t, func(s *txbuild.BodySpec) { s.Certificates = []stake.Certificate{c.Attachment(0)} })
}

func voteBody(t *testing.T) txbuild.TxBody {
	t.Helper()
	h := pathHash(pathDRep)
	v := governance.Vote{Voter: governance.Voter{Role: governance.RoleDRep, Cred: governance.Credential{Hash: h}},
		Action: governance.ActionID{TxID: [32]byte{7}}, Decision: governance.Yes}
	f, err := native.Ledger{}.BuildVoteFile(v, "")
	if err != nil {
		t.Fatal(err)
	}
	return bodyWith(t, func(s *txbuild.BodySpec) { s.Votes = []txbuild.VoteAttachment{{Vote: v, CBOR: f.CBOR}} })
}

func withdrawalBody(t *testing.T) txbuild.TxBody {
	t.Helper()
	h := pathHash(pathStake)
	addr, err := chain.Bech32Encode("stake_test", append([]byte{0xe0}, h[:]...))
	if err != nil {
		t.Fatal(err)
	}
	return bodyWith(t, func(s *txbuild.BodySpec) {
		s.Withdrawals = []txbuild.Withdrawal{{Reward: chain.StakeAddress(addr), Credential: stake.KeyHash(h), Amount: 7}}
	})
}

// deviceWith is a session of a device whose signing files of the paths are in the store.
func deviceWith(t *testing.T, vendor, app string, mutate ...func(*fakeCfg, *hwcli.Config)) (*rig, *hwcli.Session) {
	t.Helper()
	r := newRig(t, vendor, app, mutate...)
	s := r.open()
	r.export(s, custody.RolePayment, "d", pathPay)
	r.export(s, custody.RoleStake, "d", pathStake)
	if vendor != "Trezor" {
		r.export(s, custody.RoleDRep, "d", pathDRep)
		r.export(s, custody.RoleCommitteeCold, "d", pathCCCold)
		r.export(s, custody.RolePoolCold, "d", pathCold)
	}
	return r, s
}

// One key is asked for, as `pool witness sign` and the multi-party signer do, on a
// transaction that names other keys of the same device. spo once gave the tool the file of
// the demanded key alone, and the real Ledger app then refused every DRep registration,
// DRep update and vote. Each body is first signed that way, which the stand-in must refuse
// where the tool does, and then with the keys the body names.
//
// spec: SPO-Xcustody-INV-760, SPO-Xcustody-INV-761, SPO-Xcustody-INV-763
func TestADeviceIsShownEveryKeyTheTransactionNames(t *testing.T) {
	drep := stake.KeyHash(pathHash(pathDRep))
	for name, c := range map[string]struct {
		body  txbuild.TxBody
		role  custody.Role
		files int   // in the call
		old   error // what the demanded key alone gets; nil: it is enough
	}{
		"DRep registration, payer": {certificateBody(t, stake.Spec{Kind: stake.CertDRepRegistration, Stake: drep, Deposit: 500_000_000}), custody.RolePayment, 2, hwcli.ErrExpertModeRequired},
		"DRep registration, DRep":  {certificateBody(t, stake.Spec{Kind: stake.CertDRepRegistration, Stake: drep, Deposit: 500_000_000}), custody.RoleDRep, 1, nil},
		"DRep update, payer":       {certificateBody(t, stake.Spec{Kind: stake.CertDRepUpdate, Stake: drep}), custody.RolePayment, 2, hwcli.ErrExpertModeRequired},
		"committee resign, payer":  {certificateBody(t, stake.Spec{Kind: stake.CertCommitteeResign, Stake: stake.KeyHash(pathHash(pathCCCold))}), custody.RolePayment, 2, hwcli.ErrExpertModeRequired},
		"stake delegation, payer":  {certificateBody(t, stake.Spec{Kind: stake.CertPoolDelegation, Stake: stake.KeyHash(pathHash(pathStake)), Pool: chain.PoolID{1}}), custody.RolePayment, 2, hwcli.ErrExpertModeRequired},
		"withdrawal, payer":        {withdrawalBody(t), custody.RolePayment, 2, hwcli.ErrExpertModeRequired},
		"vote, payer":              {voteBody(t), custody.RolePayment, 2, hwcli.ErrExpertModeRequired},
		"vote, DRep":               {voteBody(t), custody.RoleDRep, 1, nil},
		"retirement, payer":        {retirementBody(t), custody.RolePayment, 2, hwcli.ErrDeviceError},
		"retirement, cold key":     {retirementBody(t), custody.RolePoolCold, 1, nil},
		"pool registration, payer": {registrationBody(t), custody.RolePayment, 2, hwcli.ErrColdKeyNeeded},
		"pool registration, cold":  {registrationBody(t), custody.RolePoolCold, 1, nil},
		"pool registration, owner": {registrationBody(t), custody.RoleStake, 1, nil},
		"a payment names no one":   {realBody(t), custody.RolePayment, 1, nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, s := deviceWith(t, "Ledger", "8.0.8", func(_ *fakeCfg, cfg *hwcli.Config) { cfg.BodyKeys = nil })
			key := hwKey(c.role, "d")
			if _, err := s.Witness(context.Background(), key, c.body); !errors.Is(err, c.old) {
				t.Errorf("the demanded key's file alone: %v, want %v", err, c.old)
			}

			r, s := deviceWith(t, "Ledger", "8.0.8")
			w, err := s.Witness(context.Background(), key, c.body)
			if err != nil {
				t.Fatal(err)
			}
			if id, _ := identity.KeyHashOf(w.VKey[:]); id != key.Identity {
				t.Errorf("the witness is by %s, want the demanded %s", id, key.Identity)
			}
			argv := r.lastCall("transaction", "witness")
			if n := len(flagValues(argv, "--hw-signing-file")); n != c.files || len(flagValues(argv, "--out-file")) != n || r.called("transaction", "witness") != 1 {
				t.Errorf("%d signing files, want %d: %v", n, c.files, argv)
			}
			if contains(argv, "--allow-unrestricted-mode") {
				t.Error("unrestricted mode was implied")
			}
		})
	}
}

// A peer asks over a session for the stake key, with a body that retires the pool or ends
// the DRep whose key is on the same device. The device must not be made to sign with that
// key: the call holds the stake key alone, and what the tool makes of it is its answer.
// A companion that a peer may ask for is still shown.
//
// spec: SPO-Xparty-SEC-863
func TestAPeersRequestPutsNoAuthorityKeyIntoTheCall(t *testing.T) {
	drep := stake.KeyHash(pathHash(pathDRep))
	for name, c := range map[string]struct {
		body  txbuild.TxBody
		role  custody.Role
		files int
	}{
		"retirement, stake key":            {retirementBody(t), custody.RoleStake, 1},
		"end of a DRep, stake key":         {certificateBody(t, stake.Spec{Kind: stake.CertDRepRetirement, Stake: drep, Deposit: 500_000_000}), custody.RoleStake, 1},
		"DRep vote, stake key":             {voteBody(t), custody.RoleStake, 1},
		"withdrawal, a companion of stake": {withdrawalBody(t), custody.RolePayment, 2},
	} {
		t.Run(name, func(t *testing.T) {
			r, s := deviceWith(t, "Ledger", "8.0.8")
			_, err := s.WitnessWith(context.Background(), hwKey(c.role, "d"), c.body, txport.HardwareTxOptions{ForPeer: true})
			if (err == nil) != (c.files == 2) {
				t.Errorf("the answer: %v", err)
			}
			if n := len(flagValues(r.lastCall("transaction", "witness"), "--hw-signing-file")); n != c.files {
				t.Errorf("%d signing files, want %d", n, c.files)
			}
		})
	}
}

// A certificate of a key this device does not hold needs unrestricted mode: no file is
// made up for it, and the refusal says what to do.
//
// spec: SPO-Xcustody-INV-760, SPO-21b-SEC-003
func TestAKeyOfAnotherHolderIsLeftToTheTool(t *testing.T) {
	r, s := deviceWith(t, "Ledger", "8.0.8")
	body := certificateBody(t, stake.Spec{Kind: stake.CertDRepUpdate, Stake: stake.KeyHash{1, 2, 3}})
	if _, err := s.Witness(context.Background(), hwKey(custody.RolePayment, "d"), body); !errors.Is(err, hwcli.ErrExpertModeRequired) {
		t.Errorf("%v", err)
	}
	if n := len(flagValues(r.lastCall("transaction", "witness"), "--hw-signing-file")); n != 1 {
		t.Errorf("%d signing files", n)
	}
	if _, err := s.WitnessWith(context.Background(), hwKey(custody.RolePayment, "d"), body, txport.HardwareTxOptions{Unrestricted: true}); err != nil {
		t.Errorf("with the operator's consent: %v", err)
	}
	r.fake.Expert = "off"
	r.writeFake()
	if _, err := s.WitnessWith(context.Background(), hwKey(custody.RolePayment, "d"), body, txport.HardwareTxOptions{Unrestricted: true}); !errors.Is(err, hwcli.ErrExpertModeRequired) {
		t.Errorf("with expert mode off: %v", err)
	}
}

// All the keys of a pool registration in one request: the operator's two in one call, the
// owner in another, and the witnesses in the order of the request. A key of a
// multi-signature account is never in a call with an ordinary one.
//
// spec: SPO-Xcustody-INV-761, SPO-Xcustody-INV-762
func TestKeysAreSplitIntoTheCallsTheToolAccepts(t *testing.T) {
	ctx := context.Background()
	r, s := deviceWith(t, "Ledger", "8.0.8")
	keys := []custody.KeyRef{hwKey(custody.RoleStake, "d"), hwKey(custody.RolePoolCold, "d"), hwKey(custody.RolePayment, "d")}
	ws, err := s.WitnessMany(ctx, keys, registrationBody(t), txport.HardwareTxOptions{})
	if err != nil || r.called("transaction", "witness") != 2 {
		t.Fatalf("%d calls, %v", r.called("transaction", "witness"), err)
	}
	for i, p := range []string{pathStake, pathCold, pathPay} {
		if _, pub := fakeKey(p); string(ws[i].VKey[:]) != string(pub) {
			t.Errorf("witness %d is not by the key asked for", i)
		}
	}

	r.export(s, custody.RolePayment, "shared", pathShared)
	before := r.called("transaction", "witness")
	if _, err := s.WitnessMany(ctx, []custody.KeyRef{hwKey(custody.RolePayment, "d"), hwKey(custody.RolePayment, "shared")}, realBody(t), txport.HardwareTxOptions{}); err != nil {
		t.Fatal(err)
	}
	if n := r.called("transaction", "witness") - before; n != 2 {
		t.Errorf("%d calls for an ordinary and a multi-signature key", n)
	}
}

// What a Trezor signs of these, as the tool's source says: a delegation and a pool
// registration as the owner; not as the operator, and no vote.
//
// spec: SPO-Xcustody-INV-764
func TestWhatATrezorIsRefusedByTheTool(t *testing.T) {
	ctx := context.Background()
	_, s := deviceWith(t, "Trezor", "2.7.2")
	deleg := certificateBody(t, stake.Spec{Kind: stake.CertPoolDelegation, Stake: stake.KeyHash(pathHash(pathStake)), Pool: chain.PoolID{1}})
	if _, err := s.Witness(ctx, hwKey(custody.RolePayment, "d"), deleg); err != nil {
		t.Errorf("a delegation: %v", err)
	}
	if _, err := s.Witness(ctx, hwKey(custody.RoleStake, "d"), registrationBody(t)); err != nil {
		t.Errorf("a registration as owner: %v", err)
	}
	if _, err := s.Witness(ctx, hwKey(custody.RolePayment, "d"), registrationBody(t)); !errors.Is(err, hwcli.ErrColdKeyNeeded) {
		t.Errorf("a registration as payer: %v", err)
	}
	if _, err := s.Witness(ctx, hwKey(custody.RolePayment, "d"), retirementBody(t)); err == nil {
		t.Error("a retirement was signed")
	}
}
