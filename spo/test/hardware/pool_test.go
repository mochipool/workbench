package hardware_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/app/poolops"
	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
	"github.com/mochipool/workbench/spo/test/world"
)

const hwPoolDescriptor = `{
  "poolName": "mypool",
  "poolOwner": [
    {"ownerName": "hw", "ownerWitness": "local"}
  ],
  "poolRewards": "hw",
  "poolPledge": "100000000000",
  "poolCost": "340000000",
  "poolMargin": "0.10",
  "poolRelays": [
    {"relayType": "dns", "relayEntry": "relay.example.org", "relayPort": "3001"}
  ],
  "poolMetaName": "My Pool",
  "poolMetaDescription": "A pool for tests",
  "poolMetaTicker": "MYPL",
  "poolMetaHomepage": "https://example.org",
  "poolMetaUrl": "https://example.org/mypool.metadata.json",
  "poolExtendedMetaUrl": "",
  "---": "--- DO NOT EDIT OR DELETE BELOW THIS LINE ---"
}
`

type noPools struct{}

func (noPools) Source() chain.Source { return "fake chain" }
func (noPools) PoolState(context.Context, chain.PoolID) (chain.Reading[chain.PoolState], error) {
	return chain.None[chain.PoolState](), nil
}

// ledgerPool is a workspace whose cold key, paying key and owner stake key are on one
// Ledger, with the certificates made.
func ledgerPool(t *testing.T) (*world.World, poolops.RegisterPool, poolops.ColdKeysGenerated) {
	t.Helper()
	ctx := context.Background()
	w := world.New(t)
	w.UseHardware("Ledger", "8.0.8")
	w.Bodies = world.LegacyInputs{Ledger: w.Ledger}
	w.Chain.Params.StakePoolDeposit, w.Chain.Params.MinPoolCost, w.Chain.Params.PoolRetireMaxEpoch = 500_000_000, 170_000_000, 18
	acc := account(t, w, "hw", custody.PlaceHardware, 900_000_000)
	cold, err := (poolops.GenerateColdKeys{Store: w.Store, KeyGen: native.SoftwareKeys{}, Hardware: w.Exporter()}).
		Run(ctx, poolops.GenerateColdKeysRequest{Pool: "mypool", Place: custody.PlaceHardware})
	if err != nil {
		t.Fatal(err)
	}
	// The owner's delegation certificate (05b) is a file the registration reads even
	// when it is not attached.
	skEnv, err := keyfile.ParseEnvelope(acc.StakeVKey)
	if err != nil {
		t.Fatal(err)
	}
	skRaw, _ := skEnv.Key32()
	dc, err := w.Ledger.BuildCertificate(stake.Spec{Kind: stake.CertPoolDelegation, Stake: stake.KeyHash(txbuild.HashKey(skRaw)), Pool: cold.PoolID})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Store.Update(ctx, func(wr ports.NamedWriter) error {
		return wr.Put(ports.NamedRef{Name: "hw", Kind: ports.DelegCert}, dc.Envelope)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := (poolops.GenerateVrfKeys{Store: w.Store, KeyGen: native.KeyGen{}}).Run(ctx, poolops.GenerateVrfKeysRequest{Pool: "mypool"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.Dir, "mypool.pool.json"), []byte(hwPoolDescriptor), 0o600); err != nil {
		t.Fatal(err)
	}
	gen := poolops.GeneratePoolCertificate{Store: w.Store, Params: w.Chain, Certs: w.Ledger, Hasher: w.Ledger, Clock: fixedClock{}, NetworkID: w.Network}
	if _, err := gen.Run(ctx, poolops.GenerateRequest{Pool: "mypool"}); err != nil {
		t.Fatal(err)
	}
	uc := poolops.RegisterPool{Store: w.Store, Addresses: w.Ledger, Params: w.Chain, Tip: w.Chain, Utxos: w.Chain, Pipeline: w.Pipeline(),
		PoolCerts: w.Ledger, StakeCerts: w.Ledger, TxIDs: w.Ledger, Hasher: w.Ledger, Clock: fixedClock{},
		Pools: noPools{}, Sources: poolops.SingleSourceAcknowledged, OnSingle: noopSingle}
	return w, uc, cold
}

// A pool registration whose cold key, paying key and owner stake key are all on
// one Ledger (05c): the registration is canonicalised before it is shown, the
// device witnesses it in two calls (as the operator with the cold and the paying key,
// then as the owner), only the registration certificate is attached
// (a hardware wallet is involved, SPO-05c-INV-006), and the transaction that was
// submitted carries the three witnesses.
//
// spec: SPO-05c-EXT-004, SPO-05c-EXT-006, SPO-05c-INV-006, SPO-05c-EXT-003, SPO-05c-PRE-009, SPO-Xcustody-INV-761, SPO-Xcustody-INV-762
func TestPoolRegistrationWithLedgerColdKeyPayerAndOwner(t *testing.T) {
	ctx := context.Background()
	w, uc, cold := ledgerPool(t)
	res, err := uc.Run(ctx, poolops.RegisterRequest{Pool: "mypool", Payer: "hw.payment"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Submitted || res.Type != signing.PoolRegistration || len(w.Chain.Submitted) != 1 {
		t.Fatalf("%+v", res)
	}
	ws, err := (native.TxViewer{}).Witnesses(w.Chain.Submitted[0])
	if err != nil || len(ws) != 3 {
		t.Fatalf("witnesses %d %v", len(ws), err)
	}
	coldEnv, _ := keyfile.ParseEnvelope(cold.VKey)
	coldRaw, _ := coldEnv.Key32()
	found := false
	for _, x := range ws {
		found = found || string(x.VKey[:]) == string(coldRaw)
	}
	if !found {
		t.Error("the pool's cold key did not witness the registration")
	}
	if n := w.HW.Count("transaction", "witness"); n != 2 {
		t.Errorf("%d witness calls: %v", n, w.HW.Calls())
	}
	// The body shown was the canonical one: no transform follows the first witness.
	seen := false
	for _, c := range w.HW.Calls() {
		if len(c) > 1 && c[0] == "transaction" && c[1] == "witness" {
			seen = true
		}
		if len(c) > 1 && c[0] == "transaction" && c[1] == "transform" && seen {
			t.Error("a transform after a witness")
		}
	}
	if strings.Contains(fmt.Sprint(w.HW.Calls()), "--allow-unrestricted-mode") {
		t.Error("unrestricted mode was implied")
	}
}

// signSlot signs one open slot of the collection by file, as `pool witness export`,
// `sign` and `import` do on two computers.
func signSlot(t *testing.T, w *world.World, slot string) {
	t.Helper()
	ctx := context.Background()
	_, file, err := poolops.ExportWitness{Store: w.Store, TxIDs: w.Ledger, Clock: fixedClock{}}.Run(ctx, "mypool", slot)
	if err != nil {
		t.Fatal(slot, err)
	}
	signed, err := poolops.SignWitnessFile{Store: w.Store, Tip: w.Chain, Clock: fixedClock{}, Viewer: native.TxViewer{}, TxIDs: w.Ledger,
		Signers: w.Pipeline().Signers, Approver: yes{}, NetworkMagic: 2}.Run(ctx, poolops.SignRequest{File: file, Key: strings.TrimSuffix(slot, ".staking")})
	if err != nil {
		t.Fatal(slot, err)
	}
	if _, err := (poolops.ImportWitness{Store: w.Store, Tip: w.Chain, TxIDs: w.Ledger}).Run(ctx, poolops.ImportRequest{Pool: "mypool", File: signed.File}); err != nil {
		t.Fatal(slot, err)
	}
}

func rename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

// The Ledger that holds the cold key and an owner's stake key is with another computer;
// the paying computer has the public keys and pays from a key in its workspace. The body is
// in the device's form before anybody signs, and the device signs it by file as the
// operator and, in a call of its own, as the owner. A stand-in for the device (fakehw): a
// real one must still show and accept the registration.
//
// spec: SPO-Xparty-PRE-202, SPO-Xparty-INV-012, SPO-05c-INV-006, SPO-Xcustody-INV-761
func TestPoolRegistrationWithALedgerColdKeyElsewhere(t *testing.T) {
	ctx := context.Background()
	w, uc, cold := ledgerPool(t)
	account(t, w, "pay", custody.PlaceVault, 900_000_000)
	hws := filepath.Join(w.Dir, "mypool.node.hwsfile")
	away := filepath.Join(t.TempDir(), "hws")
	rename(t, hws, away)
	uc.AllowPending = true
	res, err := uc.Run(ctx, poolops.RegisterRequest{Pool: "mypool", Payer: "pay.payment"})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(res.Missing)
	if !slices.Equal(res.Missing, []string{"hw.staking", "mypool.node"}) || w.HW.Count("transaction", "transform") == 0 {
		t.Fatalf("missing %v, calls %v", res.Missing, w.HW.Calls())
	}
	rename(t, away, hws) // the other computer
	for _, slot := range res.Missing {
		signSlot(t, w, slot)
		if n := strings.Count(strings.Join(w.HW.Last("transaction", "witness"), " "), "--hw-signing-file"); n != 1 {
			t.Errorf("%s: %d signing files in the call, want its own only", slot, n)
		}
	}
	rename(t, hws, away)
	uc.AllowPending = false
	if res, err = uc.Run(ctx, poolops.RegisterRequest{Pool: "mypool", Payer: "pay.payment"}); err != nil || !res.Submitted {
		t.Fatalf("%+v %v", res, err)
	}
	ws, err := (native.TxViewer{}).Witnesses(w.Chain.Submitted[0])
	if err != nil || len(ws) != 3 {
		t.Fatalf("witnesses %d %v", len(ws), err)
	}
	env, _ := keyfile.ParseEnvelope(cold.VKey)
	raw, _ := env.Key32()
	if !slices.ContainsFunc(ws, func(x txbuild.Witness) bool { return string(x.VKey[:]) == string(raw) }) {
		t.Error("the cold key did not witness the registration")
	}
}

// Every slot of a registration on one Ledger, signed one at a time by file. The payer's
// slot alone would be refused ("Missing pool cold key signing file"): the call carries the
// cold key's file too, and the witness of the cold key, which nobody asked for, is dropped.
//
// spec: SPO-Xcustody-INV-761, SPO-Xcustody-INV-763
func TestAPayerSlotSignedAloneShowsTheDeviceItsColdKey(t *testing.T) {
	ctx := context.Background()
	w, uc, _ := ledgerPool(t)
	uc.AllowPending = true
	res, err := uc.Run(ctx, poolops.RegisterRequest{Pool: "mypool", Payer: "hw.payment"})
	if err != nil || len(res.Missing) != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	signSlot(t, w, "hw.payment")
	if n := strings.Count(strings.Join(w.HW.Last("transaction", "witness"), " "), "--hw-signing-file"); n != 2 {
		t.Errorf("%d signing files with the payer's slot, want the cold key's too", n)
	}
	var raw []byte
	if err := w.Store.View(ctx, func(r ports.NamedReader) error {
		raw, err = r.Get(ports.NamedRef{Name: "mypool", Kind: ports.PoolDescriptor})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	d, err := pool.ParseDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	coll, err := d.Collection(w.Ledger.TransactionID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range coll.Slots {
		if s.Filled() != (s.Name == "hw.payment") {
			t.Errorf("slot %s filled=%v after the payer alone signed", s.Name, s.Filled())
		}
	}
	signSlot(t, w, "mypool.node")
	signSlot(t, w, "hw.staking")
	uc.AllowPending = false
	if res, err = uc.Run(ctx, poolops.RegisterRequest{Pool: "mypool", Payer: "hw.payment"}); err != nil || !res.Submitted {
		t.Fatalf("%+v %v", res, err)
	}
	if ws, err := (native.TxViewer{}).Witnesses(w.Chain.Submitted[0]); err != nil || len(ws) != 3 {
		t.Fatalf("witnesses %d %v", len(ws), err)
	}
}

// A device that pays without holding the pool's cold key cannot sign a registration in any
// mode: refused in the plan, before the operator or the device is asked anything, whether
// or not the other signatures may come later.
//
// spec: SPO-Xcustody-INV-761
func TestADevicePayerWithoutTheColdKeyIsRefusedEarly(t *testing.T) {
	for _, pending := range []bool{false, true} {
		w, uc, _ := ledgerPool(t)
		rename(t, filepath.Join(w.Dir, "mypool.node.hwsfile"), filepath.Join(t.TempDir(), "hws"))
		uc.AllowPending = pending
		before := w.HW.Prompts()
		_, err := uc.Run(context.Background(), poolops.RegisterRequest{Pool: "mypool", Payer: "hw.payment"})
		if err == nil || pending && !errors.Is(err, txflow.ErrDevicePayer) {
			t.Fatalf("pending=%v: %v", pending, err)
		}
		if w.HW.Prompts() != before || len(w.Conf.Seen) != 0 || len(w.Chain.Submitted) != 0 {
			t.Errorf("pending=%v: %d calls, %d questions", pending, w.HW.Prompts()-before, len(w.Conf.Seen))
		}
	}
}

type yes struct{}

func (yes) ApproveSigning(context.Context, reviewport.SigningAsk) (bool, error) { return true, nil }
