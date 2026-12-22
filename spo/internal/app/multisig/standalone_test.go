package multisig_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

type fakeSubmit struct {
	id  chain.TxID
	err error
}

func (f *fakeSubmit) Source() chain.Source { return "test" }

func (f *fakeSubmit) Submit(context.Context, []byte) (chain.TxID, error) { return f.id, f.err }

// openShared opens a collection for a slot of bob's stake key through the hook that
// the commands use.
func openShared(t *testing.T, s *scene, name string) error {
	t.Helper()
	_, err := s.C.Coordinator().OpenCollecting(ctx, name, txflow.Collecting{Body: s.body, TTL: s.ttl,
		Slots:    []txflow.Slot{{Label: "bob.staking", Key: custody.KeyRef{Role: custody.RoleStake}, Hash: s.bobHash}},
		Summary:  txport.TxSummary{Kind: "stake delegation"},
		Queued:   txport.QueuedTx{Type: "Transaction", FromName: "apay"},
		Consumes: []ports.NamedRef{{Name: "bob", Kind: ports.DelegCert}}})
	return err
}

func exists(t *testing.T, s *scene, ref ports.NamedRef) (ok bool) {
	t.Helper()
	if err := s.C.Store.View(ctx, func(r ports.NamedReader) (err error) { ok, err = r.Exists(ref); return err }); err != nil {
		t.Fatal(err)
	}
	return ok
}

// A slot without a party opens, waits for its holder, can be given to a party, and
// the completed collection is sent as it was signed. A failed submission whose
// outcome is unknown keeps everything.
//
// spec: SPO-Xparty-PRE-301, SPO-Xparty-OUT-301
func TestStandaloneCollectionIsSentAsSigned(t *testing.T) {
	s := newScene(t, sceneOpt{})
	s.body = s.delegation(s.ttl)
	c := s.C.Coordinator()
	cert := ports.NamedRef{Name: "bob", Kind: ports.DelegCert}
	if err := s.C.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := w.Put(ports.NamedRef{Name: "apool", Kind: ports.PoolDescriptor}, []byte("{}")); err != nil {
			return err
		}
		return w.Put(cert, []byte("{}"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := openShared(t, s, "apool"); !errors.Is(err, multisig.ErrPoolOfThatName) {
		t.Fatalf("a pool's name: %v", err)
	}
	if err := openShared(t, s, "move"); err != nil {
		t.Fatal(err)
	}
	if err := openShared(t, s, "move"); !errors.Is(err, multisig.ErrCollectionExists) {
		t.Fatalf("twice: %v", err)
	}
	names, err := c.Standalones(ctx)
	if err != nil || !slices.Contains(names, "move") {
		t.Fatalf("list %v, %v", names, err)
	}

	sub := &fakeSubmit{id: s.body.ID}
	yes := func(context.Context, multisig.StandaloneInfo, txview.TxView, *txview.AuxView) (bool, error) {
		return true, nil
	}
	send := func(ask multisig.Ask) error {
		_, err := c.Send(ctx, multisig.SendRequest{Name: "move", Confirm: ask,
			Params: chain.ProtocolParameters{MaxTxSize: 16384},
			Pipeline: txflow.Pipeline{Signers: struct{ keyport.SignerDirectory }{}, Min: native.Ledger{}, Fees: native.Ledger{}, Bodies: native.Ledger{},
				Assembler: native.Ledger{}, Submitter: sub}})
		return err
	}
	if err := send(yes); !errors.Is(err, multisig.ErrNotComplete) {
		t.Fatalf("incomplete: %v", err)
	}
	s.ref = multisig.CollectionRef{Kind: multisig.KindStandalone, Name: "move"}
	if res := s.request(); res[0].Status == multisig.SlotRequested {
		t.Fatalf("an unassigned slot was asked for: %+v", res)
	}
	if _, err := c.Assign(ctx, s.ref, "bob.staking", "bob"); err != nil {
		t.Fatal(err)
	}
	s.request()
	s.bobHandles()
	s.bobApproves()
	s.bobFlush()
	if h := s.coordHandles(); len(h) != 1 || !h[0].Complete || h[0].Collection != "move" || h[0].Pool != "" {
		t.Fatalf("handled %+v", h)
	}
	if err := send(nil); !errors.Is(err, txflow.ErrNoConfirmer) {
		t.Fatalf("unasked: %v", err)
	}
	sub.err = chain.ErrSubmitOutcomeUnknown
	doc := ports.NamedRef{Name: "move", Kind: ports.MultisigCollection}
	if err := send(yes); !errors.Is(err, chain.ErrSubmitOutcomeUnknown) || !exists(t, s, doc) || !exists(t, s, cert) {
		t.Fatalf("unknown outcome: %v, collection kept %v", err, exists(t, s, doc))
	}
	sub.err = nil
	if err := send(yes); err != nil {
		t.Fatal(err)
	}
	if exists(t, s, doc) || exists(t, s, cert) {
		t.Error("what the transaction used up is still stored")
	}
}

// Files are taken only for the stored transaction and only signed.
//
// spec: SPO-Xparty-IF-301, SPO-Xparty-INV-301, SPO-Xparty-INV-844
func TestStandaloneCollectionByFileAndDiscard(t *testing.T) {
	s := newScene(t, sceneOpt{})
	s.body = s.delegation(s.ttl)
	c := s.C.Coordinator()
	if err := openShared(t, s, "move"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ExportFile(ctx, "move", "carol"); !errors.Is(err, signing.ErrUnknownSlot) {
		t.Fatalf("an unknown slot: %v", err)
	}
	if err := s.C.Store.Update(ctx, func(w ports.NamedWriter) error {
		var vk []byte
		if err := s.B.Store.View(ctx, func(r ports.NamedReader) (err error) {
			vk, err = r.Get(ports.NamedRef{Name: "bob", Kind: ports.StakingVKey})
			return err
		}); err != nil {
			return err
		}
		return w.Put(ports.NamedRef{Name: "bob", Kind: ports.StakingVKey}, vk)
	}); err != nil {
		t.Fatal(err)
	}
	slot, file, err := c.ExportFile(ctx, "move", "bob")
	if err != nil || slot.Name != "bob.staking" {
		t.Fatalf("%v, %v", slot.Name, err)
	}
	if _, _, err := c.ImportFile(ctx, "move", file, false); !errors.Is(err, multisig.ErrFileNotSigned) {
		t.Fatalf("an unsigned file: %v", err)
	}
	// The same slot of another transaction.
	other := s.body
	s.body = s.delegation(s.ttl + 1)
	if err := openShared(t, s, "other"); err != nil {
		t.Fatal(err)
	}
	s.body = other
	tf, err := pool.ParseTransferFile(file)
	if err != nil {
		t.Fatal(err)
	}
	info, err := c.Standalone(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	if err := tf.Matches(info.Coll); err == nil {
		t.Error("a file of one transaction matches another")
	}
	// Signed, and taken in twice.
	tf.SignedWitness = pool.WitnessEnvelope(s.B.SignID(custody.RoleStake, "bob", s.body.ID))
	for _, again := range []bool{false, true} {
		in, err := c.ImportWitness(ctx, "move", tf.Render(), false)
		if err != nil || in.Unchanged != again || len(in.Coll.Missing()) != 0 || in.Coll.Version != 2 {
			t.Errorf("import, again %v: %+v %v", again, in, err)
		}
	}
	if err := c.Discard(ctx, "move"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Standalone(ctx, "move"); !errors.Is(err, multisig.ErrNoCollection) {
		t.Fatalf("after a discard: %v", err)
	}
	if names, _ := c.Standalones(ctx); slices.Contains(names, "move") || !slices.Contains(names, "other") {
		t.Errorf("list %v", names)
	}
}

// The coordinator's word does not decide who signs: the body does.
//
// spec: SPO-Xparty-SEC-841, SPO-Xparty-SEC-842
func TestACollectionIsForTheSignersOfItsBody(t *testing.T) {
	s := newScene(t, sceneOpt{})
	bob := signing.Slot{Name: "bob.staking", Role: custody.RoleStake, KeyHash: s.bobHash, PartyFingerprint: s.fp("bob")}
	disguised := s.coldSlot() // the cold key as an owner's, which could be asked for over a network
	disguised.Name, disguised.Role, disguised.PartyFingerprint = "carol.staking", custody.RoleStake, s.fp("bob")
	for name, tc := range map[string]struct {
		body  txbuild.TxBody
		slots []signing.Slot
		want  error
	}{
		"a signer left out":             {s.body, []signing.Slot{bob}, signing.ErrMissingSigner},
		"a cold key called a stake key": {s.body, []signing.Slot{bob, disguised}, signing.ErrMalformed},
		"a signer that is not needed":   {partyrig.Body(t, s.ttl), []signing.Slot{bob}, signing.ErrNotRequired},
	} {
		_, err := s.C.Coordinator().Open(ctx, multisig.OpenRequest{Name: "wrong", Body: tc.body, TTL: s.ttl, Slots: tc.slots, ByFile: true})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if exists(t, s, ports.NamedRef{Name: "wrong", Kind: ports.MultisigCollection}) {
			t.Errorf("%s: something was stored", name)
		}
	}
}
