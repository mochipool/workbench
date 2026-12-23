package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/wallet"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// allAt is a provider that knows every output at one address.
type allAt chain.Address

func (allAt) Source() chain.Source { return "test" }

func (a allAt) ResolveUtxos(_ context.Context, refs []chain.OutRef) (map[chain.OutRef]chain.Reading[chain.ResolvedUtxo], error) {
	out := map[chain.OutRef]chain.Reading[chain.ResolvedUtxo]{}
	for _, r := range refs {
		out[r] = chain.Value(chain.ResolvedUtxo{Address: chain.Address(a), Lovelace: 100_000_000})
	}
	return out, nil
}

// A coordinator is given one shared wallet by its name, and the wallet that was shown
// is the one that is signed for: when it goes while the operator reads, nothing is.
//
// spec: SPO-Xparty-SEC-866, SPO-Xparty-SEC-604, SPO-Xparty-INV-025
func TestASharedWalletIsGrantedByNameAndReadAgainBeforeTheSignature(t *testing.T) {
	s, ctx := newPscene(t), context.Background()
	f := s.bob
	hash := s.B.AddKey(custody.RolePayment, "bobpay")
	uc := wallet.SharedWallets{Store: s.B.Store}
	key, _, err := uc.PaymentKey(ctx, "bobpay")
	if err != nil {
		t.Fatal(err)
	}
	w, err := sharedwallet.New(2, []sharedwallet.Member{{Name: "me", Key: key}, {Name: "ann", Key: [32]byte{1}}})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := uc.Create(ctx, "ours", w)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][]string{{"--key-role", "payment", "--shared-wallet", "nobodys"}, {"--key-role", "stake", "--shared-wallet", "ours"}} {
		if _, err := f.run(f.term("y"), append([]string{"party", "scope", "coord"}, c...)...); err == nil {
			t.Errorf("%v was taken", c)
		}
	}
	out := f.must(f.term("y"), "party", "scope", "coord", "--key-role", "payment", "--shared-wallet", "ours")
	if !strings.Contains(out, fmt.Sprintf("shared wallets with the script [%x]", w.ScriptHash())) || strings.Contains(out, "UNSCOPED") || !strings.Contains(out, "for nothing else of that key") {
		t.Errorf("the scope:\n%s", out)
	}

	b, err := native.Ledger{}.BuildBody(txbuild.BodySpec{Inputs: []chain.Utxo{{TxID: chain.TxID{0x60}, Lovelace: 100_000_000}}, Fee: 200_000, TTL: 1500,
		Outputs: []txbuild.Output{{Address: addr, Lovelace: 99_800_000}}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := native.TxViewer{}.BodyOf(b.CBOR)
	if err != nil {
		t.Fatal(err)
	}
	f.own = allAt(addr)
	s.B.Resolver, s.B.Addresses, s.B.Owned = f.own, native.Ledger{}, party.OwnedKeys{Payment: [][28]byte{[28]byte(hash)}}
	s.B.Shared = []party.SharedWallet{{Name: "ours", Address: string(addr), Script: w.ScriptHash(), Required: 2, Members: [][28]byte{[28]byte(hash)}}}
	env := partyrig.Seal(t, s.C, s.B, party.SigningRequest{Collection: party.CollectionID{1}, KeyRole: custody.RolePayment, KeyHash: [28]byte(hash),
		Operation: string(custody.OpWitnessTx), TxBody: v, BodyHash: blake2b.Sum256(v), TTLSlot: 1500, NetworkMagic: partyrig.Magic}, 5*time.Minute)
	h, err := s.B.Signer().Handle(ctx, partyrig.Received(env, envelopeport.ViaNetwork))
	if err != nil || h.Effect != "stored" {
		t.Fatalf("%+v %v", h, err)
	}
	id := fmt.Sprintf("%x", h.Request[:])
	ref := ports.NamedRef{Name: "ours", Kind: ports.SharedWallet}
	term := f.term("y")
	term.onLine = func(string) {
		if err := s.B.Store.Update(ctx, func(w ports.NamedWriter) error { return w.Delete(ref) }); err != nil {
			t.Error(err)
		}
	}
	if _, err := f.run(term, "party", "approve", id); !errors.Is(err, multisig.ErrReviewStale) || len(f.outbox()) != 0 {
		t.Fatalf("signed for a wallet that is gone: %v", err)
	}
	if err := s.B.Store.Update(ctx, func(tx ports.NamedWriter) error { return tx.Put(ref, w.Render()) }); err != nil {
		t.Fatal(err)
	}
	out = f.must(f.term("y"), "party", "approve", id)
	if !strings.Contains(out, "SHARED WALLET ours") || !strings.Contains(out, "Signed.") {
		t.Errorf("%s", out)
	}
}
