package parties_test

import (
	"encoding/binary"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// Security review, round two: an enrolled peer that offered a proof of its own key
// could revoke that key for ever new devices, and each revoke was kept for months.
// The record is bounded now, and the flood does not drop the revoke of a proof
// that is recorded.
//
// spec: SPO-Xmail-IF-011
func TestReviewRevokesOfAPeersOwnKeyDoNotGrowTheRecord(t *testing.T) {
	a := newWS(t)
	good, evil, now := walletprooftest.NewWallet(1), walletprooftest.NewWallet(2), a.clk.t
	ally := party.Fingerprint{1}
	proof := party.WalletProof{WalletKey: party.WalletKey(good.Key), Device: ally, From: now.Unix() - 60, Until: now.Unix() + 3600}
	ps := []party.Party{{Name: "ally", Fingerprint: ally, Proof: &proof}}
	record := func(w ports.NamedWriter, k *walletprooftest.Wallet, dev party.Fingerprint) error {
		r := k.RevokeStatement(dev, false, now.Unix())
		vr, err := parties.VerifyWalletRevoke(r.Sign1, r.COSEKey, now)
		if err != nil {
			return err
		}
		_, err = parties.RecordRevoke(w, ps, vr, func(party.WalletKey) bool { return true }, now)
		return err
	}
	size := func(r ports.NamedReader) int {
		b, err := r.Get(ports.NamedRef{Name: "revokes", Kind: ports.PeerProofs})
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	if err := a.store.Update(ctx, func(w ports.NamedWriter) error {
		if err := record(w, good, ally); err != nil {
			return err
		}
		at := 0
		for i := range uint32(700) {
			dev := party.Fingerprint{2}
			binary.BigEndian.PutUint32(dev[4:], i)
			if err := record(w, evil, dev); err != nil {
				return err
			}
			if i == 299 {
				at = size(w)
			}
		}
		if n := size(w); n != at {
			t.Errorf("the record grew from %d to %d bytes", at, n)
		}
		rv, err := parties.ReadRevokes(w)
		if err != nil {
			return err
		}
		if _, gone := rv.Revoked(proof); !gone {
			t.Error("the flood dropped the revoke of a recorded proof")
		}
		newest := party.Fingerprint{2}
		binary.BigEndian.PutUint32(newest[4:], 699)
		if _, gone := rv.Revoked(party.WalletProof{WalletKey: party.WalletKey(evil.Key), Device: newest, From: proof.From, Until: proof.Until}); !gone {
			t.Error("the newest revoke was not kept")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
