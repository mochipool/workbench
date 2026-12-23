package multisig_test

import (
	"encoding/hex"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// The id of a session on the wire: requests that wait at a peer carry it, so it may
// never change for the same place, time and body.
//
// spec: SPO-Xparty-INV-840
func TestGoldenWireIDOfASession(t *testing.T) {
	c := signing.Session{ID: 1700000000, Body: txbuild.TxBody{ID: chain.TxID{1, 2, 3}}}
	for ref, want := range map[multisig.CollectionRef]string{
		{Kind: multisig.KindPool, Name: "mypool"}:       "8f9345d55e56b82767a8cdae3a7ce9bc",
		{Kind: multisig.KindStandalone, Name: "mypool"}: "76ea1956df59de7afe9be657018b5b9e",
	} {
		id := multisig.CollectionID(ref, c)
		if got := hex.EncodeToString(id[:]); got != want {
			t.Errorf("%v: %s", ref, got)
		}
	}
}
