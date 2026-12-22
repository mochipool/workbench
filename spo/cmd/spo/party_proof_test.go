package main

import (
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/hwcli"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// A wallet proof is signed on a device only through the type made for it, and
// without a device the vault is all there is.
//
// spec: SPO-Xwalletproof-PRE-021
func TestProofSignersWiring(t *testing.T) {
	if s := proofSigners(nil, nil); s.Device != nil {
		t.Error("a device without one configured")
	}
	var none *hwcli.Lazy
	if s := proofSigners(nil, none); s.Device != nil {
		t.Error("a nil session became a device")
	}
	if s := proofSigners(nil, &hwcli.Lazy{}); s.Device == nil {
		t.Error("the configured device does not sign wallet proofs")
	}
}

type utxosOf struct{ chainport.UtxoReader }

// The node answers what is at an address, and the web provider is its second source.
//
// spec: SPO-Xparty-INV-105
func TestTheWebProviderIsTheSecondSourceOfAHandle(t *testing.T) {
	node, web := utxosOf{}, &utxosOf{}
	env := &cli.Env{Utxos: node}
	mergeWeb(env, &cli.Env{Utxos: web})
	if env.Utxos != chainport.UtxoReader(node) || env.UtxoCross != chainport.UtxoReader(web) {
		t.Errorf("%v %v", env.Utxos, env.UtxoCross)
	}
}
