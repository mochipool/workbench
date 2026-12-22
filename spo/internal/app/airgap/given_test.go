package airgap

import (
	"errors"
	"testing"
)

// The keys were made on the offline machine, so this workspace knows no address of
// that name: the typed one is used, when it is one that fits.
//
// spec: SPO-Xcustody-IF-011
func TestAddAGivenAddress(t *testing.T) {
	r := newRig(t)
	if _, err := r.newSnapshot().Run(bg); err != nil {
		t.Fatal(err)
	}
	add := func(name, given string, network uint8) error {
		uc := r.add()
		uc.Given, uc.NetworkID = given, network
		_, err := uc.Run(bg, name)
		return err
	}
	before := r.readText()
	for what, err := range map[string]error{
		"another network":                add("cold.payment", payAddr, 1),
		"no address":                     add("cold.payment", "addr_test1nonsense", 0),
		"a stake address as a payment":   add("cold.payment", stkAddr, 0),
		"a payment address as a staking": add("cold.staking", payAddr, 0),
	} {
		if !errors.Is(err, ErrGivenAddress) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if r.readText() != before {
		t.Error("a refusal changed the file")
	}
	if err := errors.Join(add("cold.payment", " "+payAddr+"\n", 0), add("cold.staking", stkAddr, 0)); err != nil {
		t.Fatal(err)
	}
	if us, err := r.file.Utxos(bg, payAddr); err != nil || len(us) != 2 {
		t.Errorf("%v %v", us, err)
	}
}
