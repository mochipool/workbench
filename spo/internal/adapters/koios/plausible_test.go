package koios

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// A provider that answers a fee constant of 4000 ADA is not believed: the
// reader the composition wires (chainport.Plausible) refuses the answer, and the
// refusal names the parameter, the value, the bound and the provider. The
// answers of a real network pass, from Koios and from the light-mode document.
//
// spec: SPO-Xchain-PRE-990
func TestAbsurdProtocolParametersOfKoiosAreRefused(t *testing.T) {
	good := fixture(t, "epoch_params.json")
	for name, c := range map[string][2]string{
		"fixed fee":    {`"min_fee_b":155381`, `"min_fee_b":4000000000`},
		"fee per byte": {`"min_fee_a":44`, `"min_fee_a":1000000`},
		"utxo byte":    {`"coins_per_utxo_size":"4310"`, `"coins_per_utxo_size":"4310000"`},
	} {
		if !strings.Contains(good, c[0]) {
			t.Fatalf("%s: the fixture has no %s", name, c[0])
		}
		f := newFake().on("GET /api/v1/epoch_params", ok(strings.Replace(good, c[0], c[1], 1)))
		k := f.client(t)
		_, err := chainport.Plausible(k).ProtocolParameters(context.Background())
		if !errors.Is(err, chain.ErrImplausibleParameters) {
			t.Fatalf("%s: %v", name, err)
		}
		for _, w := range []string{strings.Trim(strings.SplitN(c[1], ":", 2)[1], `"`), "bound", string(k.Source()), "nothing was built"} {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q does not say %q", name, err, w)
			}
		}
	}
	f := newFake().on("GET /api/v1/epoch_params", ok(good))
	if _, err := chainport.Plausible(f.client(t)).ProtocolParameters(context.Background()); err != nil {
		t.Fatalf("the fixture of a real network: %v", err)
	}
	doc := fixture(t, "light_parameters.json")
	l := newFake().on("GET /data/cardano/parms/preview-parameters.json", ok(doc)).light(t, lightNow)
	if _, err := chainport.Plausible(l).ProtocolParameters(context.Background()); err != nil {
		t.Fatalf("the light-mode document of a real network: %v", err)
	}
	bad := strings.Replace(doc, `"txFeeFixed": 155381`, `"txFeeFixed": 4000000000`, 1)
	l = newFake().on("GET /data/cardano/parms/preview-parameters.json", ok(bad)).light(t, lightNow)
	if _, err := chainport.Plausible(l).ProtocolParameters(context.Background()); !errors.Is(err, chain.ErrImplausibleParameters) {
		t.Fatalf("the light-mode document: %v", err)
	}
}
