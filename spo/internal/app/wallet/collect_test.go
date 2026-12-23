package wallet

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
)

// A payment from a wallet of which only the public key is here: refused, unless its
// signature is collected. Then nothing is signed or sent, and a declined summary or a
// collection that does not open is an error.
//
// spec: SPO-Xparty-PRE-600
func TestAPaymentIsSignedElsewhere(t *testing.T) {
	for name, send := range map[string]func(r *rig, c txflow.Collector) (SendResult, error){
		"lovelace": func(r *rig, c txflow.Collector) (SendResult, error) { r.uc.Collect = c; return r.run("5000000") },
		"assets": func(r *rig, c txflow.Collector) (SendResult, error) {
			uc := r.assetsUC()
			uc.Collect = c
			res, err := r.sendAssets(t, uc, rigPolicy+"74 1", nil)
			return res.SendResult, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			delete(r.store.files, ports.NamedRef{Name: "w", Kind: ports.AddrSKey})
			delete(r.store.files, ports.NamedRef{Name: "w.payment", Kind: ports.AddrSKey})
			if _, err := send(r, nil); !errors.Is(err, ErrNoSigningKey) {
				t.Fatalf("no key and no collection: %v", err)
			}
			// known by its public half: no signer and no device
			none := keyport.SignerFunc(func(custody.KeyRef) (keyport.Signer, error) { return nil, errors.New("not held here") })
			r.uc.Signers = none
			var got *txflow.Collecting
			res, err := send(r, func(_ context.Context, x txflow.Collecting) error { got = &x; return nil })
			if err != nil {
				t.Fatal(err)
			}
			if got == nil || len(got.Slots) != 1 || got.Slots[0].Key.Role != custody.RolePayment || !res.Collecting || res.Submitted || res.Queued {
				t.Errorf("%+v %+v", got, res)
			}
			boom := errors.New("the name is taken")
			if _, err := send(r, func(context.Context, txflow.Collecting) error { return boom }); !errors.Is(err, boom) {
				t.Errorf("a collection that does not open: %v", err)
			}
			r.conf.yes, got = false, nil
			if _, err := send(r, func(_ context.Context, x txflow.Collecting) error { got = &x; return nil }); !errors.Is(err, ErrDeclined) || got != nil {
				t.Errorf("declined: %v, opened %v", err, got != nil)
			}
			if len(r.queue.got) != 0 {
				t.Error("something was queued")
			}
		})
	}
}
