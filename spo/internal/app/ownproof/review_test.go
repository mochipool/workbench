package ownproof_test

import (
	"bytes"
	"fmt"
	"strconv"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
	"github.com/mochipool/workbench/spo/internal/ports"
)

var own = ports.NamedRef{Name: "self", Kind: ports.OwnProof}

// A record of an earlier version: the revokes it kept for its relays are accepted
// unread, whatever they hold, and the next write drops them; the latest revoke
// not-before of this device is kept, and the next binding is later than it.
//
// spec: SPO-Xparty-INV-043, SPO-Xwalletproof-PRE-059
func TestRecordOfTheRelayVersionLoads(t *testing.T) {
	r := newRig(t)
	self := walletprooftest.Device(r.dev)
	nb := r.clk.Now().Unix()
	old := []byte(`{"v":1,"revokes":[{"kind":"wallet","until":1800000100,"statement":"00","cose_key":"00","recorded_at":["home"]},{"kind":"device","until":5}],` +
		`"not_before":[{"device":"` + hexFP(self) + `","at":` + strconv.FormatInt(nb, 10) + `}]}`)
	if err := r.store.Update(ctx, func(w ports.NamedWriter) error { return w.Put(own, old) }); err != nil {
		t.Fatal(err)
	}
	if st := r.state(); st.NotBefore[self] != nb {
		t.Fatalf("the not-before of this device: %+v", st)
	}
	res, err := r.svc.Bind(ctx, r.key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Binding.From <= nb {
		t.Fatalf("a binding from %d not after the not-before %d", res.Binding.From, nb)
	}
	var raw []byte
	if err := r.store.View(ctx, func(rd ports.NamedReader) error { var err error; raw, err = rd.Get(own); return err }); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("revokes")) || !bytes.Contains(raw, []byte("not_before")) {
		t.Fatalf("the record after a write: %s", raw)
	}
}

// A record whose binding is another device's (from before a rotation) is not
// this device's binding: it is reported and dropped at the next write.
//
// spec: SPO-Xwalletproof-OUT-097
func TestForeignBindingIsDroppedWithANotice(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.Bind(ctx, r.key, 0); err != nil {
		t.Fatal(err)
	}
	other := r.service(r.store)
	other.Device = walletprooftest.Device(2)
	s, err := other.Status(ctx)
	if err != nil || s.Binding != nil || s.Foreign == nil || s.Foreign.Device != walletprooftest.Device(r.dev) {
		t.Fatalf("status %+v %v", s, err)
	}
	if _, err := other.Bind(ctx, r.key, 0); err != nil {
		t.Fatal(err)
	}
	if s, err := other.Status(ctx); err != nil || s.Binding == nil || s.Foreign != nil {
		t.Fatalf("status after a bind %+v %v", s, err)
	}
}

// A binding record written before the rename opens: the kind and every key are
// spelled out here.
//
// spec: SPO-Xwalletproof-INV-101, SPO-Xwalletproof-OUT-097
func TestBindingRecordWrittenBeforeTheRenameLoads(t *testing.T) {
	if ports.OwnProof != "relay.own" {
		t.Fatalf("the stored kind changed: %q", ports.OwnProof)
	}
	r := newRig(t)
	from := r.clk.Now().Unix() - 60
	w := walletprooftest.NewWallet(4)
	st := w.BindingStatement(walletprooftest.Device(r.dev), from, from+7*24*3600, false)
	old := fmt.Sprintf(`{"v":1,"binding":{"statement":"%x","cose_key":"%x"}}`, st.Sign1, st.COSEKey)
	if err := r.store.Update(ctx, func(wr ports.NamedWriter) error { return wr.Put(own, []byte(old)) }); err != nil {
		t.Fatal(err)
	}
	got := r.state()
	if got.Binding == nil || got.Binding.WalletKey != party.WalletKey(w.Key) {
		t.Fatalf("%+v", got)
	}
}
