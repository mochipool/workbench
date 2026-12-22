package relayself_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/relaybinding"
	"github.com/mochipool/workbench/spo/internal/app/relayself"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relaybind"
	"github.com/mochipool/workbench/spo/internal/domain/relaybind/relaybindtest"
	"github.com/mochipool/workbench/spo/internal/domain/relaywallet"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/test/plainstore"
)

var ctx = context.Background()

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// walletSigner signs the statements with a test wallet, as the vault does, and
// counts them.
type walletSigner struct {
	w      *relaybindtest.Wallet
	signed *int
}

func (walletSigner) Profile() custody.Profile { return custody.Profile{} }
func (s walletSigner) SignRelayBinding(_ context.Context, _ relaywallet.WalletKey, b relaybind.Binding) (ports.SignedMessage, error) {
	*s.signed++
	p, err := b.Render()
	return ports.SignedMessage{Sign1: s.w.Sign1(p, false), Key: s.w.COSEKey()}, err
}
func (s walletSigner) SignRelayRevoke(_ context.Context, _ relaywallet.WalletKey, r relaybind.Revoke) (ports.SignedMessage, error) {
	*s.signed++
	p, err := r.Render()
	return ports.SignedMessage{Sign1: s.w.Sign1(p, false), Key: s.w.COSEKey()}, err
}

type rig struct {
	t      *testing.T
	store  ports.NamedStore
	clk    *clock
	wallet *relaybindtest.Wallet
	key    relaywallet.WalletKey
	dev    byte
	svc    relayself.Service
	signed int // statements the wallet signed
	pools  map[[28]byte]bool
}

func keyOf(t *testing.T, w *relaybindtest.Wallet) relaywallet.WalletKey {
	id, err := identity.NewRef(identity.KindKeyHash, w.Key[:])
	if err != nil {
		t.Fatal(err)
	}
	k, err := relaywallet.FromRef(custody.KeyRef{Role: custody.RolePayment, Identity: id})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func payment(_ context.Context, id identity.Ref) (custody.RoleHistory, bool, error) {
	h, err := custody.NewRoleHistory(id, custody.RolePayment)
	return h, true, err
}

func newRig(t *testing.T) *rig {
	t.Helper()
	st, err := plainstore.OpenTestnet(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, store: st, clk: &clock{t: time.Unix(1_800_000_000, 0).UTC()}, wallet: relaybindtest.NewWallet(3), dev: 1}
	r.key = keyOf(t, r.wallet)
	r.svc = r.service(st)
	return r
}

func (r *rig) service(st ports.NamedStore) relayself.Service {
	return relayself.Service{Store: st, Clock: r.clk, Device: relaybindtest.Device(r.dev),
		Sign:    relaybinding.Service{Signer: walletSigner{w: r.wallet, signed: &r.signed}, Clock: r.clk, History: payment},
		PoolIDs: func(context.Context) (map[[28]byte]bool, error) { return r.pools, nil }}
}

func (r *rig) state() relayself.State {
	r.t.Helper()
	s, err := r.svc.Load(ctx)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

// A software key binds this device and the binding is stored; a renewal
// replaces it; status shows it with the renewal warning near its end.
//
// spec: SPO-Xrelaybind-PRE-059, SPO-Xrelaybind-OUT-097, SPO-Xrelaybind-IF-021
func TestBindStoresAndRenews(t *testing.T) {
	r := newRig(t)
	res, err := r.svc.Bind(ctx, r.key, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	st := r.state()
	if st.Binding == nil || !bytes.Equal(st.Binding.Statement, res.Statement) || st.Binding.WalletKey != party.WalletKey(r.wallet.Key) {
		t.Fatalf("stored %+v", st.Binding)
	}
	s, err := r.svc.Status(ctx)
	if err != nil || s.Binding == nil || s.RenewDue || s.Expired {
		t.Fatalf("status %+v %v", s, err)
	}
	r.clk.advance(20 * 24 * time.Hour)
	if s, _ := r.svc.Status(ctx); !s.RenewDue {
		t.Fatalf("no renewal warning 10 days before the end: %+v", s)
	}
	res2, err := r.svc.Bind(ctx, r.key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if st := r.state(); !bytes.Equal(st.Binding.Statement, res2.Statement) || st.Binding.From <= res.Binding.From {
		t.Fatalf("not replaced by the renewal: %+v", st.Binding)
	}
	r.clk.advance(100 * 24 * time.Hour)
	if s, _ := r.svc.Status(ctx); !s.Expired {
		t.Fatalf("an ended binding is not shown as expired: %+v", s)
	}
}

// SetBinding's rule: a binding of another device, one that does not verify and
// an older one are refused and change nothing; the same one again is no change.
//
// spec: SPO-Xrelaybind-PRE-059
func TestSetBindingRules(t *testing.T) {
	r := newRig(t)
	now := r.clk.Now().Unix()
	cur := r.wallet.BindingStatement(relaybindtest.Device(r.dev), now-30, now+3600, false)
	if err := r.svc.SetBinding(ctx, cur.Sign1, cur.COSEKey); err != nil {
		t.Fatal(err)
	}
	older := r.wallet.BindingStatement(relaybindtest.Device(r.dev), now-60, now+7200, false)
	if err := r.svc.SetBinding(ctx, older.Sign1, older.COSEKey); !errors.Is(err, relayself.ErrOlder) {
		t.Fatalf("an older binding: %v", err)
	}
	other := r.wallet.BindingStatement(relaybindtest.Device(9), now-10, now+3600, false)
	if err := r.svc.SetBinding(ctx, other.Sign1, other.COSEKey); !errors.Is(err, relaybind.ErrDeviceMismatch) {
		t.Fatalf("another device's: %v", err)
	}
	bad := bytes.Clone(cur.Sign1)
	bad[len(bad)-1] ^= 1
	if err := r.svc.SetBinding(ctx, bad, cur.COSEKey); !errors.Is(err, relaybind.ErrBadSignature) {
		t.Fatalf("forged: %v", err)
	}
	if err := r.svc.SetBinding(ctx, cur.Sign1, cur.COSEKey); err != nil {
		t.Fatalf("the same again: %v", err)
	}
	if st := r.state(); !bytes.Equal(st.Binding.Statement, cur.Sign1) {
		t.Fatal("a refused binding changed the state")
	}
}

// Print stores the prepared request; import verifies the wallet's answer
// against it, stores the binding and clears it. A forged answer, an answer for
// another device, a replay of an older binding and an expired request are
// refused and store nothing.
//
// spec: SPO-Xrelaybind-IF-021, SPO-Xrelaybind-PRE-059
func TestPrintAndImportBinding(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.ImportBinding(ctx, []byte{1}, []byte{1}); !errors.Is(err, relayself.ErrNoPrepared) {
		t.Fatalf("import with nothing prepared: %v", err)
	}
	p, err := r.svc.PrintBinding(ctx, relaybinding.ExternalWallet{KeyHash: r.wallet.Key}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if st := r.state(); st.Prepared == nil || st.Prepared.ID != p.ID {
		t.Fatal("the prepared request is not stored")
	}
	forged := r.wallet.Sign1(p.Payload, false)
	forged[len(forged)-1] ^= 1
	if _, err := r.svc.ImportBinding(ctx, forged, r.wallet.COSEKey()); !errors.Is(err, relaybinding.ErrImport) {
		t.Fatalf("forged: %v", err)
	}
	wrongDev := r.wallet.BindingStatement(relaybindtest.Device(7), p.Binding.From, p.Binding.Until, false)
	if _, err := r.svc.ImportBinding(ctx, wrongDev.Sign1, wrongDev.COSEKey); !errors.Is(err, relaybinding.ErrImport) {
		t.Fatalf("another device: %v", err)
	}
	if r.state().Binding != nil {
		t.Fatal("a refused import stored a binding")
	}
	got, err := r.svc.ImportBinding(ctx, r.wallet.Sign1(p.Payload, false), r.wallet.COSEKey())
	if err != nil {
		t.Fatal(err)
	}
	st := r.state()
	if st.Prepared != nil || st.Binding == nil || !bytes.Equal(st.Binding.Statement, got.Statement) {
		t.Fatalf("after import %+v", st)
	}
	// a replay of the same answer: nothing prepared any more
	if _, err := r.svc.ImportBinding(ctx, got.Statement, got.COSEKey); !errors.Is(err, relayself.ErrNoPrepared) {
		t.Fatalf("a replayed import: %v", err)
	}
	// a request kept past ten minutes
	if _, err := r.svc.PrintBinding(ctx, relaybinding.ExternalWallet{KeyHash: r.wallet.Key}, 0); err != nil {
		t.Fatal(err)
	}
	r.clk.advance(11 * time.Minute)
	p2 := r.state().Prepared
	if _, err := r.svc.ImportBinding(ctx, r.wallet.Sign1(p2.Payload, false), r.wallet.COSEKey()); !errors.Is(err, relaybinding.ErrPreparedExpired) {
		t.Fatalf("expired request: %v", err)
	}
}

// A tampered, truncated, oversize or unknown-field record is refused, and so is a
// stored binding that does not verify.
//
// spec: SPO-Xrelaybind-OUT-097
func TestTamperedRecordIsRefused(t *testing.T) {
	r := newRig(t)
	if _, err := r.svc.Bind(ctx, r.key, 0); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	ref := ports.NamedRef{Name: "self", Kind: ports.RelayOwn}
	if err := r.store.View(ctx, func(rd ports.NamedReader) error { var err error; raw, err = rd.Get(ref); return err }); err != nil {
		t.Fatal(err)
	}
	put := func(b []byte) error {
		if err := r.store.Update(ctx, func(w ports.NamedWriter) error { return w.Put(ref, b) }); err != nil {
			t.Fatal(err)
		}
		_, err := r.svc.Load(ctx)
		return err
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	mutate := func(f func(map[string]any)) []byte {
		var c map[string]any
		_ = json.Unmarshal(raw, &c)
		f(c)
		b, _ := json.Marshal(c)
		return b
	}
	cases := map[string][]byte{
		"truncated":     raw[:len(raw)/2],
		"oversize":      append(bytes.Repeat([]byte(" "), relayself.MaxRecordBytes), raw...),
		"unknown field": mutate(func(c map[string]any) { c["future"] = 1 }),
		"version":       mutate(func(c map[string]any) { c["v"] = 2 }),
		"binding bit": mutate(func(c map[string]any) {
			b := c["binding"].(map[string]any)
			s := []byte(b["statement"].(string))
			if s[len(s)-1] == '0' {
				s[len(s)-1] = '1'
			} else {
				s[len(s)-1] = '0'
			}
			b["statement"] = string(s)
		}),
		"not-before count": mutate(func(c map[string]any) {
			var nbs []any
			for i := range relayself.MaxNotBefores + 1 {
				d := relaybindtest.Device(byte(i))
				nbs = append(nbs, map[string]any{"device": hexFP(d), "at": 1})
			}
			c["not_before"] = nbs
		}),
	}
	for name, b := range cases {
		if err := put(b); !errors.Is(err, relayself.ErrCorrupt) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// (the binding of another device is dropped with a notice, not refused:
	// TestForeignBindingIsDroppedWithANotice)
	if err := put(raw); err != nil {
		t.Fatal(err)
	}
}

func hexFP(fp party.Fingerprint) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, 40)
	for _, b := range fp {
		out = append(out, d[b>>4], d[b&15])
	}
	return string(out)
}

// FuzzDecode: any bytes as the stored record either decode into a state whose
// binding verifies for the device, or are refused; nothing panics.
func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"v":1}`))
	f.Add([]byte(`{"v":1,"revokes":[],"not_before":[]}`))
	f.Add([]byte(`{"v":1,"binding":{"statement":"00","cose_key":"00"}}`))
	dev := relaybindtest.Device(1)
	f.Fuzz(func(t *testing.T, b []byte) {
		st, err := relayself.Decode(b, dev)
		if err != nil {
			return
		}
		if len(st.NotBefore) > relayself.MaxNotBefores {
			t.Fatal("over a bound")
		}
		if st.Binding != nil && st.Binding.Device != dev {
			t.Fatal("another device's binding decoded")
		}
		if _, err := relayself.Encode(st); err != nil {
			t.Fatalf("a decoded state does not encode: %v", err)
		}
	})
}
