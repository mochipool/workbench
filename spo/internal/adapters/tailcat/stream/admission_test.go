package stream

import (
	"context"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// checkGate looks at the engine that is running now: it has an admission hook,
// its list holds something, and the hook refuses a key nobody listed.
func checkGate(t *testing.T, l *Listener) {
	t.Helper()
	e := l.currentEngine()
	if e == nil || e.ts == nil || e.admit == nil {
		t.Fatal("no running engine with an allow-list")
	}
	if e.ts.AllowClient == nil {
		t.Fatal("the engine runs without an admission hook: tailcat admits everyone")
	}
	if e.admit.Empty() {
		t.Fatal("the engine runs with an empty allow-list")
	}
	if e.ts.AllowClient(key.NewNode().Public()) || e.ts.AllowClient(key.NodePublic{}) {
		t.Fatal("the hook admits a key that nobody listed")
	}
}

// No listening engine of this package runs with a nil or empty allow-list: not
// one started with nobody allowed, not the one a rebuild makes after the last
// key is removed; and neither admits a stranger.
//
// spec: SPO-Xpeerlink-SEC-203
func TestNoListeningEngineRunsWithAnEmptyOrNilAllowList(t *testing.T) {
	if testing.Short() {
		t.Skip("long: two dials that must run into their time limit")
	}
	t.Parallel()
	dr := startDERP(t)
	refused := func(l *Listener, n node) {
		t.Helper()
		d := dialerCfg(t, l, n, func(c *DialerConfig) { c.DialTimeout = 4 * time.Second })
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if s, _, err := d.Dial(ctx); err == nil {
			s.Close()
			t.Fatal("a device that is not listed formed a tunnel")
		}
	}

	stranger := newNode(t)
	nobody := listenFresh(t, dr.reg, nil)
	checkGate(t, nobody)
	refused(nobody, stranger)

	a := newNode(t)
	l := listenFresh(t, dr.reg, nil, a.pub)
	checkGate(t, l)
	if !l.currentEngine().ts.AllowClient(nodePublic(a.pub)) {
		t.Fatal("the listed key is refused")
	}
	if err := l.SetAllowed(nil); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(60 * time.Second)
	for l.Stats().Rebuilds == 0 && time.Now().Before(end) {
		time.Sleep(20 * time.Millisecond)
	}
	if l.Stats().Rebuilds == 0 {
		t.Fatal("the tunnel was not rebuilt")
	}
	checkGate(t, l)
	if l.currentEngine().ts.AllowClient(nodePublic(a.pub)) {
		t.Fatal("the removed key is still admitted")
	}
	refused(l, a)
	if err := l.SetAllowed([]party.NodeKey{}); err != nil {
		t.Fatal(err)
	}
	checkGate(t, l)
}
