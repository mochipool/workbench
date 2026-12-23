package peertunnel

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/tailcat/stream"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

type vault map[ports.NamedRef][]byte

func (v vault) Open(_ context.Context, ref ports.NamedRef) (*secret.Buffer, error) {
	b, ok := v[ref]
	if !ok {
		return nil, ports.ErrNotFound
	}
	return secret.TryTake(append([]byte(nil), b...))
}

// The dial key is stable, belongs to one pair and one direction, is never the
// listen key, and the other side computes the same one from its own node key.
//
// spec: SPO-Xpeerlink-INV-204, SPO-Xpeerlink-INV-206
func TestDialKeysAreOnePerPairAndDirection(t *testing.T) {
	a, b, c := newRawPeer(t), newRawPeer(t), newRawPeer(t)
	ab, _ := deriveDial(a.node[:], b.pub, false)
	again, _ := deriveDial(a.node[:], b.pub, false)
	ba, _ := deriveDial(b.node[:], a.pub, false)
	ac, _ := deriveDial(a.node[:], c.pub, false)
	if ab != again || ab == ba || ab == ac || ab == a.node {
		t.Fatal("dial keys are not one for each pair and direction")
	}
	if seen, err := deriveDial(b.node[:], a.pub, true); err != nil || seen != ab {
		t.Fatalf("the listener computes another key than the dialler: %v", err)
	}
	if other, _ := deriveDial(c.node[:], a.pub, true); other == ab {
		t.Fatal("a third device computes the key")
	}
	if _, err := deriveDial(a.node[:], party.NodeKey{}, false); err == nil {
		t.Fatal("a key for nobody")
	}
	if _, err := deriveDial(a.node[:], party.NodeKey{1}, false); err == nil {
		t.Fatal("a key with a peer key of low order")
	}
	if _, err := deriveDial(a.node[:5], b.pub, false); err == nil {
		t.Fatal("a key from a short secret")
	}
	// fixed: a change would make every card given out useless
	node := bytes.Repeat([]byte{1}, 32)
	var peer party.NodeKey
	copy(peer[:], fixedPeer(t))
	k, _ := deriveDial(node, peer, false)
	if got := hexOf(k[:]); got != fixedDial {
		t.Fatalf("the derivation changed: %s", got)
	}
}

// A second engine under a live key is refused, in this process and in another
// (the lock file), and the key is free again once the engine has stopped.
//
// spec: SPO-Xpeerlink-INV-203
func TestANodeKeyIsLiveInOneEngineOnly(t *testing.T) {
	reg := relayRegion(t)
	p, q := newRawPeer(t), newRawPeer(t)
	v := vault{nodeRef: p.node[:], pskRef: p.psk[:]}
	tun := New(Config{Vault: v, Region: reg, Logf: quiet, drain: 100 * time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, qpub := q.dialKey(t, p)
	if _, err := tun.Listen(ctx, []party.NodeKey{qpub}); !errors.Is(err, ErrNoOwnAddress) {
		t.Fatal(err)
	}
	addr, err := tun.NewAddress(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	addr.Use(func(b []byte) error { v[peerport.OwnAddress] = append([]byte(nil), b...); return nil })
	addr.Destroy()
	if _, err := tun.Listen(ctx, nil); err == nil {
		t.Fatal("a listener that admits nobody was started")
	}
	for range 2 {
		l, err := tun.Listen(ctx, []party.NodeKey{qpub})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tun.Listen(ctx, []party.NodeKey{qpub}); !errors.Is(err, ErrKeyLive) {
			t.Fatalf("a second listener: %v", err)
		}
		if err := l.CloseWithin(30 * time.Second); err != nil {
			t.Fatal(err)
		}
	}
	to := peerport.RosterPeer{Name: "q", Listen: q.pub}
	q.listen(t, reg)
	qa, _ := q.l.Address()
	v[peerport.PeerAddress("q")] = []byte(qa)
	d, err := tun.Dialer(ctx, to)
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := tun.DialKey(q.pub); d.NodeKey() != want {
		t.Error("it dials under another key than the card names")
	}
	if _, err := tun.Dialer(ctx, to); !errors.Is(err, ErrKeyLive) {
		t.Fatalf("a second dialler: %v", err)
	}
	if err := d.CloseWithin(30 * time.Second); err != nil {
		t.Fatal(err)
	}
	// an address of somebody else is refused before a packet is sent
	v[peerport.PeerAddress("q")] = v[peerport.OwnAddress]
	if _, err := tun.Dialer(ctx, to); !errors.Is(err, stream.ErrPinnedKeyMismatch) {
		t.Errorf("another device's address: %v", err)
	}

	path := filepath.Join(t.TempDir(), "x.lock")
	free, err := LockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockFile(path); !errors.Is(err, ErrInUse) {
		t.Fatal(err)
	}
	free()
	if free, err = LockFile(path); err != nil {
		t.Fatal(err)
	}
	free()
}

// An engine that did not stop keeps its key: no other may start under it.
//
// spec: SPO-Xpeerlink-INV-203, SPO-Xpeerlink-OUT-203
func TestAStuckEngineKeepsItsKey(t *testing.T) {
	k := newRawPeer(t).pub
	release, err := Claim(k)
	if err != nil {
		t.Fatal(err)
	}
	stuck := closer{release, func(time.Duration) error { return stream.ErrTeardownStuck }}
	if err := stuck.CloseWithin(0); !errors.Is(err, peerport.ErrTunnelStuck) || !errors.Is(err, stream.ErrTeardownStuck) {
		t.Fatal(err)
	}
	if _, err := Claim(k); !errors.Is(err, ErrKeyLive) {
		t.Fatal(err)
	}
	stopped := closer{release, func(time.Duration) error { return nil }}
	if err := stopped.CloseWithin(0); err != nil {
		t.Fatal(err)
	}
	if free, err := Claim(k); err != nil {
		t.Fatal(err)
	} else {
		free()
	}
}

// A new address holds the new shared key: with it the peer connects, and with the
// address it had before it does not, though its dial key is still admitted.
//
// spec: SPO-Xpeerlink-IF-203
func TestANewAddressEndsTheOldOne(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a dial that must run into its time limit")
	}
	t.Parallel()
	reg := relayRegion(t)
	p, q := newRawPeer(t), newRawPeer(t)
	v := vault{nodeRef: p.node[:], pskRef: p.psk[:]}
	tun := New(Config{Vault: v, Region: reg, Logf: quiet, drain: 100 * time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	address := func(psk *secret.Buffer) []byte {
		a, err := tun.NewAddress(ctx, psk)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Destroy()
		var out []byte
		a.Use(func(b []byte) error { out = append(out, b...); return nil })
		return out
	}
	old := address(nil)
	fresh := newRawPeer(t).psk
	k, err := secret.TryTake(append([]byte(nil), fresh[:]...))
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	v[peerport.OwnAddress] = address(k)
	if string(old) == string(v[peerport.OwnAddress]) {
		t.Fatal("the address did not change")
	}
	v[pskRef] = fresh[:]
	theirs := New(Config{Vault: vault{nodeRef: q.node[:], pskRef: q.psk[:], peerport.PeerAddress("p"): v[peerport.OwnAddress]}, Region: reg, Logf: quiet, drain: 100 * time.Millisecond})
	stale := New(Config{Vault: vault{nodeRef: q.node[:], pskRef: q.psk[:], peerport.PeerAddress("p"): old}, Region: reg, Logf: quiet, drain: 100 * time.Millisecond})
	dial, err := theirs.DialKey(p.pub)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tun.Listen(ctx, []party.NodeKey{dial})
	if err != nil {
		t.Fatal(err)
	}
	defer l.CloseWithin(30 * time.Second)
	go func() {
		for {
			s, _, err := l.Accept(ctx)
			if err != nil {
				return
			}
			s.Close()
		}
	}()
	try := func(tun Tunnel, limit time.Duration) error {
		d, err := tun.Dialer(ctx, peerport.RosterPeer{Name: "p", Listen: p.pub})
		if err != nil {
			t.Fatal(err)
		}
		defer d.CloseWithin(30 * time.Second)
		c, stop := context.WithTimeout(ctx, limit)
		defer stop()
		s, _, err := d.Dial(c)
		if err == nil {
			s.Close()
		}
		return err
	}
	if err := try(theirs, time.Minute); err != nil {
		t.Errorf("with the new address: %v", err)
	}
	if err := try(stale, 8*time.Second); err == nil {
		t.Error("the old address still opens the tunnel")
	}
}
