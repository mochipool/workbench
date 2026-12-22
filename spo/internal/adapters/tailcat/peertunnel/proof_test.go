package peertunnel

// The proof that ADR 0016 decision 4 asks for before anything is built on it:
// real tailcat engines over an in-process DERP server (loopback only). It uses
// the stream adapter alone, so it states what the library does, not what the
// link makes of it.

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"

	"github.com/mochipool/workbench/spo/internal/adapters/tailcat/stream"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/streamport"
)

func quiet(string, ...any) {}

func relayRegion(t *testing.T) *tailcfg.DERPRegion {
	t.Helper()
	reg := integration.RunDERPAndSTUN(t, quiet, "127.0.0.1").Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in the DERP map")
	}
	return reg
}

// rawPeer is a device of the proof: a listen key, a pre-shared key and the
// dial keys it derives from the listen key, one for each device it dials.
type rawPeer struct {
	node, psk [32]byte
	pub       party.NodeKey
	l         *stream.Listener
}

func newRawPeer(t *testing.T) *rawPeer {
	t.Helper()
	p := &rawPeer{}
	rand.Read(p.node[:])
	rand.Read(p.psk[:])
	var err error
	if p.pub, err = stream.PublicKey(stream.KeyBytes(p.node)); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *rawPeer) dialKey(t *testing.T, to *rawPeer) ([32]byte, party.NodeKey) {
	t.Helper()
	k, err := deriveDial(p.node[:], to.pub, false)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := stream.PublicKey(stream.KeyBytes(k))
	if err != nil {
		t.Fatal(err)
	}
	return k, pub
}

func (p *rawPeer) listen(t *testing.T, reg *tailcfg.DERPRegion, allowed ...party.NodeKey) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	l, err := stream.Listen(ctx, stream.ListenerConfig{NodeKey: stream.KeyBytes(p.node), PSK: stream.KeyBytes(p.psk), Allowed: allowed, Region: reg, Logf: quiet, DrainTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	p.l = l
	t.Cleanup(func() {
		if err := l.CloseWithin(30 * time.Second); err != nil {
			t.Error(err)
		}
	})
	go func() { // echo every stream
		for {
			s, k, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				defer s.Close()
				s.Write(k[:]) // first, who the tunnel says the peer is
				io.Copy(s, s)
			}()
		}
	}()
}

func (p *rawPeer) dialer(t *testing.T, key [32]byte, timeout time.Duration) *stream.Dialer {
	t.Helper()
	addr, err := p.l.Address()
	if err != nil {
		t.Fatal(err)
	}
	d, err := stream.NewDialer(stream.DialerConfig{Address: stream.SecretBytes([]byte(addr)), NodeKey: stream.KeyBytes(key), ExpectServerKey: p.pub, Logf: quiet, DialTimeout: timeout, DrainTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.CloseWithin(30 * time.Second); err != nil {
			t.Error(err)
		}
	})
	return d
}

func echo(s streamport.Stream, want party.NodeKey, msg []byte) error {
	s.SetDeadline(time.Now().Add(30 * time.Second))
	var who party.NodeKey
	if _, err := io.ReadFull(s, who[:]); err != nil {
		return err
	}
	if who != want {
		return errors.New("the listener saw another node key")
	}
	if _, err := s.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(s, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return errors.New("the echo differs")
	}
	return nil
}

// Three devices in one process, each with a listening engine and one dialling
// engine for each other device (nine engines), exchange data in all six
// directions at once, each under a key that no other engine holds. A fourth,
// which nobody listed, reaches none.
//
// spec: SPO-Xpeerlink-INV-205
func TestProofListenersAndPerPairDialersServeEveryDirectionAtOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("long: nine engines, and a dial that must run into its time limit")
	}
	t.Parallel()
	reg := relayRegion(t)
	ps := []*rawPeer{newRawPeer(t), newRawPeer(t), newRawPeer(t)}
	keys := map[party.NodeKey]bool{}
	for _, p := range ps {
		keys[p.pub] = true
	}
	for i, p := range ps {
		var allowed []party.NodeKey
		for j, q := range ps {
			if i != j {
				_, pub := q.dialKey(t, p)
				if keys[pub] {
					t.Fatal("two engines would hold one node key")
				}
				keys[pub] = true
				allowed = append(allowed, pub)
			}
		}
		p.listen(t, reg, allowed...)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i, from := range ps {
		for j, to := range ps {
			if i == j {
				continue
			}
			k, pub := from.dialKey(t, to)
			d := to.dialer(t, k, 60*time.Second)
			wg.Add(1)
			go func() {
				defer wg.Done()
				s, _, err := d.Dial(context.Background())
				if err != nil {
					errs <- fmt.Errorf("%d to %d: %w", i, j, err)
					return
				}
				defer s.Close()
				for range 20 {
					// more than one round: a displaced engine goes silent, it
					// does not fail its first write
					msg := make([]byte, 4096)
					rand.Read(msg)
					s.SetDeadline(time.Now().Add(30 * time.Second))
					if err := echoOnce(s, pub, msg); err != nil {
						errs <- fmt.Errorf("%d to %d: %w", i, j, err)
						return
					}
					pub = party.NodeKey{} // the key comes once
					time.Sleep(50 * time.Millisecond)
				}
			}()
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	stranger := newRawPeer(t)
	k, _ := stranger.dialKey(t, ps[0])
	if _, _, err := ps[0].dialer(t, k, 5*time.Second).Dial(context.Background()); err == nil {
		t.Fatal("a device that nobody enrolled reached a listener")
	}
}

// echoOnce is echo, reading the key only when one is expected.
func echoOnce(s streamport.Stream, want party.NodeKey, msg []byte) error {
	if want != (party.NodeKey{}) {
		return echo(s, want, msg)
	}
	if _, err := s.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(s, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return errors.New("the echo differs")
	}
	return nil
}

// The control: the shape the per-pair keys avoid. A device that dials under its
// listen key takes its own listener off the DERP server, so a peer that has no
// other path to it cannot start a tunnel.
//
// Of two clients with one key the server serves the one that wrote last. On a busy
// machine a late write of the listener can win its place back before the peer
// dials, so the control sets the shape up anew, four times at most: what it has to
// show is that the listener falls silent, not that it loses every race.
//
// spec: SPO-Xpeerlink-INV-205
func TestProofDiallingUnderTheListenKeySilencesTheListener(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a dial that must run into its time limit")
	}
	t.Parallel()
	reg := relayRegion(t)
	for range 4 {
		if listenKeyDialSilences(t, reg) {
			return
		}
		t.Log("the listener was the last to write: once more")
	}
	t.Fatal("the listener was still reachable: the rule against a node key in two engines would be needless")
}

// listenKeyDialSilences says whether a peer fails to reach a device that has
// dialled out under its listen key.
func listenKeyDialSilences(t *testing.T, reg *tailcfg.DERPRegion) bool {
	t.Helper()
	a, b, c := newRawPeer(t), newRawPeer(t), newRawPeer(t)
	ck, cpub := c.dialKey(t, a)
	a.listen(t, reg, cpub)
	b.listen(t, reg, a.pub)
	d := b.dialer(t, a.node, 60*time.Second) // a's listen key, live a second time
	s, _, err := d.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := echo(s, a.pub, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if s, _, err := a.dialer(t, ck, 10*time.Second).Dial(context.Background()); err == nil {
		s.Close()
		return false
	}
	return true
}
