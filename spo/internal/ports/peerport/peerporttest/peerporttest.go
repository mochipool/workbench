// Package peerporttest is the contract suite of peerport.Link: the link over
// tailcat, the same link over the fake tunnel and the fake link in memory pass it.
package peerporttest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// Pair is two links of devices that enrolled each other, with their fingerprints.
// The suite closes both.
type Pair struct {
	A, B     peerport.Link
	FpA, FpB party.Fingerprint
}

const patience = 90 * time.Second

func within(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	t.Cleanup(cancel)
	return ctx
}

// Run runs the suite. make returns a new pair, not necessarily connected yet.
func Run(t *testing.T, make func(t *testing.T) Pair) {
	t.Run("both directions at once", func(t *testing.T) { bothWays(t, make(t)) })
	t.Run("answers", func(t *testing.T) { answers(t, make(t)) })
	t.Run("refusals and close", func(t *testing.T) { refusals(t, make(t)) })
}

func connect(ctx context.Context, t *testing.T, p Pair) {
	t.Helper()
	if err := p.A.Connect(ctx, p.FpB); err != nil {
		t.Fatal(err)
	}
	if err := p.B.Connect(ctx, p.FpA); err != nil {
		t.Fatal(err)
	}
}

// retry sends until the envelope is acknowledged: two crossing connections may
// still be settling on one, and what was on the losing one is sent again, as a
// caller does.
func retry(ctx context.Context, l peerport.Link, to party.Fingerprint, env []byte) error {
	for {
		err := l.Send(ctx, to, env)
		if err == nil || !(errors.Is(err, peerport.ErrNotAcknowledged) || errors.Is(err, envelopeport.ErrNoRoute)) {
			return err
		}
		if err := l.Connect(ctx, to); err != nil {
			return err
		}
	}
}

func bothWays(t *testing.T, p Pair) {
	defer closeBoth(t, p)
	ctx := within(t)
	connect(ctx, t, p)
	const n = 12
	envs := func(who string) (out [][]byte) {
		for i := range n {
			out = append(out, bytes.Repeat([]byte(fmt.Sprintf("%s %d;", who, i)), 1+i*4000))
		}
		return out
	}
	var wg sync.WaitGroup
	side := func(l peerport.Link, me string, other party.Fingerprint, theirs string) {
		wg.Add(2)
		go func() {
			defer wg.Done()
			var in sync.WaitGroup
			for _, e := range envs(me) {
				in.Add(1)
				go func() {
					defer in.Done()
					if err := retry(ctx, l, other, e); err != nil {
						t.Errorf("%s: %v", me, err)
					}
				}()
			}
			in.Wait()
		}()
		go func() {
			defer wg.Done()
			want := map[string]bool{}
			for _, e := range envs(theirs) {
				want[string(e)] = true
			}
			for len(want) > 0 {
				d, err := l.Receive(ctx)
				if err != nil {
					t.Errorf("%s: %d envelopes missing: %v", me, len(want), err)
					return
				}
				if d.From != other || d.Received.Via() != envelopeport.ViaNetwork {
					t.Errorf("%s: from %v via %v", me, d.From, d.Received.Via())
				}
				if d.Ack() == nil {
					delete(want, string(d.Received.Envelope))
				}
			}
		}()
	}
	side(p.A, "a", p.FpB, "b")
	side(p.B, "b", p.FpA, "a")
	wg.Wait()
}

// settled returns once neither side's session has changed for a while.
func settled(ctx context.Context, t *testing.T, p Pair) {
	t.Helper()
	for {
		a, b := p.A.Presence().Version, p.B.Presence().Version
		select {
		case <-time.After(500 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("the pair does not settle")
		}
		if p.A.Presence().Version == a && p.B.Presence().Version == b {
			return
		}
	}
}

func answers(t *testing.T, p Pair) {
	defer closeBoth(t, p)
	ctx := within(t)
	connect(ctx, t, p)
	settled(ctx, t, p)
	send := func(env string) chan error {
		ch := make(chan error, 1)
		go func() { ch <- p.A.Send(ctx, p.FpB, []byte(env)) }()
		return ch
	}
	res := send("one")
	d, err := p.B.Receive(ctx)
	if err != nil || string(d.Received.Envelope) != "one" {
		t.Fatal(string(d.Received.Envelope), err)
	}
	select {
	case err := <-res:
		t.Fatalf("Send returned %v before the envelope was acknowledged", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := d.Ack(); err != nil {
		t.Fatal(err)
	}
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	res = send("two")
	if d, err = p.B.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	d.Decline()
	if err := <-res; !errors.Is(err, peerport.ErrNotAcknowledged) {
		t.Fatalf("declined: %v", err)
	}
	// a declined envelope can be sent again
	res = send("two")
	if d, err = p.B.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	d.Ack()
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	// a caller that gives up gets its context's error
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if err := p.A.Send(short, p.FpB, []byte("three")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("gave up: %v", err)
	}
}

func refusals(t *testing.T, p Pair) {
	ctx := within(t)
	connect(ctx, t, p)
	stranger := party.Fingerprint{0xee}
	if err := p.A.Send(ctx, stranger, []byte("x")); !errors.Is(err, envelopeport.ErrNoRoute) {
		t.Errorf("to a stranger: %v", err)
	}
	if err := p.A.Connect(ctx, stranger); !errors.Is(err, envelopeport.ErrNoRoute) {
		t.Errorf("connect to a stranger: %v", err)
	}
	for _, n := range []int{0, party.MaxEnvelopeBytes + 1} {
		if err := p.A.Send(ctx, p.FpB, make([]byte, n)); !errors.Is(err, envelopeport.ErrEnvelopeSize) {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
	pr := p.A.Presence()
	if len(pr.Peers) == 0 || !pr.Peers[0].State.Online || pr.Peers[0].Session == 0 {
		t.Errorf("connected, but the presence is %+v", pr)
	}
	// the end of the other side is noticed
	closed := make(chan error, 1)
	go func() { closed <- p.B.Close() }()
	for pr.Peers[0].State.Online {
		var err error
		if pr, err = p.A.WaitPresence(ctx, pr.Version); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-closed; err != nil {
		t.Error(err)
	}
	if err := p.A.Send(ctx, p.FpB, []byte("x")); !errors.Is(err, envelopeport.ErrNoRoute) {
		t.Errorf("to an offline peer: %v", err)
	}
	waiting := make(chan error, 2)
	go func() { _, err := p.A.Receive(ctx); waiting <- err }()
	go func() {
		for v := uint64(0); ; {
			pr, err := p.A.WaitPresence(ctx, v)
			if v = pr.Version; err != nil {
				waiting <- err
				return
			}
		}
	}()
	if err := p.A.Close(); err != nil {
		t.Error(err)
	}
	for range 2 {
		if err := <-waiting; !errors.Is(err, envelopeport.ErrClosed) {
			t.Errorf("a blocked call after Close: %v", err)
		}
	}
	if err := p.A.Send(ctx, p.FpB, []byte("x")); !errors.Is(err, envelopeport.ErrClosed) {
		t.Errorf("Send after Close: %v", err)
	}
	if err := p.A.Close(); err != nil {
		t.Errorf("a second Close: %v", err)
	}
}

func closeBoth(t *testing.T, p Pair) {
	t.Helper()
	for _, l := range []peerport.Link{p.A, p.B} {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	}
}
