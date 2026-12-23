package peerlink

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// slowTunnel holds the start of the first engine, and the first change of its
// list, until the test lets them go.
type slowTunnel struct {
	*device
	starting, start, changing, change chan struct{}
	held                              atomic.Bool
	mu                                sync.Mutex
	last                              []party.NodeKey
}

type slowListener struct {
	Listener
	t *slowTunnel
}

func (s *slowTunnel) Listen(ctx context.Context, ks []party.NodeKey) (Listener, error) {
	close(s.starting)
	<-s.start
	l, err := s.device.Listen(ctx, ks)
	return slowListener{l, s}, err
}

func (l slowListener) SetAllowed(ks []party.NodeKey) error {
	if l.t.held.CompareAndSwap(false, true) {
		close(l.t.changing)
		<-l.t.change
	}
	l.t.mu.Lock()
	defer l.t.mu.Unlock()
	l.t.last = ks
	return l.Listener.SetAllowed(ks)
}

// Security review, round two: the listening loop read the list, and a revocation
// that ran before it had applied it was overwritten by the older list, so that the
// tunnel went on admitting the revoked key.
//
// spec: SPO-Xpeerlink-SEC-204
func TestReviewAnOlderListNeverFollowsARevocation(t *testing.T) {
	w := newWorld(t)
	b, c := party.Fingerprint{2}, party.Fingerprint{3}
	a := w.device("a", 9, map[string]party.Fingerprint{"b": b})
	a.noAddr["b"], a.noAddr["c"] = true, true
	s := &slowTunnel{device: a, starting: make(chan struct{}), start: make(chan struct{}), changing: make(chan struct{}), change: make(chan struct{})}
	l := a.start(func(c *Config) { c.Tunnel = s })
	defer l.Close()
	<-s.starting
	a.mu.Lock()
	a.peers["c"] = c
	a.mu.Unlock()
	if err := l.Refresh(ctx30(t)); err != nil {
		t.Fatal(err)
	}
	close(s.start)
	<-s.changing // the loop applies {b, c}
	a.mu.Lock()
	delete(a.peers, "c") // revoked
	a.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- l.Refresh(context.Background()) }()
	select {
	case err := <-done:
		done <- err
	case <-time.After(300 * time.Millisecond): // it waits for its turn
	}
	close(s.change)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if want := []party.NodeKey{w.net.Node("b>a").Key}; !slices.Equal(s.last, want) {
		t.Fatalf("the engine admits %d keys after the revocation, not one", len(s.last))
	}
}
