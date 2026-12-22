package session

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/internal/ports/porttest"
)

// steps is a shared workspace and a link that write down what happens in order.
type steps struct {
	peerport.Link
	mu              sync.Mutex
	did             []string
	hold, end, wait error
}

func (s *steps) add(what string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.did = append(s.did, what)
}

type heldKey struct{}

func (s *steps) Hold(ctx context.Context) (context.Context, func() error, error) {
	s.add("hold")
	if s.hold != nil {
		return nil, nil, s.hold
	}
	return context.WithValue(ctx, heldKey{}, true), func() error { s.add("stored"); return s.end }, nil
}
func (s *steps) Settled(context.Context) error { s.add("settled"); return s.wait }
func (s *steps) Watch(ctx context.Context) error {
	<-ctx.Done()
	return nil
}
func (s *steps) Send(context.Context, party.Fingerprint, []byte) error { s.add("send"); return nil }

func (s *steps) delivery(from byte) peerport.Delivery {
	return peerport.NewDelivery(party.Fingerprint{from}, envelopeport.NetworkReceived(nil),
		func() error { s.add("ack"); return nil }, func() error { s.add("decline"); return nil })
}

type wall struct{}

func (wall) Now() time.Time { return time.Now() }

func (s *steps) session(h multisig.Handled, err error) *Session {
	return &Session{Link: s, Turns: s, Clock: wall{}, Timers: porttest.RealTimers{}, Handle: func(ctx context.Context, _ envelopeport.Received) (multisig.Handled, error) {
		if ctx.Value(heldKey{}) != true {
			s.add("handled outside its turn")
		}
		s.add("handled")
		return h, err
	}}
}

// On a workspace that others write too, a peer hears "delivered" when the effect of
// its envelope is stored there and not before; when it is not, the sender keeps it.
//
// spec: SPO-Xmail-INV-025, SPO-Xmail-INV-004
func TestAnEnvelopeIsAcknowledgedWhenItsEffectIsStored(t *testing.T) {
	no := errors.New("no")
	for name, c := range map[string]struct {
		hold   error
		end    error
		h      multisig.Handled
		handle error
		want   []string
	}{
		"stored":            {want: []string{"hold", "handled", "stored", "ack"}},
		"refused for good":  {h: multisig.Handled{Refused: true}, want: []string{"hold", "handled", "stored", "ack"}},
		"later":             {h: multisig.Handled{Refused: true, Later: true}, want: []string{"hold", "handled", "stored", "decline"}},
		"not stored":        {end: no, want: []string{"hold", "handled", "stored", "decline"}},
		"the place is held": {hold: no, want: []string{"hold", "decline"}},
		"not handled":       {handle: no, want: []string{"hold", "handled", "stored", "decline"}},
	} {
		s := &steps{hold: c.hold, end: c.end}
		s.session(c.h, c.handle).take(context.Background(), s.delivery(1))
		if !slices.Equal(s.did, c.want) {
			t.Errorf("%s: %q, want %q", name, s.did, c.want)
		}
	}
	s := &steps{}
	if err := s.session(multisig.Handled{}, nil).send(context.Background(), party.Fingerprint{1}, nil); err != nil || !slices.Equal(s.did, []string{"settled", "send"}) {
		t.Errorf("sent before it was stored: %q %v", s.did, err)
	}
	s = &steps{wait: no}
	if err := s.session(multisig.Handled{}, nil).send(context.Background(), party.Fingerprint{1}, nil); !errors.Is(err, no) || slices.Contains(s.did, "send") {
		t.Errorf("sent what is not stored: %q %v", s.did, err)
	}
}

// A peer over its share is declined with its envelope unread, once told to the
// operator, and another peer is not affected; its share comes back with time.
//
// spec: SPO-Xmail-SEC-020
func TestAPeerHasAShare(t *testing.T) {
	for name, c := range map[string]struct {
		h     multisig.Handled
		burst int
	}{
		"changes nothing": {multisig.Handled{Effect: "proof-revoke-noted"}, idleBurst},
		"a full slot":     {multisig.Handled{Effect: "acknowledged"}, idleBurst},
		"refused":         {multisig.Handled{Refused: true}, idleBurst},
		"real mail":       {multisig.Handled{Effect: "note"}, allBurst},
	} {
		s := &steps{}
		x := s.session(c.h, nil)
		told := 0
		x.Event = func(e Event) {
			if e.Kind == TooMany {
				told++
			}
		}
		x.kick = make(chan struct{}, 1)
		count := func(what string) (n int) {
			for _, d := range s.did {
				if d == what {
					n++
				}
			}
			return n
		}
		for range c.burst + 50 {
			x.take(context.Background(), s.delivery(1))
		}
		if h, d := count("handled"), count("decline"); h != c.burst || d != 50 || told != 1 {
			t.Errorf("%s: %d handled, %d declined, told %d times", name, h, d, told)
		}
		s.did = nil
		x.take(context.Background(), s.delivery(2))
		if count("ack") != 1 {
			t.Errorf("%s: another peer was held up: %q", name, s.did)
		}
	}
	var q quotas
	now := time.Now()
	p := party.Fingerprint{1}
	for range idleBurst {
		q.over(p, now)
		q.took(p, true, now)
	}
	if _, wait := q.over(p, now.Add(idleEvery/2)); !wait {
		t.Error("the share came back too soon")
	}
	if _, wait := q.over(p, now.Add(2*idleEvery)); wait {
		t.Error("the share did not come back")
	}
}
