package fakelink

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport/peerporttest"
)

var a, b = party.Fingerprint{1}, party.Fingerprint{2}

func TestContract(t *testing.T) {
	peerporttest.Run(t, func(*testing.T) peerporttest.Pair {
		h := NewHub()
		return peerporttest.Pair{A: h.Link(a, map[string]party.Fingerprint{"bob": b}), B: h.Link(b, map[string]party.Fingerprint{"alice": a}), FpA: a, FpB: b}
	})
}

func TestCutRestartAndOneSidedEnrolment(t *testing.T) {
	h := NewHub()
	la, lb := h.Link(a, map[string]party.Fingerprint{"bob": b}), h.Link(b, nil)
	if la.Presence().Peers[0].State.Online {
		t.Fatal("online with a device that did not enrol this one")
	}
	lb.Enroll(map[string]party.Fingerprint{"alice": a})
	first := la.Presence().Peers[0].Session
	if first == 0 {
		t.Fatal("offline")
	}
	res := make(chan error, 1)
	go func() { res <- la.Send(context.Background(), b, []byte("x")) }()
	if _, err := lb.Receive(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.Cut(a, b, true)
	if err := <-res; !errors.Is(err, peerport.ErrNotAcknowledged) {
		t.Fatal(err)
	}
	if err := la.Send(context.Background(), b, []byte("x")); !errors.Is(err, envelopeport.ErrNoRoute) {
		t.Fatal(err)
	}
	h.Cut(a, b, false)
	lb.Close()
	h.Link(b, map[string]party.Fingerprint{"alice": a})
	if s := la.Presence().Peers[0].Session; s == 0 || s == first {
		t.Fatalf("after a restart the session is %d, before it was %d", s, first)
	}
}
