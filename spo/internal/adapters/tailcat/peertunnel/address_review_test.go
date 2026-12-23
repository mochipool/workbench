package peertunnel

import (
	"context"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// Security review, round two: outside the test rig, a card whose address leads to
// a loopback relay without TLS verification is refused at the import, and one that
// was stored earlier is not dialled.
//
// spec: SPO-Xpeerlink-SEC-206
func TestReviewAnUnsafeRelayIsNeitherImportedNorDialled(t *testing.T) {
	p, q := newRawPeer(t), newRawPeer(t)
	q.listen(t, relayRegion(t)) // on the loopback, its certificate not verified
	a, err := q.l.Address()
	if err != nil {
		t.Fatal(err)
	}
	v := vault{nodeRef: p.node[:], pskRef: p.psk[:], peerport.PeerAddress("q"): []byte(a)}
	tun := New(Config{Vault: v, Logf: quiet})
	if err := tun.CheckAddress([]byte(a), q.pub); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("imported: %v", err)
	}
	if _, err := tun.Dialer(context.Background(), peerport.RosterPeer{Name: "q", Listen: q.pub}); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("dialled: %v", err)
	}
}
