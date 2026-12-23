package peertunnel

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// A peer's address may name a relay on the loopback only when the operator's own
// relay map is served from this computer.
//
// spec: SPO-Xpeerlink-SEC-206
func TestOwnMapOnLoopback(t *testing.T) {
	for url, want := range map[string]bool{
		"":                               false,
		"https://controlplane.example/m": false,
		"https://10.0.0.5/derpmap":       false,
		"https://127.0.0.1.example/m":    false,
		"http://127.0.0.1:8080/derpmap":  true,
		"http://[::1]:8080/derpmap":      true,
		"http://localhost:8080/derpmap":  true,
		"://bad":                         false,
		"127.0.0.1:8080":                 false, // no scheme
		"localhost:8080":                 false,
		"/derpmap":                       false,
		"http://":                        false,
		"http://:8080/derpmap":           false,
		"http://localhost@relay.example": false, // a user name, not the host
		"http://relay.example/localhost": false,
		"http://relay.example#127.0.0.1": false,
		"http://localhost.relay.example": false,
		"http://0.0.0.0/derpmap":         false,
		"http://127.1/derpmap":           false, // not an address in its usual form
	} {
		if got := ownMapOnLoopback(url); got != want {
			t.Errorf("ownMapOnLoopback(%q) = %v, want %v", url, got, want)
		}
	}
}

// The import and every dial apply the same setting: an address with a relay on the
// loopback passes neither without the operator's own map there, and the certificate
// rule stands with it.
//
// spec: SPO-Xpeerlink-SEC-206
func TestReviewALoopbackRelayIsJudgedTheSameAtImportAndDial(t *testing.T) {
	q := newRawPeer(t)
	region := relayRegion(t).Clone()
	for _, n := range region.Nodes {
		n.InsecureForTests = false
		n.CertName = "sha256-raw:" + strings.Repeat("ab", 32)
	}
	addressOf := func(insecure bool) string {
		r := region.Clone()
		for _, n := range r.Nodes {
			n.InsecureForTests = insecure
		}
		peer := *q
		peer.listen(t, r)
		a, err := peer.l.Address()
		if err != nil {
			t.Fatal(err)
		}
		return string(a)
	}
	safe, unsafe := addressOf(false), addressOf(true)
	p := newRawPeer(t)
	for _, tc := range []struct {
		name, url, address, why string
	}{
		{"no map set", "", safe, "loopback"},
		{"a map elsewhere", "https://relay.example/map", safe, "loopback"},
		{"a malformed one", "://127.0.0.1", safe, "loopback"},
		{"the operator's own, here", "http://127.0.0.1:8080/map", safe, ""},
		{"the same, no certificate check", "http://127.0.0.1:8080/map", unsafe, "certificate"},
	} {
		v := vault{nodeRef: p.node[:], pskRef: p.psk[:], peerport.PeerAddress("q"): []byte(tc.address)}
		tun := New(Config{Vault: v, Logf: quiet, DERPMapURL: tc.url})
		d, dial := tun.Dialer(context.Background(), peerport.RosterPeer{Name: "q", Listen: q.pub})
		if dial == nil {
			if err := d.CloseWithin(30 * time.Second); err != nil {
				t.Error(err)
			}
		}
		for what, err := range map[string]error{"import": tun.CheckAddress([]byte(tc.address), q.pub), "dial": dial} {
			if tc.why == "" && err != nil || tc.why != "" && (err == nil || !strings.Contains(err.Error(), tc.why)) {
				t.Errorf("%s, %s: %v, want %q", tc.name, what, err, tc.why)
			}
		}
	}
}
