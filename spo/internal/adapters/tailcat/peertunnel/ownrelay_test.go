package peertunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"tailscale.com/types/key"

	relayserver "github.com/mochipool/workbench/spo/internal/adapters/tailcat/relay"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// The address of a device lies at the group's own relay, which need not admit the
// device yet. A device whose address lies elsewhere does not start, and a check
// names the key that is missing.
//
// spec: SPO-Xrelay-SEC-002, SPO-Xrelay-INV-002, SPO-Xrelay-IF-004
func TestOwnRelay(t *testing.T) {
	const host = "127.0.0.1"
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	at := relay.Address{Host: host, Port: l.Addr().(*net.TCPAddr).Port, STUN: u.LocalAddr().(*net.UDPAddr).Port}
	l.Close()
	u.Close()
	st := relay.State{}
	if st.CertPEM, st.KeyPEM, at.Cert, err = relayserver.NewCertificate(host); err != nil {
		t.Fatal(err)
	}
	st.Address = at

	me, peer := key.NewNode(), key.NewNode()
	raw := me.Raw32()
	v := vault{nodeRef: raw[:], pskRef: append(make([]byte, 31), 1)}
	tun := New(Config{Vault: v, DERPMapURL: at.String(), AskRelay: relayserver.Check, Logf: quiet})
	peerKey := party.NodeKey(peer.Public().Raw32())
	calls, err := tun.PeerDialKey(peerKey)
	if err != nil {
		t.Fatal(err)
	}
	st.Members = []relay.Member{{Name: "x", Keys: []party.NodeKey{calls}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ready, done := make(chan struct{}), make(chan error, 1)
	sctx, stop := context.WithCancel(context.Background())
	go func() {
		done <- relayserver.Serve(sctx, relayserver.Config{State: st, Listen: net.JoinHostPort(host, fmt.Sprint(at.Port)), STUNListen: net.JoinHostPort(host, fmt.Sprint(at.STUN)), Ready: func(net.Addr, net.Addr) { close(ready) }})
	}()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-ready:
	case err := <-done:
		done <- nil
		t.Fatal(err)
	}

	own, err := tun.NewAddress(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Destroy()
	own.Use(func(b []byte) error { v[peerport.OwnAddress] = append([]byte(nil), b...); return nil })
	if err := tun.CheckRelay(ctx, nil); !errors.Is(err, relay.ErrNotAdmitted) {
		t.Errorf("a key that is not admitted: %v", err)
	}
	if err := tun.CheckRelay(ctx, &peerKey); err != nil {
		t.Errorf("a key that is: %v", err)
	}
	ln, err := tun.Listen(ctx, []party.NodeKey{calls})
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()

	other := at
	other.Cert[0]++
	if _, err := New(Config{Vault: v, DERPMapURL: other.String(), Logf: quiet}).Listen(ctx, []party.NodeKey{calls}); !errors.Is(err, ErrOtherRelay) {
		t.Errorf("an address at another relay: %v", err)
	}
	if _, err := New(Config{Vault: v, DERPMapURL: other.String(), Logf: quiet}).NewAddress(ctx, nil); err == nil {
		t.Error("an address was made at a relay with another certificate")
	}
}
