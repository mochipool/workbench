// Package releasetags runs the tunnel and the peer link once as the release
// builds them. The other tunnel tests use tailscale.com/tstest/integration for
// their DERP server, which does not compile under the ts_omit_ tags of
// release-tags.txt, so they run untagged. These need only the DERP server
// itself: they are run with and without the tags (tools/spo.nix).
package releasetags

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/mochipool/workbench/spo/internal/adapters/tailcat"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

func quiet(string, ...any) {}

// region is one DERP relay on the loopback interface, without STUN.
func region(t *testing.T) *tailcfg.DERPRegion {
	t.Helper()
	d := derpserver.New(key.NewNode(), quiet)
	srv := httptest.NewUnstartedServer(derpserver.Handler(d))
	srv.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	srv.StartTLS()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		d.Close()
	})
	return &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "t1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: srv.Listener.Addr().(*net.TCPAddr).Port, STUNPort: -1, InsecureForTests: true,
	}}}
}

// An enrolled signer's frame reaches the coordinator and the answer comes back.
func TestTunnelUnderReleaseTags(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	nodeKey, err := tailcat.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := tailcat.PublicKey(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, coordinator := party.Fingerprint{1}, party.Fingerprint{2}
	s, err := tailcat.NewServer(tailcat.ServerConfig{Allowed: []party.NodeKey{pub}, Region: region(t), Logf: quiet,
		Admit: func([]byte, party.NodeKey) (party.Fingerprint, error) { return signer, nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	addr, err := s.Address()
	if err != nil {
		t.Fatal(err)
	}
	// The coordinator's node key, as the invitation would carry it.
	nodeK, _ := s.Keys()
	serverKey, err := tailcat.PublicKey(nodeK)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tailcat.NewClient(tailcat.ClientConfig{Address: addr, NodeKey: nodeKey, Coordinator: coordinator,
		ExpectServerKey: &serverKey, Logf: quiet, DialTimeout: 30 * time.Second,
		Hello: func(context.Context) ([]byte, error) { return []byte("hello"), nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.Receive(ctx)
	if err != nil || !bytes.Equal(got.Envelope, []byte("hello")) {
		t.Fatalf("the coordinator received %v", err)
	}
	if err := s.Send(ctx, signer, []byte("answer")); err != nil {
		t.Fatal(err)
	}
	got, err = c.Receive(ctx)
	if err != nil || !bytes.Equal(got.Envelope, []byte("answer")) {
		t.Fatalf("the signer received %v", err)
	}
}
