package stream

import (
	"testing"

	tc "github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// An address is chosen by a peer (in an invitation or a card) and decoded by the
// tunnel library: no panic, and the lenient check accepts whatever the strict one
// does.
//
// spec: SPO-Xpeerlink-SEC-206
func FuzzCheckPeerAddress(f *testing.F) {
	priv := key.NewNode()
	for _, n := range []*tailcfg.DERPNode{
		{Name: "1", HostName: "derp1.tailscale.com", IPv4: "209.177.158.246"},
		{Name: "1", HostName: "derp.example.org", IPv4: "127.0.0.1", DERPPort: 8200},
		{Name: "1", HostName: "derp.example.org", InsecureForTests: true},
	} {
		f.Add(pinnedAddr(priv, tc.PresharedKey{1}, &tailcfg.DERPRegion{RegionID: 1, Nodes: []*tailcfg.DERPNode{n}}))
	}
	f.Add("")
	f.Add("tc")
	f.Add("tcAbC")
	f.Add("TAILCAT_PEER_KEY=nodekey:0000000000000000000000000000000000000000000000000000000000000001")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return
		}
		r := SecretBytes([]byte(s))
		strict, lax := CheckPeerAddress(r), CheckPeerAddressOnThisComputer(r)
		if strict == nil && lax != nil {
			t.Fatalf("only the strict check accepts %q: %v", s, lax)
		}
		_, _ = AddressNodeKey(r)
		if p, err := PinOfAddress(r); err == nil && p.Check() != nil {
			t.Fatalf("a pin that does not check, from %q", s)
		}
		if k, ok := parsePeer(s); ok && k == [32]byte{} {
			t.Fatal("the zero node key was accepted")
		}
	})
}
