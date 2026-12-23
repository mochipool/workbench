package stream

import (
	"testing"

	tc "github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Security review, round two: the address of a peer's card chose the host this
// device then contacts, its own loopback included, and could turn the check of
// the relay server's certificate off.
//
// spec: SPO-Xpeerlink-SEC-206
func TestReviewAPeersAddressCannotNameAnyRelay(t *testing.T) {
	priv := key.NewNode()
	check := func(nodes ...*tailcfg.DERPNode) error {
		return CheckPeerAddress(SecretBytes([]byte(pinnedAddr(priv, tc.PresharedKey{1}, &tailcfg.DERPRegion{RegionID: 1, Nodes: nodes}))))
	}
	for name, n := range map[string]*tailcfg.DERPNode{
		"a public server":      {Name: "1", HostName: "derp1.tailscale.com", IPv4: "209.177.158.246", IPv6: "2607:f740:f::bc"},
		"a server on the LAN":  {Name: "1", HostName: "derp.example.org", IPv4: "10.1.2.3", IPv6: "none", DERPPort: 8443},
		"a pinned certificate": {Name: "1", HostName: "192.168.1.5", CertName: "sha256-raw:" + "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"},
	} {
		if err := check(n); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, n := range map[string]*tailcfg.DERPNode{
		"no TLS verification": {Name: "1", HostName: "derp.example.org", InsecureForTests: true},
		"loopback":            {Name: "1", HostName: "derp.example.org", IPv4: "127.0.0.1", DERPPort: 8200},
		"loopback, IPv6":      {Name: "1", HostName: "derp.example.org", IPv6: "::1"},
		"loopback as a host":  {Name: "1", HostName: "127.0.0.1"},
		"localhost":           {Name: "1", HostName: "localhost"},
		"cloud metadata":      {Name: "1", HostName: "derp.example.org", IPv4: "169.254.169.254", DERPPort: 80},
		"unspecified":         {Name: "1", HostName: "derp.example.org", IPv4: "0.0.0.0"},
		"multicast":           {Name: "1", HostName: "derp.example.org", IPv4: "224.0.0.1"},
		"a mapped loopback":   {Name: "1", HostName: "::ffff:127.0.0.1"},
	} {
		if err := check(n); err == nil {
			t.Errorf("%s was accepted", name)
		}
		// the same as the second server of the region
		s := n.Clone()
		s.Name = "2"
		if err := check(&tailcfg.DERPNode{Name: "1", HostName: "derp1.tailscale.com"}, s); err == nil {
			t.Errorf("%s was accepted as a second server", name)
		}
	}
}
