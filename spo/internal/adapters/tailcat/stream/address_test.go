package stream

import (
	"context"
	"strings"
	"testing"

	"tailscale.com/tailcfg"
)

// The address of a region is the same whether it is computed before a listener
// exists or read back from the kept one, and what is read back can never turn TLS
// verification off.
//
// spec: SPO-Xpeerlink-IF-203
func TestAKeptAddressGivesTheSameAddressAgain(t *testing.T) {
	node, _ := RandomKey()
	psk, _ := RandomKey()
	reg := &tailcfg.DERPRegion{RegionID: 7, RegionCode: "x", Nodes: []*tailcfg.DERPNode{
		{Name: "7a", RegionID: 7, HostName: "derp.example.com", IPv4: "192.0.2.1", DERPPort: 8443, STUNPort: -1},
		{Name: "7s", RegionID: 7, HostName: "stun.example.com", STUNOnly: true},
	}}
	pin, err := pinOf(reg)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := pin.region()
	if err != nil {
		t.Fatal(err)
	}
	cfg := ListenerConfig{NodeKey: KeyBytes(node), PSK: KeyBytes(psk), Region: pinned}
	first, err := NewAddress(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	back, err := PinOfAddress(SecretBytes([]byte(first)))
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Nodes) != 1 || back.Nodes[0].DERPPort != 8443 {
		t.Fatalf("%+v", back)
	}
	if cfg.Region, err = back.region(); err != nil {
		t.Fatal(err)
	}
	if again, err := NewAddress(context.Background(), cfg); err != nil || again != first {
		t.Fatalf("the address changed (%v)", err)
	}
	pub, _ := PublicKey(cfg.NodeKey)
	if k, err := AddressNodeKey(SecretBytes([]byte(first))); err != nil || k != pub {
		t.Fatal("the address leads to another key", err)
	}
	insecure := reg.Clone()
	insecure.Nodes[0].InsecureForTests = true
	if p, _ := pinOf(insecure); p != nil {
		if r, _ := p.region(); r.Nodes[0].InsecureForTests {
			t.Fatal("TLS verification can be turned off by an address")
		}
	}
	const junk = "tcSECRETjunk"
	if _, err := PinOfAddress(SecretBytes([]byte(junk))); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("%v", err)
	}
}
