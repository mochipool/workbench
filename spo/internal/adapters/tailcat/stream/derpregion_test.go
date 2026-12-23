package stream

import (
	"errors"
	"strings"
	"testing"
)

func goodRegion() *RegionPin {
	return &RegionPin{ID: 900, Code: "own-derp", Nodes: []RegionNode{
		{Name: "a", HostName: "derp.example.org"},
		{Name: "b", HostName: "192.0.2.10", CertName: certHashPrefix + strings.Repeat("ab", 32), IPv4: "192.0.2.10", IPv6: "none", STUNPort: 3478, DERPPort: 8443},
	}}
}

// A full region is checked field by field, with every bound: the id, the code,
// the number of nodes, unique names, the host and certificate names, the two
// address families. There is no field that turns TLS verification off.
//
// spec: SPO-Xpeerlink-PRE-068, SPO-Xpeerlink-SEC-085
func TestARegionIsCheckedFieldByField(t *testing.T) {
	if err := goodRegion().Check(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(r *RegionPin){
		"id 0":            func(r *RegionPin) { r.ID = 0 },
		"id too large":    func(r *RegionPin) { r.ID = maxDERPRegionID + 1 },
		"code upper":      func(r *RegionPin) { r.Code = "Own" },
		"code long":       func(r *RegionPin) { r.Code = strings.Repeat("a", maxDERPCodeBytes+1) },
		"no node":         func(r *RegionPin) { r.Nodes = nil },
		"nine nodes":      func(r *RegionPin) { r.Nodes = nineNodes() },
		"name twice":      func(r *RegionPin) { r.Nodes[1].Name = "a" },
		"no name":         func(r *RegionPin) { r.Nodes[0].Name = "" },
		"name long":       func(r *RegionPin) { r.Nodes[0].Name = strings.Repeat("n", maxDERPNameBytes+1) },
		"name space":      func(r *RegionPin) { r.Nodes[0].Name = "a b" },
		"no host":         func(r *RegionPin) { r.Nodes[0].HostName = "" },
		"host upper":      func(r *RegionPin) { r.Nodes[0].HostName = "Derp.example.org" },
		"host numeric":    func(r *RegionPin) { r.Nodes[0].HostName = "1.2.3" },
		"host dash":       func(r *RegionPin) { r.Nodes[0].HostName = "-derp.example.org" },
		"host long":       func(r *RegionPin) { r.Nodes[0].HostName = strings.Repeat("a.", 127) + "org" },
		"host label long": func(r *RegionPin) { r.Nodes[0].HostName = strings.Repeat("a", 64) + ".org" },
		"host zone":       func(r *RegionPin) { r.Nodes[0].HostName = "fe80::1%eth0" },
		"host 4in6":       func(r *RegionPin) { r.Nodes[0].HostName = "::ffff:192.0.2.1" },
		"host url":        func(r *RegionPin) { r.Nodes[0].HostName = "https://derp.example.org" },
		"cert short hash": func(r *RegionPin) { r.Nodes[1].CertName = certHashPrefix + "ab" },
		"cert upper hash": func(r *RegionPin) { r.Nodes[1].CertName = certHashPrefix + strings.Repeat("AB", 32) },
		"cert junk":       func(r *RegionPin) { r.Nodes[1].CertName = "insecure!" },
		"ipv4 is v6":      func(r *RegionPin) { r.Nodes[1].IPv4 = "2001:db8::1" },
		"ipv4 junk":       func(r *RegionPin) { r.Nodes[1].IPv4 = "192.0.2" },
		"ipv6 is v4":      func(r *RegionPin) { r.Nodes[1].IPv6 = "192.0.2.1" },
		"ipv6 4in6":       func(r *RegionPin) { r.Nodes[1].IPv6 = "::ffff:192.0.2.1" },
		"ipv6 zone":       func(r *RegionPin) { r.Nodes[1].IPv6 = "fe80::1%eth0" },
		"port negative":   func(r *RegionPin) { r.Nodes[1].STUNPort = -1 },
		"port large":      func(r *RegionPin) { r.Nodes[1].DERPPort = 65536 },
		"both none":       func(r *RegionPin) { r.Nodes[1].IPv4 = "none" },
	} {
		r := goodRegion()
		mut(r)
		if err := r.Check(); !errors.Is(err, ErrRegionPin) {
			t.Errorf("%s: %v, want ErrRegionPin", name, r.Check())
		}
	}
	var nilRegion *RegionPin
	if nilRegion.Check() == nil {
		t.Error("a nil region was accepted")
	}
	ok := goodRegion()
	ok.Code = ""
	ok.Nodes[0].HostName = "2001:db8::5"
	ok.Nodes[0].IPv6 = "2001:db8::5"
	ok.Nodes[0].CertName = "derp.example.org"
	if err := ok.Check(); err != nil {
		t.Fatalf("an IPv6 node with a certificate name: %v", err)
	}
	full := goodRegion()
	full.Nodes = nineNodes()[:maxDERPNodes]
	if err := full.Check(); err != nil {
		t.Fatalf("%d nodes: %v", maxDERPNodes, err)
	}
}

func nineNodes() []RegionNode {
	var ns []RegionNode
	for i := range maxDERPNodes + 1 {
		ns = append(ns, RegionNode{Name: string(rune('a' + i)), HostName: "derp.example.org"})
	}
	return ns
}
