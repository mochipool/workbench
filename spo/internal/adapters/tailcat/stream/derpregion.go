package stream

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ErrRegionPin is the root of every refusal of a RegionPin or RegionNode.
var ErrRegionPin = errors.New("tailcat stream: bad DERP region")

func badPin(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRegionPin, fmt.Sprintf(format, a...))
}

// Bounds of a pinned DERP region (SPO-Xpeerlink-PRE-068). The address a listener
// hands out embeds the region's description, so every field reaches a peer.
const (
	maxDERPRegionID = 65535
	maxDERPNodes    = 8
	// maxDERPHostBytes is the longest host name and certificate name.
	maxDERPHostBytes = 253
	maxDERPNameBytes = 64
	maxDERPCodeBytes = 32
	// certHashPrefix starts a certificate name that pins the DERP server's
	// certificate by the SHA-256 of its DER bytes (64 lower-case hex digits
	// follow), for a self-signed certificate.
	certHashPrefix = "sha256-raw:"
)

// Check refuses a region out of its bounds: an id of 1 to 65535, an optional
// code of lower-case letters, digits and '-', 1 to 8 nodes with unique names,
// each node valid (RegionNode.Check).
func (p *RegionPin) Check() error {
	switch {
	case p == nil:
		return badPin("no region")
	case p.ID < 1 || p.ID > maxDERPRegionID:
		return badPin("the region id %d is not 1 to %d", p.ID, maxDERPRegionID)
	case p.Code != "" && (len(p.Code) > maxDERPCodeBytes || !onlyRunes(p.Code, "abcdefghijklmnopqrstuvwxyz0123456789-")):
		return badPin("the region code must be 1 to %d of a-z, 0-9 and '-'", maxDERPCodeBytes)
	case len(p.Nodes) == 0:
		return badPin("a region needs at least one node")
	case len(p.Nodes) > maxDERPNodes:
		return badPin("the region has %d nodes; at most %d", len(p.Nodes), maxDERPNodes)
	}
	seen := map[string]bool{}
	for _, n := range p.Nodes {
		if err := n.Check(); err != nil {
			return err
		}
		if seen[n.Name] {
			return badPin("the node name %q is used twice", n.Name)
		}
		seen[n.Name] = true
	}
	return nil
}

// Check refuses a node out of its bounds: a name of 1 to 64 of letters, digits,
// '.', '_' and '-'; a host name that is a lower-case DNS name or an IP literal
// without a zone; a certificate name that is a DNS name or the certificate
// hash; IPv4 and IPv6 empty, "none" or an address of their family, not both
// "none"; ports of 0 to 65535. There is no way to turn TLS verification off.
func (n RegionNode) Check() error {
	switch {
	case n.Name == "" || len(n.Name) > maxDERPNameBytes || !onlyRunes(n.Name, nameRunes):
		return badPin("the node name %q must be 1 to %d of letters, digits, '.', '_' and '-'", n.Name, maxDERPNameBytes)
	case !hostOK(n.HostName):
		return badPin("node %q: the host name must be a lower-case DNS name or an IP address of at most %d bytes", n.Name, maxDERPHostBytes)
	case n.CertName != "" && !certOK(n.CertName):
		return badPin("node %q: the certificate name must be a lower-case DNS name or %q and 64 lower-case hex digits", n.Name, certHashPrefix)
	case !famOK(n.IPv4, true):
		return badPin("node %q: ipv4 must be an IPv4 address or \"none\"", n.Name)
	case !famOK(n.IPv6, false):
		return badPin("node %q: ipv6 must be an IPv6 address or \"none\"", n.Name)
	case n.IPv4 == "none" && n.IPv6 == "none":
		return badPin("node %q: ipv4 and ipv6 are both \"none\": the node cannot be reached", n.Name)
	case n.STUNPort < 0 || n.STUNPort > 65535 || n.DERPPort < 0 || n.DERPPort > 65535:
		return badPin("node %q: a port is out of range", n.Name)
	}
	return nil
}

const nameRunes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"

func onlyRunes(s, allowed string) bool {
	for _, r := range s {
		if !strings.ContainsRune(allowed, r) {
			return false
		}
	}
	return true
}

// dnsName is a lower-case host name: labels of 1 to 63 of a-z, 0-9 and '-',
// not starting or ending with '-', a last label that is not all digits.
func dnsName(s string) bool {
	if s == "" || len(s) > maxDERPHostBytes {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || !onlyRunes(l, "abcdefghijklmnopqrstuvwxyz0123456789-") {
			return false
		}
	}
	return !onlyRunes(labels[len(labels)-1], "0123456789")
}

func hostOK(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == "" && !a.Is4In6() && a.String() == s
	}
	return dnsName(s)
}

func certOK(s string) bool {
	if h, ok := strings.CutPrefix(s, certHashPrefix); ok {
		return len(h) == 64 && onlyRunes(h, "0123456789abcdef")
	}
	return dnsName(s)
}

func famOK(s string, four bool) bool {
	if s == "" || s == "none" {
		return true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.String() != s {
		return false
	}
	if four {
		return a.Is4()
	}
	return a.Is6() && !a.Is4In6()
}
