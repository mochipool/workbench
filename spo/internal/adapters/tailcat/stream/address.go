package stream

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"

	"tailscale.com/tailcfg"

	"github.com/mochipool/workbench/spo/internal/platform/tunnelenv"

	tc "github.com/tailscale/tailcat"
)

// Region is the type of ListenerConfig.Region, so that a package that only passes
// a test rig's region on need not import the tunnel library.
type Region = tailcfg.DERPRegion

// NewAddress is the address a listener with cfg's keys has in the region cfg
// names or, when it names none, in the region of the DERP map that is nearest
// now. It starts no tunnel engine. A caller that keeps the address, and gives the
// listener PinOfAddress of it, has the same address at every start.
//
// spec: SPO-Xpeerlink-IF-203
func NewAddress(ctx context.Context, cfg ListenerConfig) (string, error) {
	if err := tunnelenv.Prepare(); err != nil {
		return "", fmt.Errorf("tailcat stream: %w", err)
	}
	priv, err := nodePrivate(cfg.NodeKey)
	if err != nil {
		return "", fmt.Errorf("node key: %w", err)
	}
	defer clearPriv(&priv)
	if err := checkPSK(cfg.PSK); err != nil {
		return "", err
	}
	if cfg.Region == nil && cfg.Pin == nil && cfg.RegionID == 0 {
		if cfg.RegionID, err = nearest(ctx, cfg.DERPMapURL); err != nil {
			return "", err
		}
	}
	reg, probe, err := resolveRegion(ctx, cfg)
	if err != nil {
		return "", err
	}
	if probe {
		// as a pin, which is what a later start makes of the address
		pin, err := pinOf(reg)
		if err != nil {
			return "", err
		}
		if reg, err = pin.region(); err != nil {
			return "", err
		}
		if err := probeRegion(ctx, reg); err != nil {
			return "", err
		}
	}
	raw, err := read32(cfg.PSK)
	defer clear(raw[:])
	if err != nil {
		return "", err
	}
	return pinnedAddr(priv, tc.PresharedKey(raw), reg), nil
}

func nearest(ctx context.Context, url string) (int, error) {
	var opts []any
	if url != "" {
		opts = append(opts, tc.DERPMapURL(url))
	}
	dm, err := tc.FetchDERPMap(ctx, opts...)
	if err != nil {
		return 0, fmt.Errorf("tailcat stream: fetching the DERP map: %w", err)
	}
	id, err := tc.PickBestRegion(ctx, dm)
	if err != nil {
		return 0, fmt.Errorf("tailcat stream: choosing a DERP region: %w", err)
	}
	if id == 0 {
		return 0, fmt.Errorf("%w: no region of the DERP map answered", ErrRegionUnreachable)
	}
	return int(id), nil
}

// pinOf is a region as a pin: only what a configured region can say, so never
// "do not verify TLS". A node that serves only STUN is left out.
func pinOf(r *tailcfg.DERPRegion) (*RegionPin, error) {
	p := &RegionPin{ID: int(r.RegionID)}
	for _, n := range r.Nodes {
		if n == nil || n.STUNOnly {
			continue
		}
		p.Nodes = append(p.Nodes, RegionNode{Name: n.HostName, HostName: n.HostName, CertName: n.CertName, IPv4: n.IPv4, IPv6: n.IPv6,
			STUNPort: max(n.STUNPort, 0), DERPPort: n.DERPPort})
	}
	return p, p.Check()
}

// PinOfAddress is the region an address of this device's own names.
func PinOfAddress(address SecretReader) (*RegionPin, error) {
	if address == nil {
		return nil, errors.New("tailcat stream: an address is required")
	}
	var p *RegionPin
	err := address(func(raw []byte) error {
		ci, err := tc.ParseAddr(tc.Addr(raw))
		if err != nil || len(ci.Region) != 1 { // the library's error may quote the address
			return errors.New("tailcat stream: the address does not embed one DERP region")
		}
		p, err = pinOf(ci.Region[0])
		return err
	})
	return p, err
}

// AddressNodeKey is the listen key an address leads to.
func AddressNodeKey(address SecretReader) (k [KeyLen]byte, err error) {
	err = address(func(raw []byte) error {
		ci, err := tc.ParseAddr(tc.Addr(raw))
		if err != nil || ci.ServerPublic.IsZero() {
			return errors.New("tailcat stream: that is not a tailcat address")
		}
		k = ci.ServerPublic.Raw32()
		return nil
	})
	return k, err
}

// CheckPeerAddress refuses an address of a peer whose relay region this device
// should not contact: the address names the hosts, ports and certificate rules
// that a dialler then uses. A region it embeds must be one that a configuration
// could name (so never "do not verify TLS"), and no server of it may be given by
// a loopback, link-local, multicast or unspecified address. A private address is
// allowed: a group may run its own relay on its network. A host name is not
// resolved here. An address that embeds no region uses this device's own map.
//
// spec: SPO-Xpeerlink-SEC-206
func CheckPeerAddress(address SecretReader) error { return checkPeerAddress(address, false) }

// CheckPeerAddressOnThisComputer is CheckPeerAddress for an operator whose own
// relay map is served from this computer (a loopback derp_map_url in spo.toml):
// that operator chose relays on the loopback, so an address may name one. Every
// other rule stands, the certificate rule included.
//
// spec: SPO-Xpeerlink-SEC-206
func CheckPeerAddressOnThisComputer(address SecretReader) error {
	return checkPeerAddress(address, true)
}

func checkPeerAddress(address SecretReader, loopbackOK bool) error {
	return address(func(raw []byte) error {
		ci, err := tc.ParseAddr(tc.Addr(raw))
		if err != nil {
			return errors.New("tailcat stream: that is not a tailcat address")
		}
		if len(ci.Region) == 0 {
			return nil
		}
		if len(ci.Region) != 1 || ci.Region[0] == nil {
			return errors.New("the address does not name one relay region")
		}
		pin, err := pinOf(ci.Region[0])
		if err != nil {
			return fmt.Errorf("the relay region of the address: %w", err)
		}
		want, err := pin.region()
		if err != nil {
			return err
		}
		if len(want.Nodes) != len(ci.Region[0].Nodes) {
			return errors.New("the relay region of the address has a server that relays nothing")
		}
		for i, w := range want.Nodes {
			// whatever a configured server cannot say is refused, not dropped: the
			// dialler takes the address as it is
			n := *ci.Region[0].Nodes[i]
			n.Name, n.RegionID, n.STUNPort = w.Name, w.RegionID, max(n.STUNPort, 0)
			if !reflect.DeepEqual(&n, w) {
				return errors.New("the address asks for more than a configured relay server may, such as not verifying its certificate")
			}
			for _, s := range []string{n.HostName, n.IPv4, n.IPv6} {
				if a, err := netip.ParseAddr(s); err == nil && !relayIP(a.Unmap()) && !(loopbackOK && a.Unmap().IsLoopback()) {
					return errors.New("the address names a relay server at a loopback, link-local, multicast or unspecified address")
				}
			}
			if !loopbackOK && (n.HostName == "localhost" || strings.HasSuffix(n.HostName, ".localhost")) {
				return errors.New("the address names this computer as its relay server")
			}
		}
		return nil
	})
}

func relayIP(a netip.Addr) bool {
	return !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast()
}
