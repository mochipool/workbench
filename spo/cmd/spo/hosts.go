//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat/stream"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/platform/endpoint"
	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
)

// The hosts of a configuration (spec/extensions/Xhosts.md). Each place that wires
// a reader of a host adds it to Env.Hosts; here are the two that no reader has.

// unlockHosts are the services outside the chain that the operator named: where
// the workspace is unlocked and where it is kept. They are used in every mode.
func unlockHosts(o cli.WireOptions) (out []cli.HostUse) {
	add := func(url, what, setting string) {
		if url != "" {
			out = append(out, cli.HostUse{URL: url, For: what, Setting: setting, Chosen: true})
		}
	}
	if v := o.Config.Vault; v != nil {
		add(v.Address, "unlocking with a Vault slot", "[vault] address")
	}
	if k := o.Config.KMS; k != nil {
		add(k.KeyARN, "unlocking with a KMS slot (AWS KMS and STS of the key's region)", "[kms] key_arn")
		add(k.PrivateEndpoint, "unlocking with a KMS slot", "[kms] private_endpoint")
		add(k.PrivateSTSEndpoint, "unlocking with a KMS slot", "[kms] private_sts_endpoint")
	}
	if s := o.Config.Store; s != nil {
		add(s.Location, "the workspace itself", "[store] location")
	}
	return out
}

// errOfflineLink stops the tunnel where it would be built, whatever the command
// checked before.
var errOfflineLink = errors.New("offline mode starts no peer link and fetches no relay map")

// relayMap says once, before the first request, which host gives a tunnel its
// relay (the group's own, or the map of public ones), and refuses in offline mode.
type relayMap struct {
	offline bool
	w       io.Writer
	once    *sync.Once
}

func newRelayMap(mode string, w io.Writer) relayMap {
	return relayMap{offline: mode == cli.ModeOffline, w: w, once: new(sync.Once)}
}

// open is called before the setting [tailcat] relay or derp_map_url is used (at
// most one is set): when this device makes its address, by the two older commands,
// and by the check of a relay. A session that has an address reads no map.
//
// spec: SPO-Xhosts-OUT-002, SPO-Xhosts-INV-001
func (r relayMap) open(setting string) error {
	if r.offline {
		return errOfflineLink
	}
	if r.w == nil || derpRegion != nil {
		return nil
	}
	r.once.Do(func() {
		h, _ := endpoint.Host(mapURL(setting))
		switch {
		case relay.IsAddress(setting):
			fmt.Fprintf(r.w, "The peer link uses your group's own relay at %s, which [tailcat] relay names, and no relay map.\n", hostName(h))
		case setting != "":
			fmt.Fprintf(r.w, "The peer link takes its relay map from %s, which [tailcat] derp_map_url names.\n", hostName(h))
		default:
			fmt.Fprintf(r.w, "The peer link takes its relay map from %s, the default of the tunnel (not a host you configured; [tailcat] derp_map_url names another).\n", hostName(h))
		}
	})
	return nil
}

// hostName is a host as an announcement names it. The loopback is not a host
// name but words of this program, which are not quoted or escaped.
func hostName(h string) string {
	if h == endpoint.Loopback {
		return h
	}
	return textsafe.Quote(h)
}

func mapURL(setting string) string {
	if setting == "" {
		return tailcat.DefaultDERPMapURL
	}
	return setting
}

// explain says which host did not give the relay map, and the ways to do without it.
//
// spec: SPO-Xhosts-OUT-003
func (r relayMap) explain(setting string, err error) error {
	if !errors.Is(err, stream.ErrMap) {
		return err
	}
	h, _ := endpoint.Host(mapURL(setting))
	return cli.Explain(err, fmt.Sprintf(`the relay map of %s cannot be fetched: %v
This device has no address for its peers yet, and the map lists the relays it could have one at. The map is read when an address is made (the first link card, a card with --new-address, spo party rotate --tailcat, or the first start of a session), not at later starts. No address was stored.
Ways out:
  - try again later;
  - use a relay of your own group, for which no map is read: relay = "spo-relay://..." in the section [tailcat] of config.toml (spo relay --help says how to run one);
  - read the map from another host: derp_map_url = "https://..." in the same section`, hostName(h), err))
}

// relayHost is what gives the peer link its relay, as a host of the configuration.
func relayHost(o cli.WireOptions) cli.HostUse {
	h := cli.HostUse{URL: tailcat.DefaultDERPMapURL, For: "relay map of the peer link (and the relays it lists)", Setting: "[tailcat] derp_map_url"}
	switch t := o.Config.Tailcat; {
	case t == nil:
	case t.Relay != "":
		at, _, _ := strings.Cut(t.Relay, "?")
		return cli.HostUse{URL: at, For: "your group's own relay for the peer link; no relay map is read", Setting: "[tailcat] relay", Chosen: true}
	case t.DERPMapURL != "":
		h.URL, h.Chosen = t.DERPMapURL, true
	}
	return h
}
