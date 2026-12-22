//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat"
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

// relayMap says once, before the first request, where the relay map of a tunnel
// comes from, and refuses in offline mode.
type relayMap struct {
	offline bool
	w       io.Writer
	once    *sync.Once
}

func newRelayMap(mode string, w io.Writer) relayMap {
	return relayMap{offline: mode == cli.ModeOffline, w: w, once: new(sync.Once)}
}

// open is called before a tunnel is built with the setting [tailcat] derp_map_url.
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
		if setting != "" {
			h, _ := endpoint.Host(setting)
			fmt.Fprintf(r.w, "Finding a relay for the peer link with the relay map of %s, which [tailcat] derp_map_url names.\n", textsafe.Quote(h))
			return
		}
		h, _ := endpoint.Host(tailcat.DefaultDERPMapURL)
		fmt.Fprintf(r.w, "Finding a relay for the peer link with the relay map of %s, the default of the tunnel (not a host you configured; [tailcat] derp_map_url names another).\n", textsafe.Quote(h))
	})
	return nil
}

// relayHost is the relay map as a host of the configuration.
func relayHost(o cli.WireOptions) cli.HostUse {
	h := cli.HostUse{URL: tailcat.DefaultDERPMapURL, For: "relay map of the peer link (and the relays it lists)", Setting: "[tailcat] derp_map_url"}
	if t := o.Config.Tailcat; t != nil && t.DERPMapURL != "" {
		h.URL, h.Chosen = t.DERPMapURL, true
	}
	return h
}
