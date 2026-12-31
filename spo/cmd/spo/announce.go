//go:build linux || darwin

package main

import (
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/httpfetch"
	"github.com/mochipool/workbench/spo/internal/platform/endpoint"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// announcing prints the host a fetch is about to contact, once per host per
// command, before the request. The fetches of anchor documents and pool
// metadata go to the URL a chain record names, in every mode that has them,
// online mode included: that host is not one the operator configured.
type announcing struct {
	inner chainport.MetadataFetcher
	w     io.Writer
	what  string
	// gateway is the host of the IPFS gateway, which the configuration names
	// (or its default does) and the chain does not.
	gateway string

	mu   sync.Mutex
	seen map[string]bool
}

func (a *announcing) Fetch(ctx context.Context, url string) ([]byte, error) {
	h, _ := endpoint.Host(url)
	a.mu.Lock()
	first := !a.seen[h]
	if a.seen == nil {
		a.seen = map[string]bool{}
	}
	a.seen[h] = true
	a.mu.Unlock()
	if first && a.w != nil {
		switch {
		case h == "":
			h = url
			fallthrough
		case h != a.gateway:
			fmt.Fprintf(a.w, "Fetching %s from %s, a host named on chain (not one you configured).\n", a.what, hostName(h))
		default:
			fmt.Fprintf(a.w, "Fetching %s from %s, the IPFS gateway ([ipfs] gateway in config.toml names another).\n", a.what, hostName(h))
		}
	}
	return a.inner.Fetch(ctx, url)
}

// announceFetches wraps the two fetchers that contact hosts named on chain, and
// puts the operator's IPFS gateway before the one for anchor documents.
func announceFetches(env *cli.Env, o cli.WireOptions, w io.Writer) {
	if env.AnchorFetcher != nil {
		gw := toConfig(o.Config).IPFSGateway()
		h, _ := endpoint.Host(gw)
		// The gateway is the operator's own choice, so its fetcher may reach a
		// local IPFS node over http; every URL the chain names is https only
		// (SPO-Xhosts-SEC-994).
		env.AnchorFetcher = httpfetch.IPFS{Gateway: gw,
			Inner:   &announcing{inner: env.AnchorFetcher, w: w, what: "an anchor document", gateway: h},
			Through: &announcing{inner: gatewayFetcher, w: w, what: "an anchor document", gateway: h}}
		if gw != "" {
			env.Hosts = append(env.Hosts, cli.HostUse{URL: gw, For: "anchor documents at ipfs://", Setting: "[ipfs] gateway", Chosen: o.Config.IPFS != nil && o.Config.IPFS.Gateway != ""})
		}
	}
	if env.Metadata != nil {
		env.Metadata = &announcing{inner: env.Metadata, w: w, what: "pool metadata"}
	}
}
