package main

import (
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/httpfetch"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
)

// loopbackFetches lets the anchor and pool-metadata fetchers of one test reach
// a document it serves over plain http on the loopback. The binary's fetchers
// refuse that (SPO-Xhosts-SEC-994).
func loopbackFetches(t *testing.T) {
	t.Helper()
	oldMeta, oldAnchor := metadataFetcher, anchorFetcher
	metadataFetcher = httpfetch.Fetcher{Limit: pool.MaxMetadataBytes, LoopbackHTTP: true}
	anchorFetcher = httpfetch.Fetcher{Limit: anchorLimit, LoopbackHTTP: true}
	t.Cleanup(func() { metadataFetcher, anchorFetcher = oldMeta, oldAnchor })
}

// The fetchers the binary wires for URLs that the chain names refuse plain
// http, the loopback included; only the fetcher of the operator's own IPFS
// gateway allows it.
//
// spec: SPO-Xhosts-SEC-994
func TestTheWiredFetchersRefusePlainHTTP(t *testing.T) {
	for name, f := range map[string]any{"metadata": metadataFetcher, "anchor": anchorFetcher} {
		if hf, ok := f.(httpfetch.Fetcher); !ok || hf.LoopbackHTTP {
			t.Errorf("the %s fetcher allows plain http: %#v", name, f)
		}
	}
	if hf, ok := gatewayFetcher.(httpfetch.Fetcher); !ok || !hf.LoopbackHTTP {
		t.Errorf("the gateway fetcher: %#v", gatewayFetcher)
	}
}
