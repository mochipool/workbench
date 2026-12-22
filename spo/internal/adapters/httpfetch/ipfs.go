package httpfetch

import (
	"github.com/mochipool/workbench/spo/internal/ports/chainport"

	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrNoGateway: an ipfs:// document was asked for and the operator has no gateway.
var ErrNoGateway = errors.New("documents at ipfs:// are not fetched: [ipfs] gateway in spo.toml is \"off\"")

// IPFS reads an ipfs://<path> URL through an HTTP gateway and every other URL as
// it is. The gateway is a third party that the operator chooses; the document is
// checked against the hash of the chain record by the use case.
//
// spec: SPO-21b-EXT-002, SPO-21c-EXT-003, SPO-24a-EXT-001, SPO-25a-EXT-001, SPO-Xhosts-IF-001
type IPFS struct {
	Inner chainport.MetadataFetcher
	// Gateway is the root the path is appended to; empty refuses ipfs:// URLs.
	Gateway string
}

var _ chainport.MetadataFetcher = IPFS{}

// Fetch downloads the document.
func (f IPFS) Fetch(ctx context.Context, raw string) ([]byte, error) {
	p, ok := strings.CutPrefix(raw, "ipfs://")
	if !ok {
		return f.Inner.Fetch(ctx, raw)
	}
	if f.Gateway == "" {
		return nil, ErrNoGateway
	}
	b, err := f.Inner.Fetch(ctx, strings.TrimSuffix(f.Gateway, "/")+"/"+strings.TrimPrefix(p, "/"))
	if err != nil {
		return nil, fmt.Errorf("through the IPFS gateway: %w", err)
	}
	return b, nil
}
