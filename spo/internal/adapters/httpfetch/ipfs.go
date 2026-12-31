package httpfetch

import (
	"github.com/mochipool/workbench/spo/internal/ports/chainport"

	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrNoGateway: an ipfs:// document was asked for and the operator has no gateway.
var ErrNoGateway = errors.New("documents at ipfs:// are not fetched: [ipfs] gateway in config.toml is \"off\"")

// IPFS reads an ipfs://<path> URL through an HTTP gateway and every other URL as
// it is. The gateway is a third party that the operator chooses; the document is
// checked against the hash of the chain record by the use case.
//
// spec: SPO-21b-EXT-002, SPO-21c-EXT-003, SPO-24a-EXT-001, SPO-25a-EXT-001, SPO-Xhosts-IF-001
type IPFS struct {
	Inner chainport.MetadataFetcher
	// Gateway is the root the path is appended to; empty refuses ipfs:// URLs.
	Gateway string
	// Through fetches the gateway's URLs; nil uses Inner. The gateway is a host
	// the operator typed, so its fetcher may allow plain http to the loopback and
	// local addresses (a local IPFS node) where Inner, for URLs the chain chose,
	// does not (SPO-Xhosts-SEC-994, SPO-Xhosts-SEC-996). The path from the chain
	// is checked first (SPO-Xhosts-SEC-997).
	Through chainport.MetadataFetcher
}

var _ chainport.MetadataFetcher = IPFS{}

// ErrIPFSPath: the part of an ipfs:// URL after the scheme is not a CID and
// plain path segments.
var ErrIPFSPath = errors.New("the ipfs:// URL is not a CID followed by plain path segments, so it is not fetched")

// ipfsPath checks what follows ipfs:// (one leading slash is dropped, as in
// ipfs:///<cid>) and returns it: a CID of letters and digits, then path
// segments of letters, digits and "-._~" only, none empty, "." or "..". So the
// path stays under the gateway's root: no dot segment, query, fragment, escape,
// backslash, control character or white space reaches the gateway. Nothing of
// the URL is quoted in the error.
//
// spec: SPO-Xhosts-SEC-997
func ipfsPath(p string) (string, error) {
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, s := range segs {
		switch {
		case s == "" && i == 0:
			return "", fmt.Errorf("%w: there is no CID", ErrIPFSPath)
		case s == "":
			return "", fmt.Errorf("%w: segment %d is empty", ErrIPFSPath, i+1)
		case s == "." || s == "..":
			return "", fmt.Errorf("%w: segment %d is a dot segment", ErrIPFSPath, i+1)
		}
		for _, r := range s {
			plain := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
			switch {
			case plain:
			case i == 0:
				return "", fmt.Errorf("%w: the CID has a character that is not a letter or a digit", ErrIPFSPath)
			case !strings.ContainsRune("-._~", r):
				return "", fmt.Errorf("%w: segment %d has a character that is not a letter, a digit or one of -._~", ErrIPFSPath, i+1)
			}
		}
	}
	return strings.Join(segs, "/"), nil
}

// Fetch downloads the document.
func (f IPFS) Fetch(ctx context.Context, raw string) ([]byte, error) {
	p, ok := strings.CutPrefix(raw, "ipfs://")
	if !ok {
		return f.Inner.Fetch(ctx, raw)
	}
	if f.Gateway == "" {
		return nil, ErrNoGateway
	}
	p, err := ipfsPath(p)
	if err != nil {
		return nil, err
	}
	through := f.Through
	if through == nil {
		through = f.Inner
	}
	b, err := through.Fetch(ctx, strings.TrimSuffix(f.Gateway, "/")+"/"+p)
	if err != nil {
		return nil, fmt.Errorf("through the IPFS gateway: %w", err)
	}
	return b, nil
}
