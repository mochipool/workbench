package archtest

import (
	"slices"
	"strings"
	"testing"
)

// peerLinkImports is what the parts of the peer link may import of this module
// (ADR 0016 decision 4). The engine that speaks the protocol knows no tunnel
// library, no key and no envelope: only the ports. The port knows no adapter.
// Only the tailcat part may touch the stream adapter and the secret buffers.
//
// spec: SPO-Xpeerlink-SEC-201
var peerLinkImports = map[string][]string{
	"/internal/domain/peerlink":   {"/internal/domain/party"},
	"/internal/ports/peerport":    {"/internal/domain/party", "/internal/domain/peerlink", "/internal/ports"},
	"/internal/adapters/peerlink": {"/internal/domain/party", "/internal/domain/peerlink", "/internal/ports", "/internal/ports/peerport", "/internal/ports/streamport"},
	"/internal/adapters/tailcat/peertunnel": {"/internal/domain/party", "/internal/ports", "/internal/ports/peerport", "/internal/adapters/peerlink", "/internal/adapters/tailcat/stream", "/internal/platform/secret",
		"/internal/domain/relay", "/internal/adapters/tailcat/relay"}, // to ask the group's own relay whether it admits a key
}

func peerLinkViolations(pkgs []pkg) (out []string, found int) {
	for _, p := range pkgs {
		allow, ok := peerLinkImports[strings.TrimPrefix(p.ImportPath, module)]
		if !ok {
			continue
		}
		found++
		for _, imp := range p.Imports {
			own, inModule := strings.CutPrefix(imp, module)
			std := !strings.Contains(strings.SplitN(imp, "/", 2)[0], ".")
			if (inModule && !slices.Contains(allow, own)) || (!inModule && !std && imp != "golang.org/x/sys/unix") {
				out = append(out, p.ImportPath+" imports "+imp)
			}
		}
	}
	return out, found
}

func TestPeerLinkImports(t *testing.T) {
	v, found := peerLinkViolations(load(t))
	if found != len(peerLinkImports) {
		t.Errorf("%d of %d packages of the peer link were found", found, len(peerLinkImports))
	}
	for _, x := range v {
		t.Error(x)
	}
	for _, bad := range []string{module + "/internal/adapters/envelope", "github.com/tailscale/tailcat", module + "/internal/platform/secret"} {
		if v, _ := peerLinkViolations([]pkg{{ImportPath: module + "/internal/adapters/peerlink", Imports: []string{bad}}}); len(v) != 1 {
			t.Errorf("the rule does not bite on %s", bad)
		}
	}
}
